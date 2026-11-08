import hashlib
import io
import json
import os
import platform
import re
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

from . import PROG
from .errors import UserError
from .runner import run
from .scanners.base import table
from .text import clean

LOCK = Path(__file__).resolve().parent / "data" / "scanners.lock"
PYTHONS = ((3, 11), (3, 13))
MAX_DOWNLOAD = 200 * 1024 * 1024
URL = "https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_{target}.tar.gz"


def _target():
    system = {"darwin": "darwin", "linux": "linux"}.get(sys.platform)
    machine = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64", "amd64": "amd64"}.get(platform.machine().lower())
    if not system or not machine:
        raise UserError(f"{PROG} installs its scanners on macOS and Linux (x86-64 or arm64); this machine is {sys.platform}/{platform.machine()}.")
    return f"{system}_{machine}"


def _fingerprint(target):
    pins = json.dumps(table(), sort_keys=True).encode()
    return hashlib.sha256(LOCK.read_bytes() + pins + target.encode()).hexdigest()


def _paths(home):
    return {name: Path(home).joinpath(*parts) for name, parts in (
        ("semgrep", ("venv", "bin", "semgrep")), ("bandit", ("venv", "bin", "bandit")), ("grype", ("bin", "grype")),
    )}


def _ready(home, want):
    try:
        stamp = json.loads((Path(home) / "setup.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return stamp.get("fingerprint") == want and all(path.is_file() for path in _paths(home).values())


def _say(text):
    print(f"{PROG}: {text}", file=sys.stderr, flush=True)


def _version_of(executable):
    try:
        done = run([executable, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"], timeout=30)
    except UserError:
        return None
    text = (done.stdout or "").strip()
    if done.returncode != 0 or not re.fullmatch(r"\d+\.\d+", text):
        return None
    major, minor = (int(part) for part in text.split("."))
    return text if (major, minor) >= PYTHONS[0] and (major, minor) <= PYTHONS[1] else None


def _interpreter():
    """The Python for the scanner environment: the running one if it is supported, else one on PATH."""
    candidates = [os.environ.get("PRE_SHIP_PYTHON", ""), sys.executable] + [f"python3.{minor}" for minor in (13, 12, 11)]
    for name in candidates:
        if not name:
            continue
        found = shutil.which(name) or (name if os.path.isabs(name) else "")
        version = _version_of(found) if found else None
        if version:
            return found, version
    low, high = PYTHONS
    raise UserError(
        f"installing the scanners needs Python {low[0]}.{low[1]} to {high[0]}.{high[1]} and none was found. "
        "Install one (for example: brew install python@3.12) or set PRE_SHIP_PYTHON to its path."
    )


def _last(done):
    text = clean(done.stderr or done.stdout or "").strip()
    return text.splitlines()[-1][:300] if text else f"exit {done.returncode}"


def _install_python_tools(home, python):
    venv = Path(home) / "venv"
    shutil.rmtree(venv, ignore_errors=True)
    made = run([python, "-m", "venv", str(venv)], timeout=300)
    if made.returncode != 0:
        hint = " On Debian or Ubuntu, install the python3-venv package." if "ensurepip" in (made.stderr or "") else ""
        raise UserError(f"couldn't create the Python environment for Semgrep and Bandit ({_last(made)}).{hint}")
    done = run(
        [str(venv / "bin" / "python"), "-m", "pip", "install", "--no-cache-dir", "--no-deps", "--require-hashes",
         "--only-binary", ":all:", "--disable-pip-version-check", "-r", str(LOCK)],
        timeout=1800,
    )
    if done.returncode != 0:
        raise UserError(f"couldn't install Semgrep and Bandit from the pinned list ({_last(done)}). Check your network and PIP_INDEX_URL.")


def _install_grype(home, target):
    pin = table()["grype"]
    expected = pin["sha256"].get(target)
    if not expected:
        raise UserError(f"no Grype checksum is pinned for {target}.")
    url = URL.format(version=pin["version"], target=target)
    try:
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(MAX_DOWNLOAD + 1)
    except OSError:
        raise UserError("couldn't download Grype from github.com. Check your network or proxy settings.") from None
    if len(data) > MAX_DOWNLOAD:
        raise UserError("the Grype download is larger than expected; it was not installed.")
    if hashlib.sha256(data).hexdigest() != expected:
        raise UserError("the Grype download doesn't match its pinned SHA-256; it was not installed.")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            member = archive.getmember("grype")
            source = archive.extractfile(member) if member.isfile() else None
            if source is None:
                raise UserError("the Grype download has an unexpected layout; it was not installed.")
            binary = source.read()
    except (tarfile.TarError, KeyError):
        raise UserError("the Grype download has an unexpected layout; it was not installed.") from None
    target_path = _paths(home)["grype"]
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temp = target_path.with_suffix(".new")
    temp.write_bytes(binary)
    temp.chmod(0o755)
    os.replace(temp, target_path)


def ensure(home, force=False):
    try:
        return _ensure(Path(home), force)
    except OSError as err:
        raise UserError(f"couldn't set up the scanners in {home} ({err.strerror or err}). Set PRE_SHIP_HOME to a folder you can write to.") from None


def _ensure(home, force):
    target = _target()
    want = _fingerprint(target)
    if not force and _ready(home, want):
        return False
    import fcntl
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(home / "setup.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not force and _ready(home, want):
            return False
        python, version = _interpreter()
        _say("installing Semgrep, Bandit and Grype (first run, a minute or two)...")
        (home / "setup.json").unlink(missing_ok=True)
        _install_python_tools(home, python)
        _install_grype(home, target)
        (home / "setup.json").write_text(json.dumps({"fingerprint": want, "target": target, "python": version}), encoding="utf-8")
    _say("the scanners are installed.")
    return True
