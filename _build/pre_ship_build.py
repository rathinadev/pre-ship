import sys

# Fail with a clear message before tomllib is imported.
if sys.version_info < (3, 11):
    raise RuntimeError("pre-ship needs Python 3.11 or newer.")

import base64
import hashlib
import io
import re
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
PACKAGE = "pre_ship"
FIXED_TIME = (1980, 1, 1, 0, 0, 0)
WHEEL = "Wheel-Version: 1.0\nGenerator: pre_ship_build\nRoot-Is-Purelib: true\nTag: py3-none-any\n"


def _identity():
    with open(ROOT / "pyproject.toml", "rb") as f:
        project = tomllib.load(f)["project"]
    text = (SRC / PACKAGE / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise RuntimeError(f"__version__ not found in src/{PACKAGE}/__init__.py")
    return project, match.group(1), re.sub(r"[-_.]+", "_", project["name"]).lower()


def _metadata(project, version):
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {project['name']}",
        f"Version: {version}",
        f"Summary: {project['description']}",
    ]
    if project.get("keywords"):
        lines.append("Keywords: " + ",".join(project["keywords"]))
    lines += [f"Author: {author['name']}" for author in project.get("authors", [])]
    lines += [
        f"License: {project['license']['text']}",
        f"Requires-Python: {project['requires-python']}",
    ]
    lines += [f"Project-URL: {label}, {url}" for label, url in project.get("urls", {}).items()]
    lines += [f"Classifier: {name}" for name in project.get("classifiers", [])]
    lines.append("Description-Content-Type: text/markdown")
    readme = (ROOT / project["readme"]).read_text(encoding="utf-8")
    return "\n".join(lines) + "\n\n" + readme


def _entry_points(project):
    scripts = project.get("scripts", {})
    if not scripts:
        return ""
    return "[console_scripts]\n" + "".join(f"{name} = {target}\n" for name, target in scripts.items())


def _package_files():
    base = SRC / PACKAGE
    for path in sorted(base.rglob("*")):
        skip = "__pycache__" in path.parts or path.suffix == ".pyc" or path.name == ".DS_Store"
        if path.is_file() and not skip:
            yield path, f"{PACKAGE}/{path.relative_to(base).as_posix()}"


def _digest(data):
    raw = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return "sha256=" + raw.decode("ascii")


def _wheel_entries(editable):
    project, version, dist = _identity()
    info = f"{dist}-{version}.dist-info"
    entries = []
    if editable:
        entries.append((f"__editable__.{dist}.pth", f"{SRC}\n".encode()))
    else:
        entries.extend((arc, path.read_bytes()) for path, arc in _package_files())
    entries.append((f"{info}/METADATA", _metadata(project, version).encode()))
    entries.append((f"{info}/WHEEL", WHEEL.encode()))
    scripts = _entry_points(project)
    if scripts:
        entries.append((f"{info}/entry_points.txt", scripts.encode()))
    entries.append((f"{info}/LICENSE", (ROOT / "LICENSE").read_bytes()))
    entries.append((f"{info}/NOTICE", (ROOT / "NOTICE").read_bytes()))
    record = "".join(f"{arc},{_digest(data)},{len(data)}\n" for arc, data in entries)
    entries.append((f"{info}/RECORD", (record + f"{info}/RECORD,,\n").encode()))
    return f"{dist}-{version}-py3-none-any.whl", entries


def _write_wheel(wheel_directory, editable):
    name, entries = _wheel_entries(editable)
    with zipfile.ZipFile(Path(wheel_directory) / name, "w", zipfile.ZIP_DEFLATED) as wheel:
        for arc, data in entries:
            item = zipfile.ZipInfo(arc, FIXED_TIME)
            item.compress_type = zipfile.ZIP_DEFLATED
            item.external_attr = 0o644 << 16
            wheel.writestr(item, data)
    return name


def _normalise(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    return info


def get_requires_for_build_wheel(config_settings=None):
    return []


def get_requires_for_build_editable(config_settings=None):
    return []


def get_requires_for_build_sdist(config_settings=None):
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    project, version, dist = _identity()
    info = Path(metadata_directory) / f"{dist}-{version}.dist-info"
    info.mkdir(parents=True, exist_ok=True)
    (info / "METADATA").write_text(_metadata(project, version), encoding="utf-8")
    scripts = _entry_points(project)
    if scripts:
        (info / "entry_points.txt").write_text(scripts, encoding="utf-8")
    return info.name


prepare_metadata_for_build_editable = prepare_metadata_for_build_wheel


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    return _write_wheel(wheel_directory, editable=False)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    return _write_wheel(wheel_directory, editable=True)


def build_sdist(sdist_directory, config_settings=None):
    project, version, dist = _identity()
    base = f"{dist}-{version}"
    name = f"{base}.tar.gz"
    extra = ["pyproject.toml", project["readme"], "LICENSE", "NOTICE", "CHANGELOG.md", "scanners.in", "_build/pre_ship_build.py"]
    sources = [(ROOT / rel, f"{base}/{rel}") for rel in extra]
    sources += [(path, f"{base}/src/{arc}") for path, arc in _package_files()]
    with tarfile.open(Path(sdist_directory) / name, "w:gz") as tar:
        for path, arc in sources:
            tar.add(path, arcname=arc, filter=_normalise)
        data = _metadata(project, version).encode()
        item = _normalise(tarfile.TarInfo(f"{base}/PKG-INFO"))
        item.size = len(data)
        tar.addfile(item, io.BytesIO(data))
    return name
