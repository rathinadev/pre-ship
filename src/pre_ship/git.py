import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import UserError
from .text import clean

TIMEOUT = 60


@dataclass(frozen=True)
class Repo:
    root: Path
    name: str
    branch: str
    commit: str
    uncommitted: int


def _git(cwd, *args, check=True):
    try:
        done = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, timeout=TIMEOUT)
    except FileNotFoundError:
        raise UserError("git is not installed on this machine.") from None
    except subprocess.TimeoutExpired:
        raise UserError(f"git took longer than {TIMEOUT} seconds and was stopped.") from None
    if check and done.returncode != 0:
        detail = clean(done.stderr.decode(errors="replace").strip())
        name = next((a for i, a in enumerate(args) if not a.startswith("-") and (i == 0 or args[i - 1] != "-c")), args[0])
        raise UserError(f"git {name} failed: {detail}")
    return done


def _names(output):
    return [name for name in output.decode("utf-8", "surrogateescape").split("\0") if name]


def repo_root(path="."):
    start = Path(path).expanduser()
    if not start.is_dir():
        raise UserError(f"'{path}' isn't a folder.")
    done = _git(start, "rev-parse", "--show-toplevel", check=False)
    if done.returncode != 0:
        hint = " Run it inside a repository, or pass one: pre-ship scan /path/to/repo." if str(path) == "." else ""
        raise UserError(f"'{path}' isn't inside a git repository.{hint}")
    return Path(done.stdout.decode().strip()).resolve()


def repo_name(root):
    done = _git(root, "remote", "get-url", "origin", check=False)
    url = done.stdout.decode().strip() if done.returncode == 0 else ""
    if not url:
        return Path(root).name
    return re.sub(r"\.git$", "", url.rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1])


def branch(root):
    done = _git(root, "symbolic-ref", "--short", "-q", "HEAD", check=False)
    return done.stdout.decode().strip() or "(detached HEAD)"


def commit(root):
    done = _git(root, "rev-parse", "HEAD", check=False)
    return done.stdout.decode().strip() if done.returncode == 0 else ""


def uncommitted_count(root):
    out = _git(root, "status", "--porcelain", "--untracked-files=normal").stdout
    return len([line for line in out.splitlines() if line.strip()])


def describe(path="."):
    root = repo_root(path)
    return Repo(root, repo_name(root), branch(root), commit(root), uncommitted_count(root))


def scan_files(root):
    out = _git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z").stdout
    return [name for name in sorted(set(_names(out))) if (Path(root) / name).is_file()]


def ignored_dirs(root):
    out = _git(root, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory", "-z").stdout
    return sorted(name for name in _names(out) if name.endswith("/"))


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


_ESCAPES = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11, '"': 34, "\\": 92}


def _unquote(name):
    if not (len(name) >= 2 and name[0] == name[-1] == '"'):
        return name
    raw, out, i = name[1:-1], bytearray(), 0
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            if raw[i + 1] in _ESCAPES:
                out.append(_ESCAPES[raw[i + 1]])
                i += 2
                continue
            digits = re.match(r"[0-7]{1,3}", raw[i + 1:])
            if digits:
                out.append(int(digits.group(0), 8) & 255)
                i += 1 + len(digits.group(0))
                continue
        out += raw[i].encode("utf-8", "surrogateescape")
        i += 1
    return out.decode("utf-8", "surrogateescape")


def added_lines(root, *diff_args):
    out = _git(
        root, "-c", "core.quotepath=off", "diff", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", *diff_args,
    ).stdout.decode("utf-8", "surrogateescape")
    added, path, number, header = {}, None, 0, False
    for line in out.splitlines():
        if line.startswith("diff --git "):
            header, path = True, None
        elif header and line.startswith("+++ "):
            name = _unquote(line[4:].split("\t")[0])
            path = name[2:] if name.startswith("b/") else None
        elif line.startswith("@@"):
            header = False
            found = _HUNK.match(line)
            number = int(found.group(1)) if found else 0
        elif line.startswith("+") and path and number:
            added.setdefault(path, []).append((number, line[1:]))
            number += 1
    return added


def merge_in_progress(root):
    return _git(root, "rev-parse", "-q", "--verify", "MERGE_HEAD", check=False).returncode == 0


def verify_ref(root, ref):
    if ref.startswith("-"):
        raise UserError(f"'{ref}' isn't a commit or branch.")
    done = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", check=False)
    if done.returncode != 0:
        raise UserError(f"'{ref}' isn't a commit or branch in this repository (a shallow clone may not have it).")


def binary_changed(root, *diff_args):
    out = _git(root, "diff", "--numstat", "-z", "--diff-filter=ACMR", *diff_args).stdout.decode("utf-8", "surrogateescape")
    paths = []
    for record in out.split("\0"):
        parts = record.split("\t", 2)
        if len(parts) == 3 and parts[0] == "-" and parts[2]:
            paths.append(parts[2])
    return paths


def staged_bytes(root, path):
    return _git(root, "show", f":{path}", check=False).stdout


def hooks_dir(root):
    out = _git(root, "rev-parse", "--git-path", "hooks").stdout.decode().strip()
    path = Path(out)
    return path if path.is_absolute() else Path(root) / path
