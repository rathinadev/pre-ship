import hashlib
import json
import os
import time
from dataclasses import asdict, fields
from pathlib import Path
from urllib.parse import quote

from .actions import Action
from .errors import UserError
from .git import Repo
from .model import Finding
from .report.data import Report
from .scanners import Outcome

VERSION = 1
MAX_AGE_DAYS = 7
TTL = 24 * 3600


def _path(home, root):
    digest = hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()[:16]
    return Path(home) / "reports" / f"{digest}.json"


def _restore(cls, data):
    values = {}
    for item in fields(cls):
        if item.name in data:
            value = data[item.name]
            values[item.name] = tuple(value) if item.type is tuple and isinstance(value, list) else value
    return cls(**values)


def _write(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def save(home, report):
    _write(_path(home, report.repo.root), json.dumps({"version": VERSION, **asdict(report)}, default=str))
    _write(Path(home) / "reports" / "last.txt", str(report.repo.root))


def last_root(home):
    try:
        root = Path((Path(home) / "reports" / "last.txt").read_text(encoding="utf-8").strip())
    except OSError:
        return None
    return root if root.is_dir() else None


def load(home, root):
    path = _path(home, root)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise UserError("no scan report found for this repository; run pre-ship first") from None
    except (OSError, ValueError):
        raise UserError("the saved report couldn't be read; run pre-ship again") from None
    if data.get("version") != VERSION:
        raise UserError("the saved report is from a different version; run pre-ship again")
    repo = _restore(Repo, {**data["repo"], "root": Path(data["repo"]["root"])})
    actions = []
    for item in data["actions"]:
        findings = [_restore(Finding, found) for found in item["findings"]]
        actions.append(_restore(Action, {**item, "findings": findings}))
    return Report(
        repo=repo, files=data["files"], floor=data["floor"], show_all=data["show_all"],
        outcomes=[_restore(Outcome, item) for item in data["outcomes"]],
        shown=data["shown"], hidden=data["hidden"], actions=actions,
        created=data.get("created", ""), notes=data.get("notes", {}),
    )


def registry_load(home, ecosystem, name, fetch, refresh=False):
    path = Path(home) / "registry" / ecosystem / (quote(name, safe="") + ".json")
    cached, age = None, 0
    try:
        cached = json.loads(path.read_text(encoding="utf-8"))
        age = max(0, int(time.time() - path.stat().st_mtime))
    except (OSError, ValueError):
        cached = None
    if cached is not None and not refresh and age < TTL:
        return cached, 0
    try:
        data = fetch()
    except UserError:
        if cached is not None:
            return cached, age
        raise
    try:
        _write(path, json.dumps(data))
    except OSError:
        pass
    return data, 0


def purge(home):
    cutoff = time.time() - MAX_AGE_DAYS * 86400
    for path in list((Path(home) / "reports").glob("*.json")) + list((Path(home) / "registry").glob("*/*.json")):
        try:
            if path.stat().st_mtime < cutoff:
                path.unlink()
        except OSError:
            pass
