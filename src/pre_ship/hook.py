import os
import shlex
import stat
import sys

from . import PROG, git
from .errors import UserError

STAGES = {"push": "pre-push", "commit": "pre-commit"}
STUB_VERSION = 2


def _marker(stage):
    return f"# {PROG} {STAGES[stage]} hook"


def _python():
    return os.path.abspath(sys.executable)


def _stub(python, stage, blocking, warn):
    flag = " --pre-commit" if stage == "commit" else ""
    lines = [
        "#!/bin/sh",
        f"{_marker(stage)} (v{STUB_VERSION}). Remove it with: {PROG} uninstall-hook{flag}",
        '# Skip once: PRE_SHIP_SKIP=1 git ...   Skip in this clone: git config pre-ship.skip true',
        'case "$(printf %s "${PRE_SHIP_SKIP:-}" | tr A-Z a-z)" in',
        '  ""|0|false|no|off) ;;',
        f'  *) echo "{PROG}: skipped because PRE_SHIP_SKIP is set." >&2; exit 0 ;;',
        "esac",
        'if [ "$(git config --bool pre-ship.skip 2>/dev/null)" = "true" ]; then',
        f'  echo "{PROG}: skipped because pre-ship.skip is true in the git config." >&2',
        "  exit 0",
        "fi",
        f"PYTHON={shlex.quote(python)}",
        'if [ ! -x "$PYTHON" ]; then',
        f'  echo "{PROG}: python not found at $PYTHON (was {PROG} uninstalled?); skipping the check." >&2',
        "  exit 0",
        "fi",
        'run() { "$PYTHON" -m pre_ship.hookrun "$@"; }',
    ]
    if stage == "commit":
        command = "run check --staged --hook" + (" --warn" if warn else "") + " < /dev/null"
        blocks = not warn
    else:
        command = "run scan --hook" + (" --fail-on high" if blocking else "") + " < /dev/null"
        blocks = blocking
    lines += [
        "# Only a real finding writes to this file, so a crash that exits 1 can never block.",
        'BLOCKED=$(mktemp 2>/dev/null) || BLOCKED=',
        "PRE_SHIP_BLOCKED_FILE=$BLOCKED; export PRE_SHIP_BLOCKED_FILE",
        command,
        "status=$?",
        'blocked=1; if [ -n "$BLOCKED" ]; then blocked=0; [ -s "$BLOCKED" ] && blocked=1; rm -f "$BLOCKED"; fi',
    ]
    if blocks:
        lines.append('[ "$status" -eq 1 ] && [ "$blocked" -eq 1 ] && exit 1')
    lines += [
        f'[ "$status" -eq 127 ] && echo "{PROG}: could not start the check; it was skipped." >&2',
        "exit 0",
    ]
    return "\n".join(lines) + "\n"


def _path(root, stage):
    return git.hooks_dir(root) / STAGES[stage]


def _shown(target, root):
    try:
        return str(target.relative_to(root))
    except ValueError:
        return str(target)


def install(path=".", blocking=False, stage="push", warn=False):
    root = git.repo_root(path)
    target = _path(root, stage)
    if target.exists() and _marker(stage) not in target.read_text(encoding="utf-8", errors="replace"):
        raise UserError(f"{_shown(target, root)} already exists and isn't a {PROG} hook; it was left unchanged")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(_stub(_python(), stage, blocking, warn), encoding="utf-8")
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    if stage == "commit":
        mode = "report only, the commit always continues" if warn else "blocks a commit that adds a hardcoded email address or URL"
    else:
        mode = "blocks a push with Critical or High actions" if blocking else "report only, the push always continues"
    return f"Installed the {STAGES[stage]} hook at {_shown(target, root)} ({mode})."


def uninstall(path=".", stage="push"):
    root = git.repo_root(path)
    target = _path(root, stage)
    if not target.exists():
        return f"There is no {STAGES[stage]} hook to remove."
    if _marker(stage) not in target.read_text(encoding="utf-8", errors="replace"):
        raise UserError(f"{_shown(target, root)} isn't a {PROG} hook; it was left unchanged")
    target.unlink()
    return f"Removed the {STAGES[stage]} hook at {_shown(target, root)}."
