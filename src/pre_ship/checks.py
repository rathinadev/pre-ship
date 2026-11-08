import json
import sys
from dataclasses import asdict, replace

from . import PROG, blocking, git, hardcoded
from . import config as settings
from .errors import UserError
from .text import clean

LIMIT = 20
LABEL = {"email-in-source": "email", "url-in-source": "url", "url-with-credentials": "url with credentials"}


def _text(matches, scope, staged):
    if not matches:
        return f"{PROG}: no hardcoded emails or URLs in {scope}.\n"
    unit = "value" if len(matches) == 1 else "values"
    lines = [f"{PROG}: {len(matches)} hardcoded {unit} in {scope}"]
    shown = matches[:LIMIT]
    width = max(len(f"{item.file}:{item.line}") for item in shown)
    for item in shown:
        value = "<hidden>" if item.rule == "url-with-credentials" else clean(item.value)[:90]
        lines.append(f"  {item.file + ':' + str(item.line):<{width}}  {LABEL[item.rule]:<20}  {value}")
    if len(matches) > LIMIT:
        lines.append(f"  ... and {len(matches) - LIMIT} more")
    lines += [
        "Move them to configuration or environment variables. If one is intentional, put \"pre-ship-allow\" in a",
        "comment on that line, or list its domain under [hardcoded] allow_domains in .pre-ship.toml.",
    ]
    if staged:
        lines.append("To skip this check once: git commit --no-verify")
    return "\n".join(lines) + "\n"


def _binary_hits(root, rules, diff_args, staged):
    found = []
    for name in git.binary_changed(root, *diff_args):
        if hardcoded.skipped(name, rules):
            continue
        data = git.staged_bytes(root, name) if staged else (root / name).read_bytes() if (root / name).is_file() else b""
        lines = hardcoded.lines_from_bytes(data)
        if lines:
            found += hardcoded.find(name, lines, rules)
    return found


def _run(path, everything, since, fmt, warn, exclude, strict):
    root = git.repo_root(path)
    config, warnings = settings.load(root)
    for warning in warnings:
        print(f"{PROG}: warning: {warning}", file=sys.stderr)
    rules = hardcoded.Settings.from_config(config)
    rules = replace(rules, exclude=rules.exclude + tuple(exclude), strict=rules.strict or strict)
    why = {}
    staged = not everything and not since
    if staged and git.merge_in_progress(root):
        print(f"{PROG}: a merge is being completed; the merged commits were checked on their own branches, so nothing is checked here.", file=sys.stderr)
        return 0
    if everything:
        matches, scope = hardcoded.scan_files(root, git.scan_files(root), rules, why), "the whole repository"
    elif since:
        git.verify_ref(root, since)
        matches, scope = hardcoded.scan_added(git.added_lines(root, since), rules, root) + _binary_hits(root, rules, (since,), False), f"the changes since {since}"
    else:
        matches, scope = hardcoded.scan_added(git.added_lines(root, "--cached"), rules, root) + _binary_hits(root, rules, ("--cached",), True), "the staged changes"
    if fmt == "json":
        print(json.dumps({"scope": scope, "count": len(matches), "matches": [asdict(item) for item in matches]}, indent=2))
    else:
        sys.stdout.write(_text(matches, scope, staged))
        if why:
            print(f"{PROG}: not read: " + ", ".join(f"{count} {reason}" for reason, count in sorted(why.items())) + " file(s).", file=sys.stderr)
    if matches and not warn:
        blocking.mark()
        return 1
    return 0


def run(path=".", everything=False, since=None, fmt="table", warn=False, hook=False, exclude=(), strict=False):
    try:
        return _run(path, everything, since, fmt, warn, exclude, strict)
    except UserError as err:
        if not hook:
            raise
        print(f"{PROG}: {err}\n{PROG}: skipping the check; the commit continues.", file=sys.stderr)
        return 0
