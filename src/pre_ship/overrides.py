import json
import os
import re
import subprocess
import sys

from . import PROG, git, hardcoded
from . import config as settings
from .errors import UserError
from .hook import STAGES, _marker

DOC = "https://github.com/rathinadev/pre-ship/blob/main/docs/overrides.md"
NATIVE = re.compile(r"#\s*nosec\b|nosemgrep\b", re.IGNORECASE)
LIMIT = 25
GUIDE = (
    ("Skip every check", (
        "git commit --no-verify / git push --no-verify          skip the hooks once",
        "PRE_SHIP_SKIP=1 git commit ...                      skip once (also works for scan and check in CI)",
        "git config pre-ship.skip true                       skip in this clone (--global for every clone)",
        "pre-ship uninstall-hook [--pre-commit]               remove the hook",
    )),
    ("Hardcoded emails and URLs", (
        "# pre-ship-allow                                         on the line (any comment style); : email or : url for one kind",
        "# pre-ship-allow-next-line                               on the line above",
        "# pre-ship-allow-file                                    in a file's first ten lines",
        "[hardcoded] allow_domains / allow_emails / allow_urls / exclude   in .pre-ship.toml",
        "pre-ship check --exclude PATTERN                     for one run",
    )),
    ("Findings from Semgrep and Bandit", (
        "# nosemgrep: rule-id      /      # nosec                 on the line, read by the scanners themselves",
        "exclude = [...] in .pre-ship.toml                    hides results under those paths (display only, counted as hidden)",
        "--severity LEVEL / --all                                what is shown",
    )),
    ("Vulnerable dependencies", (
        "there is no per-advisory ignore; upgrade to the verified version, or hide a whole lockfile with exclude",
    )),
)


def _changed(value, default):
    if isinstance(value, (list, tuple)):
        return tuple(value) != tuple(default)
    return value != default


def _config_values(config):
    flat = {}
    for key, (_, default, _) in settings.SPEC.items():
        value = config
        for part in key.split("."):
            value = getattr(value, part)
        if _changed(value, default):
            flat[key] = list(value) if isinstance(value, tuple) else value
    return flat


def _git_skip(root):
    cmd = ["git"] + (["-C", str(root)] if root else []) + ["config", "--show-scope", "--get", "pre-ship.skip"]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0 or not done.stdout.strip():
        return None
    scope, _, value = done.stdout.strip().partition("\t")
    return {"scope": scope, "value": value}


def _hooks(root):
    found = {}
    for stage, name in STAGES.items():
        target = git.hooks_dir(root) / name
        if not target.exists():
            continue
        text = target.read_text(encoding="utf-8", errors="replace")
        if _marker(stage) not in text:
            found[name] = "not ours"
        elif stage == "commit":
            found[name] = "report only" if "--warn" in text else "blocks a commit that adds a hardcoded email or URL"
        else:
            found[name] = "blocks on High or Critical" if "--fail-on high" in text else "report only"
    return found


def _markers(root):
    allow, native = [], 0
    for path in git.scan_files(root):
        if hardcoded.SKIP_PATH.search(path):
            continue
        for number, text in hardcoded.read_lines(root, path):
            if hardcoded.MARK.search(text) or hardcoded.FILE_MARK.search(text):
                allow.append({"file": path, "line": number, "text": text.strip()[:100]})
            elif NATIVE.search(text):
                native += 1
    return allow, native


def gather(path):
    try:
        root = git.repo_root(path)
    except UserError:
        root = None
    info = {"repository": str(root) if root else None, "environment": {k: os.environ[k] for k in ("PRE_SHIP_SKIP", "PRE_SHIP_HOOK_TIMEOUT", "PRE_SHIP_DEBUG") if k in os.environ}}
    info["git_config_skip"] = _git_skip(root)
    if root:
        config, _ = settings.load(root)
        info["hooks"] = _hooks(root)
        info["settings_changed_from_defaults"] = _config_values(config)
        allow, native = _markers(root)
        info["allow_markers"], info["scanner_markers"] = allow, native
    return info


def _text(info):
    out = [f"{PROG}: overrides", ""]
    for title, rows in GUIDE:
        out += [title] + [f"  {row}" for row in rows] + [""]
    out.append("In effect here" + (f" ({info['repository']})" if info["repository"] else " (not inside a git repository)"))
    env = info["environment"]
    out.append("  environment: " + (", ".join(f"{k}={v}" for k, v in env.items()) if env else "nothing set"))
    skip = info["git_config_skip"]
    out.append("  git config pre-ship.skip: " + (f"{skip['value']} ({skip['scope']})" if skip else "not set"))
    if info["repository"]:
        hooks = info["hooks"]
        out.append("  hooks: " + ("; ".join(f"{name}: {mode}" for name, mode in hooks.items()) if hooks else "none installed"))
        changed = info["settings_changed_from_defaults"]
        out.append("  settings changed from the defaults: " + ("none" if not changed else ""))
        out += [f"    {key} = {value!r}" for key, value in changed.items()]
        marks = info["allow_markers"]
        out.append(f"  pre-ship-allow markers in the code: {len(marks)}; nosec/nosemgrep comments: {info['scanner_markers']}")
        out += [f"    {item['file']}:{item['line']}  {item['text']}" for item in marks[:LIMIT]]
        if len(marks) > LIMIT:
            out.append(f"    ... and {len(marks) - LIMIT} more (use --format json for all)")
    out += ["", f"Details: {DOC}"]
    return "\n".join(out) + "\n"


def run(path=".", fmt="table"):
    info = gather(path)
    sys.stdout.write(json.dumps(info, indent=2) + "\n" if fmt == "json" else _text(info))
    return 0
