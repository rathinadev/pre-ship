import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import PROG, blocking, bootstrap, cache, filters, git, parsers, runner
from . import apply as apply_commands
from . import config as settings
from .actions import group
from .errors import UnreadableOutput, UserError
from .model import severity_rank
from .registry import verify as registry
from .report import json_out, markdown, terminal
from .report.data import Report
from .scanners import Grype, build


def _exit_code(report, fail_on):
    if report.incomplete:
        return 2
    if fail_on:
        limit = severity_rank(fail_on.capitalize())
        if any(severity_rank(action.severity) <= limit for action in report.actions):
            return 1
    return 0


def _verify_enabled(config, flag, hook):
    if flag is not None:
        return flag
    if config.registry.verify == "always":
        return True
    if config.registry.verify == "never":
        return False
    return not hook


def run(path=".", severity=None, show_all=False, details=False, no_color=False, quiet=False, fail_on=None, out=None,
        fmt="table", output=None, hook=False, verify=None, refresh=False, hashes=False):
    repo = git.describe(path)
    config, warnings = settings.load(repo.root, overrides={"severity": severity, "fail_on": fail_on})
    for warning in warnings:
        print(f"{PROG}: warning: {warning}", file=sys.stderr)

    home = settings.scanner_home()
    try:
        bootstrap.ensure(home)
    except UserError as err:
        if not hook:
            raise
        print(f"{PROG}: {err}\n{PROG}: skipping the check; the push continues.", file=sys.stderr)
        return 0
    scanners = build(home, config)
    missing = [item.name for item in scanners if not item.locate()]
    if missing:
        raise UserError(f"{', '.join(missing)} not found after setup; run '{PROG} setup --repair'.")

    grype = next(item for item in scanners if isinstance(item, Grype))
    updated, _ = grype.update_database()
    files = git.scan_files(repo.root)
    ignored = git.ignored_dirs(repo.root)

    keep = Path(out).expanduser() if out else None
    if keep:
        try:
            keep.mkdir(parents=True, exist_ok=True)
        except OSError as err:
            raise UserError(f"couldn't create {out} ({err.strerror})") from None
    work = keep or Path(tempfile.mkdtemp(prefix="pre-ship-"))
    try:
        jobs = [(item.name, lambda item=item: item.run(repo.root, work, ignored)) for item in scanners]
        results = runner.run_all(jobs)
        outcomes = [results[item.name] for item in scanners]
        findings = []
        for outcome in outcomes:
            if outcome.status != "ok":
                continue
            try:
                data = json.loads(Path(outcome.path).read_text(encoding="utf-8"))
                findings += parsers.parse(outcome.name, data, repo.root)
            except UnreadableOutput as err:
                outcome.status, outcome.detail = "failed", str(err)
    finally:
        if not keep:
            shutil.rmtree(work, ignore_errors=True)

    shown, hidden = filters.select(findings, config.severity, show_all, config.exclude)
    actions = group(shown, repo.name, repo.branch)
    if _verify_enabled(config, verify, hook) and any(action.kind == "upgrade_dep" for action in actions):
        check_dir = Path(tempfile.mkdtemp(prefix="pre-ship-check-"))
        try:
            with runner.Status(["registry"], label="checking upgrade versions"):
                registry.run(actions, config, repo.root, home, grype, check_dir, refresh=refresh)
        finally:
            shutil.rmtree(check_dir, ignore_errors=True)
    for action in actions:
        action.apply = apply_commands.build(action, repo.root)

    report = Report(
        repo=repo, files=len(files), floor=config.severity, show_all=show_all, outcomes=outcomes,
        shown=len(shown), hidden=hidden, actions=actions,
        created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        notes={"database_update_failed": not updated},
    )
    try:
        cache.purge(home)
        cache.save(home, report)
    except OSError as err:
        print(f"{PROG}: warning: couldn't save the report for 'show' ({err.strerror}).", file=sys.stderr)

    if hook:
        text = terminal.render_hook(report, config.fail_on)
    elif fmt == "json":
        text = json_out.render(report)
    elif fmt == "markdown":
        text = markdown.render(report)
    else:
        style = terminal.Style(False) if output else terminal.make_style(sys.stdout, no_color)
        text = terminal.render(report, style, quiet=quiet, details=details, hashes=hashes)
    if output:
        try:
            Path(output).expanduser().write_text(text, encoding="utf-8")
        except OSError as err:
            raise UserError(f"couldn't write {output} ({err.strerror})") from None
    else:
        sys.stdout.write(text)
    code = _exit_code(report, config.fail_on)
    if code == 1:
        blocking.mark()
    return code


def show(number, path=None, no_color=False, hashes=False):
    home = settings.scanner_home()
    try:
        root = git.repo_root(path or ".")
    except UserError:
        root = None if path else cache.last_root(home)
        if root is None:
            raise
        print(f"{PROG}: note: not inside a git repository; showing the last scan, of {root}.", file=sys.stderr)
    report = cache.load(home, root)
    total = len(report.actions)
    if not 1 <= number <= total:
        raise UserError(f"action {number} doesn't exist; the last scan found {total}")
    if git.commit(root) != report.repo.commit:
        print(f"{PROG}: note: this report is from commit {report.repo.commit[:7]}; run {PROG} again for the current tree.", file=sys.stderr)
    style = terminal.make_style(sys.stdout, no_color)
    lines = terminal.action_detail(report.actions[number - 1], number, total, report.repo.root, style, hashes=hashes)
    sys.stdout.write("\n".join(lines) + "\n")
    return 0
