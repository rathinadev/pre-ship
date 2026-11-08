import argparse
import os
import sys
from pathlib import Path

from . import PROG, __version__, bootstrap, checks, hook, overrides, scan, upgrade
from .banner import NOTICE, banner, wanted
from .config import SEVERITIES, scanner_home
from .errors import UserError
from .scanners import build, check

COMMANDS = (
    ("scan", "scan this repository and show the actions (the default)"),
    ("show", "show one action from the last scan in full"),
    ("check", "check staged changes for hardcoded emails and URLs"),
    ("overrides", "list the ways to skip checks and which are in effect here"),
    ("install-hook", "run pre-ship before every git push or commit"),
    ("uninstall-hook", "remove the pre-push or pre-commit hook"),
    ("setup", "install or repair Semgrep, Bandit and Grype"),
    ("upgrade", "check for a newer release and show how to install it"),
    ("version", "show the version, the scanners and the vulnerability database"),
)

SCAN_EPILOG = f"""\
examples:
  {PROG}                        scan this repository
  {PROG} /path/to/repo          scan another repository
  {PROG} --all --details        show everything, every action in full
  {PROG} scan --severity high   show only High and Critical
  {PROG} --format markdown      a table to paste into a pull request
"""


def _description():
    lines = "\n".join(f"  {name:<16} {text}" for name, text in COMMANDS)
    return (
        "Scans the current working tree before you push, groups the findings into actions\n"
        "and shows what to fix, and checks what you commit for hardcoded emails and URLs.\n"
        f"\ncommands:\n{lines}\n"
    )


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        # Python 3.14 colours help by default; this tool's output is plain.
        if sys.version_info >= (3, 14):
            kwargs.setdefault("color", False)
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def print_help(self, file=None):
        out = file or sys.stdout
        if self.prog == PROG and wanted(out):
            out.write(banner(__version__) + "\n")
        super().print_help(out)


def _level(value):
    value = value.strip().lower()
    if value not in SEVERITIES:
        raise argparse.ArgumentTypeError(f"must be one of {', '.join(SEVERITIES)}")
    return value


def _add_scan(commands):
    raw = argparse.RawDescriptionHelpFormatter
    parser = commands.add_parser(
        "scan", usage=f"{PROG} scan [PATH] [options]", formatter_class=raw, epilog=SCAN_EPILOG,
        description=(
            "Runs Semgrep, Bandit and Grype, and a built-in check for hardcoded emails and URLs, on\n"
            "the whole working tree and shows the findings as actions. Every scanner always runs in\n"
            "full; the options below change only what is shown or written.\n"
        ),
    )
    parser.add_argument("path", nargs="?", default=".", help=argparse.SUPPRESS)
    display = parser.add_argument_group("display")
    display.add_argument("--severity", metavar="LEVEL", type=_level, help="lowest severity to show: critical, high, medium (default), low, info")
    display.add_argument("--all", action="store_true", help="also show Low/Info and code-quality findings")
    display.add_argument("--details", action="store_true", help="print every action in full")
    display.add_argument("--no-color", action="store_true", help="plain output")
    output = parser.add_argument_group("output")
    output.add_argument("--format", dest="fmt", choices=("table", "json", "markdown"), default="table", help="table (default), json or markdown")
    output.add_argument("--output", metavar="FILE", help="write the report to FILE instead of the terminal")
    output.add_argument("--out", metavar="DIR", help="also keep the raw scanner output")
    output.add_argument("--quiet", action="store_true", help="print only the summary line")
    parser.add_argument("--hook", action="store_true", help=argparse.SUPPRESS)
    upgrades = parser.add_argument_group("upgrade versions")
    upgrades.add_argument("--verify", action=argparse.BooleanOptionalAction, default=None, help="check recommended versions against PyPI / npm (default: on, off in the hook)")
    upgrades.add_argument("--refresh", action="store_true", help="ignore the 24-hour cache of registry data")
    upgrades.add_argument("--hashes", action="store_true", help="print file hashes for the recommended versions")
    status = parser.add_argument_group("exit status", "0 completed   1 an action reached --fail-on   2 the scan could not be completed")
    status.add_argument("--fail-on", metavar="LEVEL", type=_level, help="exit 1 if any action is at or above LEVEL (default: never)")


def _add_show(commands):
    parser = commands.add_parser(
        "show", usage=f"{PROG} show N [PATH] [options]",
        description="Shows one action from the last scan of this repository in full.",
    )
    parser.add_argument("number", metavar="N", type=int, help="the action number from the table")
    parser.add_argument("path", nargs="?", default=None, help="the repository (default: the one you are in, else the last one scanned)")
    parser.add_argument("--no-color", action="store_true", help="plain output")
    parser.add_argument("--hashes", action="store_true", help="print file hashes for the recommended version")


def _add_hooks(commands):
    install = commands.add_parser(
        "install-hook", usage=f"{PROG} install-hook [PATH] [--blocking | --pre-commit [--warn]]",
        description="Installs a git hook: by default a pre-push hook that runs a scan, or with --pre-commit a pre-commit hook that checks staged changes for hardcoded emails and URLs.",
    )
    install.add_argument("path", nargs="?", default=".", help=argparse.SUPPRESS)
    install.add_argument("--pre-commit", action="store_true", help="install a pre-commit hook that blocks a commit adding a hardcoded email address or URL")
    install.add_argument("--warn", action="store_true", help="with --pre-commit: report only, never block the commit")
    install.add_argument("--blocking", action="store_true", help="stop the push when an action is High or Critical (default: report only)")
    remove = commands.add_parser("uninstall-hook", usage=f"{PROG} uninstall-hook [PATH] [--pre-commit]", description="Removes the hook that install-hook created (the pre-push hook, or the pre-commit hook with --pre-commit).")
    remove.add_argument("path", nargs="?", default=".", help=argparse.SUPPRESS)
    remove.add_argument("--pre-commit", action="store_true", help="remove the pre-commit hook instead of the pre-push hook")
    listing = commands.add_parser(
        "overrides", usage=f"{PROG} overrides [PATH] [--format table|json]",
        description="Lists the ways to skip or override the checks, and which overrides are in effect in this repository: skip settings, hooks, changed settings and the markers in the code.",
    )
    listing.add_argument("path", nargs="?", default=".", help=argparse.SUPPRESS)
    listing.add_argument("--format", dest="fmt", choices=("table", "json"), default="table", help="table (default) or json")
    check = commands.add_parser(
        "check", usage=f"{PROG} check [PATH] [--staged | --all | --since REF] [options]",
        description="Checks for hardcoded email addresses and URLs. By default it looks only at the lines added in the staged changes, which is fast enough for a pre-commit hook.",
    )
    check.add_argument("path", nargs="?", default=".", help=argparse.SUPPRESS)
    scope = check.add_mutually_exclusive_group()
    scope.add_argument("--staged", action="store_true", help="the lines added in the staged changes (default)")
    scope.add_argument("--all", action="store_true", help="every file in the repository")
    scope.add_argument("--since", metavar="REF", help="the lines changed since a commit or branch, for example origin/main")
    check.add_argument("--format", dest="fmt", choices=("table", "json"), default="table", help="table (default) or json")
    check.add_argument("--exclude", metavar="PATTERN", action="append", default=[], help="skip paths matching PATTERN, for example tests/ or *.json (repeatable)")
    check.add_argument("--strict", action="store_true", help="check everything: comments, docs, test files, lockfiles, generated and vendored folders")
    check.add_argument("--warn", action="store_true", help="report but always exit 0")
    check.add_argument("--hook", action="store_true", help=argparse.SUPPRESS)


def _add_maintenance_commands(commands):
    setup = commands.add_parser(
        "setup", usage=f"{PROG} setup [--repair]",
        description="Installs Semgrep, Bandit and Grype in ~/.pre-ship at the pinned versions. A scan does this on its own the first time.",
    )
    setup.add_argument("--repair", action="store_true", help="reinstall even if the scanners look up to date")
    commands.add_parser(
        "upgrade", usage=f"{PROG} upgrade",
        description="Checks PyPI for a newer release and shows how to install it.",
    )


def build_parser():
    parser = Parser(
        prog=PROG,
        usage=f"{PROG} [-h] [--version] <command> [options]",
        description=_description(),
        epilog=f"Run '{PROG} <command> --help' for the options of a command.\n\n{NOTICE}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="store_true", help="show the version and exit")
    commands = parser.add_subparsers(dest="command", metavar="<command>", help=argparse.SUPPRESS, prog=PROG)
    _add_scan(commands)
    _add_show(commands)
    _add_hooks(commands)
    _add_maintenance_commands(commands)
    commands.add_parser("version", description="Shows the version, the scanners and the vulnerability database.")
    return parser


def _show_version():
    out = sys.stdout
    if wanted(out):
        out.write(banner(__version__) + "\n")
    out.write(f"{PROG} {__version__}\n{NOTICE}\n\n")
    out.write(f"{'scanners':<18}version\n")
    for item in check(build(scanner_home())):
        installed = "not installed yet" if item.missing else (item.version or "unknown")
        line = f"  {item.name:<16}{installed:<12}"
        if item.differs:
            line += f" (this release expects {item.expected})"
        if item.name == "grype" and not item.missing:
            built = item.scanner.database_built()
            line += f"  database built {built}" if built else "  database not downloaded yet"
        out.write(line.rstrip() + "\n")
    return 0


def _with_default_command(argv):
    if not argv:
        return ["scan"]
    first = argv[0]
    if first in ("-h", "--help", "--version") or first in {name for name, _ in COMMANDS}:
        return argv
    if first.startswith("-"):
        return ["scan", *argv]
    if Path(first).expanduser().is_dir():
        if len(argv) > 1 and argv[1] in {name for name, _ in COMMANDS}:
            return [argv[1], *argv[2:], first]
        return ["scan", *argv]
    return argv


def _lenient_streams():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv=None):
    if sys.platform not in ("darwin", "linux"):
        print(f"{PROG}: runs on macOS and Linux; Windows isn't supported yet (this is {sys.platform}).", file=sys.stderr)
        return 2
    _lenient_streams()
    argv = _with_default_command(sys.argv[1:] if argv is None else list(argv))
    args = build_parser().parse_args(argv)
    skip = os.environ.get("PRE_SHIP_SKIP", "").strip().lower()
    if skip not in ("", "0", "false", "no", "off") and args.command in ("scan", "check"):
        print(f"{PROG}: skipped because PRE_SHIP_SKIP is set.", file=sys.stderr)
        return 0
    try:
        if args.version or args.command == "version":
            return _show_version()
        if args.command == "scan":
            return scan.run(
                args.path, severity=args.severity, show_all=args.all, details=args.details,
                no_color=args.no_color, quiet=args.quiet, fail_on=args.fail_on, out=args.out,
                fmt=args.fmt, output=args.output, hook=args.hook,
                verify=args.verify, refresh=args.refresh, hashes=args.hashes,
            )
        if args.command == "show":
            return scan.show(args.number, args.path, no_color=args.no_color, hashes=args.hashes)
        if args.command == "install-hook":
            print(hook.install(args.path, blocking=args.blocking, stage="commit" if args.pre_commit else "push", warn=args.warn))
            return 0
        if args.command == "uninstall-hook":
            print(hook.uninstall(args.path, stage="commit" if args.pre_commit else "push"))
            return 0
        if args.command == "check":
            return checks.run(args.path, everything=args.all, since=args.since, fmt=args.fmt, warn=args.warn, hook=args.hook, exclude=args.exclude, strict=args.strict)
        if args.command == "overrides":
            return overrides.run(args.path, args.fmt)
        if args.command == "setup":
            changed = bootstrap.ensure(scanner_home(), force=args.repair)
            if not changed:
                print("The scanners are installed and up to date.")
            return 0
        return upgrade.run()
    except UserError as err:
        print(f"{PROG}: error: {err}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except OSError as err:
        where = f": {err.filename}" if err.filename else ""
        print(f"{PROG}: error: {err.strerror or err}{where}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except Exception as err:
        if os.environ.get("PRE_SHIP_DEBUG"):
            raise
        print(f"{PROG}: error: unexpected {type(err).__name__}: {err}. Run with PRE_SHIP_DEBUG=1 for the details.", file=sys.stderr)
        return 2
