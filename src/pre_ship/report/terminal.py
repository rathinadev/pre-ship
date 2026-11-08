import os
import shutil
import textwrap
from collections import Counter

from .. import PROG, __version__
from ..model import SEVERITIES, severity_rank
from ..text import clean
from . import snippets

_COLORS = {"Critical": "1;31", "High": "31", "Medium": "33", "Low": "34", "Info": "2"}
_KINDS = {
    "code_change": "code change",
    "upgrade_dep": "upgrade a dependency",
    "rebase_image": "rebuild the base image",
    "other": "review",
}
MAX_PLACES = 10
LADDER_LIMIT = 12


class Style:
    def __init__(self, enabled):
        self.enabled = enabled

    def severity(self, severity, text):
        code = _COLORS.get(severity)
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled and code else text

    def dim(self, text):
        return f"\x1b[2m{text}\x1b[0m" if self.enabled else text


def make_style(stream, no_color=False):
    enabled = stream.isatty() and not no_color and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
    return Style(enabled)


def width():
    return shutil.get_terminal_size(fallback=(100, 24)).columns


def _fit(text, size):
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[: max(1, size - 1)] + "…"


def _plural(count, word, many=None):
    return f"{count} {word}" if count == 1 else f"{count} {many or word + 's'}"


def header(report):
    repo = report.repo
    extra = f" (+{_plural(repo.uncommitted, 'uncommitted file')})" if repo.uncommitted else ""
    commit = repo.commit[:7] if repo.commit else "no commits yet"
    showing = "everything" if report.show_all else f"{report.floor.capitalize()} and up, security findings only"
    return [
        f"pre-ship {__version__}   {repo.name} · {repo.branch} · {commit}{extra}",
        f"scope: whole tree, {report.files} files    showing: {showing}",
    ]


def scanner_lines(report):
    lines = []
    for item in report.outcomes:
        head = f"  {item.name:<9} {item.version or '':<9}"
        if item.status == "missing":
            lines.append(f"{head} MISSING")
        elif item.status != "ok":
            lines.append(f"{head} FAILED   {item.detail}")
        else:
            notes = list(item.warnings)
            if item.name == "bandit" and item.info.get("files") == 0:
                notes.append("0 files analysed")
            if item.name == "grype":
                built = item.info.get("database_built", "")
                if report.notes.get("database_update_failed"):
                    notes.append(f"database update failed; using the database built {built}" if built else "database update failed")
                elif built:
                    notes.append(f"database built {built}")
            tail = f"   ({'; '.join(notes)})" if notes else ""
            lines.append(f"{head} ok  {item.seconds:>4.0f}s  {item.info.get('findings', 0):>4} findings{tail}")
    return lines


def summary(report):
    actions = report.actions
    if not actions:
        if report.incomplete:
            return "No actions from the scanners that completed."
        return "No findings." if report.show_all else f"No actions: no findings at {report.floor.capitalize()} or above."
    counts = Counter(action.severity for action in actions)
    parts = " · ".join(f"{counts[name]} {name}" for name in SEVERITIES if counts[name])
    return f"{_plural(len(actions), 'action')} to fix ({_plural(report.shown, 'finding')}):  {parts}"


def hidden_line(report):
    hidden = report.hidden
    parts = []
    if hidden.get("below_floor"):
        label = "Low/Info" if report.floor == "medium" else f"below {report.floor.capitalize()}"
        parts.append(f"{hidden['below_floor']} {label}")
    if hidden.get("code_quality"):
        parts.append(f"{hidden['code_quality']} code-quality")
    if hidden.get("excluded"):
        parts.append(f"{hidden['excluded']} excluded by settings")
    if not parts:
        return ""
    tip = "   (--all shows them)" if hidden.get("below_floor") or hidden.get("code_quality") else ""
    return "Hidden: " + ", ".join(parts) + tip


def where(action):
    if action.kind == "upgrade_dep":
        places = list(action.declared_in)
        return ", ".join(places[:2]) + (f" +{len(places) - 2} more" if len(places) > 2 else "")
    places = action.places
    if not places:
        return ""
    first = f"{places[0][0]}:{places[0][1]}" if places[0][1] else places[0][0]
    return first + (f" +{len(places) - 1} more" if len(places) > 1 else "")


def _detail(action):
    if action.kind == "upgrade_dep":
        ids = list(dict.fromkeys(f.cve for f in action.findings if f.cve))
        shown = ", ".join(ids[:2]) + (f" +{len(ids) - 2} more" if len(ids) > 2 else "")
        suffix = {"verified": " · verified", "not_verified": " · not verified", "none_clean": " · no clean version"}.get(action.upgrade.get("state"), "")
        return f"{_plural(len(ids), 'vulnerability', 'vulnerabilities')}: {shown}{suffix}"
    if action.kind == "rebase_image":
        return f"{_plural(len({f.package_name for f in action.findings}), 'package')}"
    lead = action.lead
    parts = [lead.check_id.rsplit(".", 1)[-1] if lead.check_id else ""]
    if lead.cwe:
        parts.append(lead.cwe.split(":")[0])
    if len(action.places) > 1:
        parts.append(f"{len(action.places)} places")
    return " · ".join(part for part in parts if part)


def table(report, style):
    columns = width()
    where_size = 34
    title_size = max(24, columns - 4 - 10 - where_size - 3)
    lines = [f" {'#':>2}  {'SEVERITY':<9} {'WHAT TO DO':<{title_size}}  WHERE"]
    for number, action in enumerate(report.actions, 1):
        severity = style.severity(action.severity, f"{action.severity.upper():<9}")
        lines.append(f" {number:>2}  {severity} {_fit(action.title, title_size):<{title_size}}  {_fit(where(action), where_size)}")
        lines.append(" " * 14 + style.dim(_fit(_detail(action), columns - 14)))
    return lines


def _title_limit(columns):
    return max(60, columns - 40)


def _field(label, text, columns):
    wrapped = textwrap.wrap(text, max(30, columns - 11)) or [""]
    return [f"{label:<10} {wrapped[0]}"] + [f"{'':<10} {line}" for line in wrapped[1:]]


def _code_detail(action, root, style, columns):
    lead = action.lead
    lines = [f"Rule       {lead.check_id}  ({lead.scanner})" if lead.check_id else f"Scanner    {lead.scanner}"]
    kind = " · ".join(part for part in (lead.cwe, ", ".join(lead.owasp[:1])) if part)
    if kind:
        lines += _field("Type", kind, columns)
    long_title = len(" ".join(action.title.split())) > _title_limit(columns)
    if lead.description and (long_title or " ".join(lead.description.split()) != " ".join(lead.title.split())):
        lines += _field("Why", lead.description.strip(), columns)
    if lead.fix:
        lines += _field("Fix", lead.fix.strip(), columns)
    if lead.references:
        lines += _field("More", ", ".join(lead.references[:2]), columns)
    places = action.places
    lines += ["", _plural(max(len(places), 1), "place")]
    for finding in sorted(action.findings, key=lambda f: (f.file_path, f.line or 0))[:MAX_PLACES]:
        label = f"{finding.file_path}:{finding.line}" if finding.line else finding.file_path or "(no file)"
        lines.append(f"  {label}")
        if not finding.file_path:
            continue
        if snippets.is_secret_rule(finding):
            lines.append(style.dim("      (code hidden: secret rule)"))
            continue
        rows = snippets.excerpt(root, finding)
        for number, text, marked in rows or []:
            lines.append(f"  {'>' if marked else ' '} {number:>4} | {text}")
    if len(action.findings) > MAX_PLACES:
        lines.append(f"  … and {len(action.findings) - MAX_PLACES} more")
    return lines


def _ago(days):
    if days is None:
        return ""
    if days < 60:
        return f"released {days} day{'s' if days != 1 else ''} ago"
    if days < 730:
        return f"released {days // 30} months ago"
    return f"released {days // 365} years ago"


def _ladder(action):
    lines = []
    entries = action.upgrade.get("checked", [])
    for entry in entries[:LADDER_LIMIT]:
        head = f"  {entry['version']:<10}"
        verdict = entry["verdict"]
        if verdict == "vulnerable":
            ids = entry.get("advisories", [])
            more = entry.get("count", 0) - len(ids)
            severity = f" ({entry['severity']})" if entry.get("severity") else ""
            lines.append(f"{head} skipped   still vulnerable: {', '.join(ids)}{f' +{more} more' if more > 0 else ''}{severity}   {', '.join(entry.get('sources', []))}")
        elif verdict in ("yanked", "deprecated"):
            lines.append(f'{head} skipped   {verdict}: "{_fit(clean(entry.get("detail", "")), 70)}"')
        elif verdict == "incompatible":
            lines.append(f"{head} skipped   {entry.get('detail', '')}")
        else:
            release = action.upgrade.get("release", {})
            bits = [_ago(release.get("released_days"))]
            if release.get("requires_python"):
                bits.append(f"needs Python {release['requires_python']}")
            if release.get("engines"):
                bits.append(f"needs Node {release['engines']}")
            bits.append("published with provenance" if release.get("provenance") else "no provenance reported")
            if release.get("young"):
                bits.append("recent release, consider waiting")
            if entry.get("lower_advisories"):
                bits.append(f"{entry['lower_advisories']} lower-severity advisories also exist")
            lines.append(f"{head} clean     " + " · ".join(bit for bit in bits if bit))
    if len(entries) > LADDER_LIMIT:
        lines.append(f"  … and {len(entries) - LADDER_LIMIT} more skipped versions")
    return lines


def _apply_lines(action):
    plan = action.apply
    notes, commands = plan.get("notes", []), plan.get("commands", [])
    if not notes and not commands:
        return []
    items = [note + (", then" if commands and index == len(notes) - 1 else "") for index, note in enumerate(notes)]
    items += [("  " if notes else "") + command for command in commands]
    lines = [f"{'To apply' if index == 0 else '':<10} {item}" for index, item in enumerate(items)]
    lines.append(f"{'Then':<10} {PROG}     (this action should no longer appear)")
    return [""] + lines


def _hash_lines(action):
    rows = action.upgrade.get("release", {}).get("hashes", [])
    lines = []
    for name, value in rows:
        if not value:
            continue
        shown = f"sha256:{value}" if len(value) == 64 and all(c in "0123456789abcdef" for c in value) else value
        lines.append(f"{'Hashes' if not lines else '':<10} {name}  {shown}")
    return lines


def _dependency_detail(action, columns, hashes=False):
    installed = ", ".join(action.installed) or "unknown version"
    where = f", declared in {', '.join(action.declared_in)}" if action.declared_in else ""
    lines = [f"Package    {action.package_name} {installed} ({action.package_type}){where}"]
    seen, rows = set(), []
    for finding in sorted(action.findings, key=lambda f: (severity_rank(f.severity), f.cve)):
        key = (finding.cve, finding.package_version)
        if key in seen:
            continue
        seen.add(key)
        alias = f" ({finding.aliases[0]})" if finding.aliases and finding.aliases[0] != finding.cve else ""
        fixed = f"fixed in {finding.fixed_version}" if finding.fixed_version else "no fix published yet"
        rows.append(f"{finding.cve + alias:<36} {finding.severity:<9} {fixed}")
    for index, row in enumerate(rows):
        lines.append(f"{'Fixes' if index == 0 else '':<10} {row}")
    upgrade = action.upgrade
    state = upgrade.get("state")
    minimum = f"Minimum    {action.minimum}   lowest version that fixes all of them" if action.minimum else f"Minimum    none   {action.minimum_note}".rstrip()
    if state == "not_verified":
        minimum += f"   (not verified: {_fit(clean(upgrade.get('reason', 'the registry check did not run')), 80)})"
    lines.append(minimum)
    if state == "verified":
        lines.append(f"Recommend  {upgrade['recommended']}   lowest published version from {action.minimum} up with no known vulnerability")
    elif state == "none_clean":
        lines.append(f"Recommend  none: {upgrade.get('reason', '')}")
        least = upgrade.get("least_bad")
        if least:
            lines.append(f"{'':<10} Least bad: {least['version']} ({least['count']} {least.get('severity') or 'unrated'} left). Mitigate, or accept the risk in the app.")
    if state in ("verified", "none_clean"):
        lines += [""] + _ladder(action)
    lines += _apply_lines(action)
    if hashes:
        lines += [""] + _hash_lines(action) if _hash_lines(action) else []
    if state in ("verified", "none_clean"):
        note = f'Checked {upgrade.get("checked_at", "")[:10]} against the registry and {" and ".join(upgrade.get("sources", [])) or "advisories"}. "Clean" means no known vulnerability at {upgrade.get("floor", "Medium")} or above.'
        if upgrade.get("stale_seconds"):
            note += f" The registry data is {upgrade['stale_seconds'] // 3600} hours old (network unavailable)."
        lines += ["", note]
        if upgrade.get("problems"):
            lines.append("Note: " + "; ".join(clean(item) for item in upgrade["problems"]))
    return lines


def _image_detail(action):
    seen, lines = set(), []
    for finding in sorted(action.findings, key=lambda f: (severity_rank(f.severity), f.package_name)):
        if finding.package_name in seen:
            continue
        seen.add(finding.package_name)
        fixed = f"fixed in {finding.fixed_version}" if finding.fixed_version else "no fix published yet"
        lines.append(f"{'Packages' if not lines else '':<10} {finding.package_name} {finding.package_version}  {finding.severity}  {fixed}")
    return lines


def action_detail(action, number, total, root, style, hashes=False):
    columns = width()
    title = _fit(action.title, _title_limit(columns))
    top = f"Action {number} of {total} · {action.severity.upper()} · {_KINDS.get(action.kind, 'review')} · {title}"
    lines = [style.severity(action.severity, top), ""]
    if action.kind == "upgrade_dep":
        lines += _dependency_detail(action, columns, hashes)
    elif action.kind == "rebase_image":
        lines += _image_detail(action)
    else:
        lines += _code_detail(action, root, style, columns)
    return lines


def render(report, style, quiet=False, details=False, hashes=False):
    lines = []
    if not quiet:
        lines += header(report) + [""] + scanner_lines(report) + [""]
    lines.append(summary(report))
    if not quiet:
        hidden = hidden_line(report)
        if hidden:
            lines.append(hidden)
        if report.actions:
            lines += [""] + table(report, style)
    if report.incomplete:
        lines += ["", f"Result incomplete: {', '.join(report.incomplete)} did not complete."]
    if details:
        for number, action in enumerate(report.actions, 1):
            lines += ["", ""] + action_detail(action, number, len(report.actions), report.repo.root, style, hashes=hashes)
    elif report.actions and not quiet:
        lines += ["", f"Details and commands: pre-ship show {1}"]
    return "\n".join(lines) + "\n"


def render_hook(report, fail_on=""):
    actions = report.actions
    counts = Counter(action.severity for action in actions)
    parts = ", ".join(f"{counts[name]} {name}" for name in SEVERITIES if counts[name])
    limit = severity_rank(fail_on.capitalize()) if fail_on else None
    blocked = [a for a in actions if limit is not None and severity_rank(a.severity) <= limit]
    if report.incomplete:
        ending = f"Result incomplete: {', '.join(report.incomplete)} did not complete. Push continues."
    elif blocked:
        ending = f"Push blocked: {_plural(len(blocked), 'action')} at {fail_on.capitalize()} or above."
    elif fail_on:
        ending = f"Nothing at {fail_on.capitalize()} or above. Push continues."
    else:
        ending = "Report only, push continues."
    if not actions:
        return f"{PROG}: no actions at {report.floor.capitalize()} or above. {ending}\n"
    lines = [f"{PROG}: {_plural(len(actions), 'action')} ({parts}). {ending}"]
    for number, action in enumerate(actions[:10], 1):
        places = f" ({len(action.places)} places)" if action.kind != "upgrade_dep" and len(action.places) > 1 else ""
        lines.append(f"  {number:>2} {action.severity:<8}  {_fit(action.title, 70)}{places}")
    if len(actions) > 10:
        lines.append(f"  … and {len(actions) - 10} more")
    lines.append(f"Full detail: {PROG} show 1")
    return "\n".join(lines) + "\n"
