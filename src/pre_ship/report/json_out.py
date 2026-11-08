import json
from collections import Counter

from .. import PROG, __version__
from ..model import SEVERITIES

SCHEMA_VERSION = 1
_REGISTRY_ECOSYSTEMS = {"python", "pip", "pypi", "npm"}


def _scanner(item):
    entry = {
        "name": item.name, "version": item.version or None, "status": item.status,
        "seconds": round(item.seconds), "findings": item.info.get("findings"),
        "warnings": list(item.warnings),
    }
    if item.detail:
        entry["detail"] = item.detail
    if item.info.get("database_built"):
        entry["database_built"] = item.info["database_built"]
    return entry


def _finding(finding):
    return {
        "fingerprint": finding.fingerprint, "scanner": finding.scanner, "severity": finding.severity,
        "rule": finding.check_id or None, "file": finding.file_path or None, "line": finding.line,
        "cve": finding.cve or None, "aliases": list(finding.aliases),
        "package": finding.package_name or None, "installed": finding.package_version or None,
        "fixed_in": finding.fixed_version or None,
    }


def _upgrade(action):
    state = action.upgrade.get("state")
    if not state:
        state = "not_verified" if action.package_type in _REGISTRY_ECOSYSTEMS else "not_applicable"
    return {
        "minimum": action.minimum or None, "recommended": action.upgrade.get("recommended"),
        "state": state, "checked": action.upgrade.get("checked", []), "apply": action.apply.get("commands", []),
    }


def _action(rank, action):
    entry = {"id": action.id, "rank": rank, "kind": action.kind, "severity": action.severity, "title": action.title}
    if action.kind == "upgrade_dep":
        entry["package"] = {
            "name": action.package_name, "ecosystem": action.package_type,
            "installed": list(action.installed), "declared_in": list(action.declared_in),
        }
        entry["upgrade"] = _upgrade(action)
    elif action.kind == "code_change":
        lead = action.lead
        entry["rule"] = {
            "id": action.check_id, "scanner": action.scanner, "cwe": lead.cwe or None,
            "owasp": list(lead.owasp), "fix": lead.fix or None,
        }
        entry["places"] = [{"file": file, "line": line} for file, line in action.places]
    entry["findings"] = [_finding(f) for f in action.findings]
    return entry


def to_dict(report):
    repo = report.repo
    counts = Counter(action.severity for action in report.actions)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": PROG, "version": __version__},
        "repo": {"name": repo.name, "branch": repo.branch, "commit": repo.commit, "uncommitted_files": repo.uncommitted},
        "scope": {"mode": "all", "files": report.files, "severity_floor": report.floor.capitalize(), "security_only": not report.show_all},
        "scanners": [_scanner(item) for item in report.outcomes],
        "complete": not report.incomplete,
        "summary": {
            "actions": len(report.actions), "findings": report.shown,
            "by_severity": {name: counts[name] for name in SEVERITIES if counts[name]},
            "hidden": dict(report.hidden),
        },
        "actions": [_action(rank, action) for rank, action in enumerate(report.actions, 1)],
    }


def render(report):
    return json.dumps(to_dict(report), indent=2, ensure_ascii=False) + "\n"
