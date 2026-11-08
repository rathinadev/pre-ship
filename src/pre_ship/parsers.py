# Turns Semgrep, Bandit, Grype and built-in check output into findings.
import re

from .errors import UnreadableOutput
from .fingerprint import dedup_fingerprint
from .model import Finding, classify, is_secret_rule

_SEVERITY = {
    "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
    "unknown": "Info", "note": "Info", "none": "Info", "negligible": "Low", "warning": "Medium", "error": "High",
}

_SEMGREP_KIND = {
    "security": "vulnerability", "best-practice": "best_practice", "best_practice": "best_practice",
    "correctness": "correctness", "maintainability": "maintainability", "performance": "performance",
    "portability": "maintainability",
}


def severity(value):
    return _SEVERITY.get(str(value or "").strip().lower(), "Info")


def _tuple(value):
    if not value:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(item) for item in value)
    return ()


def _relative(path, root):
    path = str(path or "")
    prefix = str(root).rstrip("/") + "/"
    if path.startswith(prefix):
        path = path[len(prefix):]
    if path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _hide_values(text):
    return re.sub(r"(['\"]).*?\1", r"\1<hidden>\1", text)


def _finish(finding):
    if is_secret_rule(finding.check_id):
        finding.title, finding.description = _hide_values(finding.title), _hide_values(finding.description)
    finding.fingerprint = dedup_fingerprint(finding)
    finding.finding_class = classify(finding.kind, finding.package_type)
    return finding


def _unreadable(name):
    return UnreadableOutput(f"couldn't read {name} output; upgrade pre-ship or install the expected {name} version")


def _entries(data, key, name):
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        raise _unreadable(name)
    return data[key]


def parse_semgrep(data, root):
    findings = []
    for item in _entries(data, "results", "semgrep"):
        try:
            extra = item.get("extra") or {}
            meta = extra.get("metadata") or {}
            message = str(extra.get("message") or "No message")
            start, end = item.get("start") or {}, item.get("end") or {}
            cwes, cves = _tuple(meta.get("cwe")), _tuple(meta.get("cve"))
            category = str(meta.get("category") or "").strip().lower()
            findings.append(_finish(Finding(
                scanner="semgrep",
                severity=severity(extra.get("severity")),
                kind=_SEMGREP_KIND.get(category, ""),
                title=message.split("\n")[0],
                description=message,
                check_id=str(item.get("check_id") or ""),
                file_path=_relative(item.get("path"), root),
                line=start.get("line"),
                end_line=end.get("line"),
                cwe=cwes[0] if cwes else "",
                cve=cves[0] if cves else "",
                fix=str(extra.get("fix") or ""),
                references=_tuple(meta.get("references")) + _tuple(meta.get("source")),
                owasp=_tuple(meta.get("owasp")),
            )))
        except AttributeError:
            raise _unreadable("semgrep") from None
    return findings


def parse_bandit(data, root):
    findings = []
    for item in _entries(data, "results", "bandit"):
        try:
            text = str(item.get("issue_text") or "")
            cwe = item.get("issue_cwe") if isinstance(item.get("issue_cwe"), dict) else {}
            lines = item.get("line_range") if isinstance(item.get("line_range"), list) else []
            findings.append(_finish(Finding(
                scanner="bandit",
                severity=severity(item.get("issue_severity")),
                kind="vulnerability",
                title=text.split("\n")[0] if text else "No message",
                description=text,
                check_id=str(item.get("test_id") or ""),
                file_path=_relative(item.get("filename"), root),
                line=item.get("line_number"),
                end_line=lines[-1] if lines else item.get("line_number"),
                cwe=f"CWE-{cwe['id']}" if cwe.get("id") else "",
                references=_tuple(item.get("more_info")),
            )))
        except AttributeError:
            raise _unreadable("bandit") from None
    return findings


def parse_grype(data, root):
    findings = []
    for item in _entries(data, "matches", "grype"):
        try:
            vuln = item.get("vulnerability") or {}
            artifact = item.get("artifact") or {}
            fix = vuln.get("fix") or {}
            versions = fix.get("versions") or []
            cwes = vuln.get("cwes") if isinstance(vuln.get("cwes"), list) else []
            related = item.get("relatedVulnerabilities") if isinstance(item.get("relatedVulnerabilities"), list) else []
            places = artifact.get("locations") or []
            locations = tuple(dict.fromkeys(
                _relative(place.get("path"), root) for place in places if isinstance(place, dict) and place.get("path")
            ))
            findings.append(_finish(Finding(
                scanner="grype",
                severity=severity(vuln.get("severity")),
                kind="vulnerability",
                title=str(vuln.get("id") or "Unknown"),
                description=str(vuln.get("description") or ""),
                cwe=str(cwes[0].get("cwe") or "") if cwes and isinstance(cwes[0], dict) else "",
                cve=str(vuln.get("id") or ""),
                aliases=tuple(str(rel["id"]) for rel in related if isinstance(rel, dict) and rel.get("id")),
                references=_tuple(vuln.get("dataSource")) + _tuple(vuln.get("urls")),
                package_name=str(artifact.get("name") or ""),
                package_version=str(artifact.get("version") or ""),
                package_type=str(artifact.get("type") or ""),
                package_purl=str(artifact.get("purl") or ""),
                fixed_version=str(versions[0]) if versions else "",
                fix_state=str(fix.get("state") or ""),
                locations=locations,
            )))
        except AttributeError:
            raise _unreadable("grype") from None
    return findings


_HARDCODED = {
    "email-in-source": (
        "Hardcoded email address in code", "CWE-359",
        "Don't commit real email addresses. Read the address from configuration or an environment variable, or use a placeholder such as user@example.com in tests.",
    ),
    "url-in-source": (
        "Hardcoded URL in code", "CWE-547",
        "Move the URL into configuration or an environment variable so each environment sets its own.",
    ),
    "url-with-credentials": (
        "URL with embedded credentials", "CWE-798",
        "Remove the credentials from the URL and read them from a secret store.",
    ),
}


def parse_hardcoded(data, root):
    if not isinstance(data, list):
        raise _unreadable("hardcoded")
    findings = []
    for item in data:
        title, cwe, fix = _HARDCODED.get(item.get("rule"), (None, "", ""))
        if title is None:
            continue
        findings.append(_finish(Finding(
            scanner="hardcoded", severity="High" if item["rule"] == "url-with-credentials" else "Medium", kind="hardcoded",
            title=title, check_id=item["rule"], file_path=_relative(item.get("file"), root), line=item.get("line"), cwe=cwe, fix=fix,
        )))
    return findings


PARSERS = {"semgrep": parse_semgrep, "bandit": parse_bandit, "grype": parse_grype, "hardcoded": parse_hardcoded}


def dedupe(findings):
    seen = {}
    for finding in findings:
        first = seen.get(finding.fingerprint)
        if first is None:
            seen[finding.fingerprint] = finding
        elif finding.locations:
            first.locations = tuple(dict.fromkeys(first.locations + finding.locations))
    return list(seen.values())


def parse(name, data, root):
    return dedupe(PARSERS[name](data, root))
