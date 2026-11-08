# The finding model shared by every scanner, and the severity order.
from dataclasses import dataclass

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
NON_SECURITY_KINDS = ("bug", "code_smell", "best_practice", "correctness", "maintainability", "performance")
OS_ECOSYSTEMS = frozenset({"deb", "apk", "rpm"})


_SECRET_WORDS = ("secret", "password", "passwd", "token", "credential", "api-key", "api_key", "apikey", "private-key", "hardcoded")
_SECRET_IDS = {"B105", "B106", "B107"}


def is_secret_rule(check_id):
    rule = check_id.lower()
    return check_id in _SECRET_IDS or any(word in rule for word in _SECRET_WORDS)


def severity_rank(severity):
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def classify(kind, package_type):
    if package_type in OS_ECOSYSTEMS:
        return "container_os"
    if package_type:
        return "dependency"
    if kind in NON_SECURITY_KINDS:
        return "code_quality"
    return "code_security"


@dataclass
class Finding:
    scanner: str
    severity: str
    kind: str
    title: str
    description: str = ""
    check_id: str = ""
    file_path: str = ""
    line: int | None = None
    end_line: int | None = None
    cwe: str = ""
    cve: str = ""
    aliases: tuple = ()
    fix: str = ""
    references: tuple = ()
    owasp: tuple = ()
    package_name: str = ""
    package_version: str = ""
    package_type: str = ""
    package_purl: str = ""
    fixed_version: str = ""
    fix_state: str = ""
    locations: tuple = ()
    fingerprint: str = ""
    finding_class: str = ""
