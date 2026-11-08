# Groups findings into actions: one per rule, one per package, one for OS packages.
import hashlib
from dataclasses import dataclass, field

from .model import OS_ECOSYSTEMS, severity_rank
from .versions import best_target_version, worst_installed_version


def derive_action(finding, repo, branch):
    package = finding.package_name.strip()
    package_type = finding.package_type.strip()
    check = finding.check_id.strip()
    if package:
        if package_type in OS_ECOSYSTEMS:
            return "rebase_image", {"repo_id": repo, "branch": branch, "package_type": package_type}
        return "upgrade_dep", {"repo_id": repo, "branch": branch, "package_name": package, "package_type": package_type}
    if not check:
        return "other", {"fingerprint": finding.fingerprint}
    return "code_change", {"repo_id": repo, "branch": branch, "source": finding.scanner, "check_id": check}


def compute_action_key(kind, parts):
    raw = kind + "|" + "|".join(f"{name}={value}" for name, value in sorted(parts.items()))
    return hashlib.sha256(raw.encode()).hexdigest()


@dataclass
class Action:
    id: str
    key: str
    kind: str
    severity: str
    findings: list
    package_name: str = ""
    package_type: str = ""
    installed: tuple = ()
    fix_versions: tuple = ()
    minimum: str = ""
    minimum_note: str = ""
    declared_in: tuple = ()
    check_id: str = ""
    scanner: str = ""
    upgrade: dict = field(default_factory=dict)
    apply: dict = field(default_factory=dict)

    @property
    def count(self):
        return len(self.findings)

    @property
    def lead(self):
        return min(self.findings, key=lambda f: (severity_rank(f.severity), f.file_path, f.line or 0))

    @property
    def title(self):
        if self.kind == "upgrade_dep":
            state = self.upgrade.get("state")
            if state == "verified":
                return f"Upgrade {self.package_name} to {self.upgrade['recommended']}"
            if state == "none_clean":
                return f"No clean version of {self.package_name} exists yet"
            if self.minimum:
                return f"Upgrade {self.package_name} to {self.minimum} or later"
            if self.fix_versions:
                return f"Upgrade {self.package_name} (fixed in {', '.join(self.fix_versions)})"
            return f"No fix published yet for {self.package_name} {', '.join(self.installed)}".rstrip()
        if self.kind == "rebase_image":
            names = {f.package_name for f in self.findings}
            return f"Rebuild the base image to pick up OS package fixes ({len(names)} packages)"
        return self.lead.title

    @property
    def places(self):
        seen = {}
        for finding in sorted(self.findings, key=lambda f: (f.file_path, f.line or 0)):
            if finding.file_path:
                seen[(finding.file_path, finding.line)] = None
        return list(seen)


def _set_minimum(action):
    versions = [f.fixed_version for f in action.findings if f.fixed_version]
    if not versions:
        action.minimum_note = "no fix has been published yet"
        return
    worst = worst_installed_version([f.package_version for f in action.findings], action.package_type)
    choice = best_target_version(versions, action.package_type, installed=worst or "")
    action.minimum = choice.version or ""
    action.minimum_note = choice.reason


def _make(key, kind, findings):
    worst = min(findings, key=lambda f: severity_rank(f.severity)).severity
    action = Action(id=f"a-{key[:8]}", key=key, kind=kind, severity=worst, findings=findings)
    first = findings[0]
    if kind == "upgrade_dep":
        action.package_name, action.package_type = first.package_name, first.package_type
        action.installed = tuple(sorted({f.package_version for f in findings if f.package_version}))
        action.fix_versions = tuple(sorted({f.fixed_version for f in findings if f.fixed_version}))
        action.declared_in = tuple(dict.fromkeys(place for f in findings for place in f.locations))
        _set_minimum(action)
    elif kind != "rebase_image":
        action.check_id, action.scanner = first.check_id, first.scanner
    return action


def group(findings, repo, branch):
    groups = {}
    for finding in findings:
        kind, parts = derive_action(finding, repo, branch)
        key = compute_action_key(kind, parts)
        groups.setdefault(key, (kind, []))[1].append(finding)
    actions = [_make(key, kind, items) for key, (kind, items) in groups.items()]
    return sorted(actions, key=lambda a: (severity_rank(a.severity), -a.count, a.title))
