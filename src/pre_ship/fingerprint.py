# The dedup key: the same finding gets the same fingerprint on every run.
import hashlib


def dedup_fingerprint(finding):
    if finding.check_id and finding.file_path:
        raw = f"semgrep|{finding.check_id}|{finding.file_path}|{finding.line or ''}"
    elif finding.cve and finding.package_name and finding.package_version:
        raw = f"grype|{finding.cve}|{finding.package_name}|{finding.package_version}"
    elif finding.cve and finding.package_name:
        raw = f"grype|{finding.cve}|{finding.package_name}||{finding.package_version}"
    else:
        raw = f"fallback|{finding.title}|{finding.package_name}|{finding.package_version}"
    return hashlib.sha256(raw.encode()).hexdigest()
