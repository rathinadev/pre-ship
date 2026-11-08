import fnmatch
import re

from .model import severity_rank


def _normalise(pattern):
    return re.sub(r"^(\*\*/|\./)+", "", pattern.strip())


def _matches(path, patterns):
    for pattern in patterns:
        if pattern.endswith("/"):
            if f"/{pattern}" in f"/{path}":
                return True
        elif fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(path.rsplit("/", 1)[-1], pattern):
            return True
    return False


def _excluded(finding, patterns):
    paths = [finding.file_path] if finding.file_path else list(finding.locations)
    return bool(paths) and all(_matches(path, patterns) for path in paths)


def select(findings, floor, show_all, excludes):
    limit = severity_rank(floor.capitalize())
    patterns = tuple(_normalise(item) for item in excludes if item.strip())
    shown = []
    hidden = {"excluded": 0, "code_quality": 0, "below_floor": 0}
    for finding in findings:
        if patterns and _excluded(finding, patterns):
            hidden["excluded"] += 1
        elif not show_all and finding.finding_class == "code_quality":
            hidden["code_quality"] += 1
        elif not show_all and severity_rank(finding.severity) > limit:
            hidden["below_floor"] += 1
        else:
            shown.append(finding)
    return shown, hidden
