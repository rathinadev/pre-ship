# Version comparison (PEP 440 and semver) used to pick the lowest safe upgrade.
import re
from typing import List, NamedTuple, Optional

from ._vendor.packaging.version import InvalidVersion, Version

NPM_ECOSYSTEMS = {"npm"}
GO_ECOSYSTEMS = {"go-module"}
PEP440_ECOSYSTEMS = {"python", "pip", "pypi"}


class _Unparseable(ValueError):
    pass


class _NoComparator(ValueError):
    pass


_SEMVER = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<prerelease>[0-9A-Za-z-.]+))?(?:\+(?P<build>[0-9A-Za-z-.]+))?$"
)


def _parse_semver(value):
    match = _SEMVER.match((value or "").strip())
    if not match:
        raise _Unparseable(f"not valid semver: {value!r}")
    major, minor, patch = int(match["major"]), int(match["minor"]), int(match["patch"])
    if match["prerelease"] is None:
        return (major, minor, patch, 1, ())
    parts = tuple((0, int(p)) if p.isdigit() else (1, p) for p in match["prerelease"].split("."))
    return (major, minor, patch, 0, parts)


def _parse(value, ecosystem):
    if ecosystem in NPM_ECOSYSTEMS | GO_ECOSYSTEMS:
        return _parse_semver(value)
    if ecosystem in PEP440_ECOSYSTEMS:
        try:
            return Version(value)
        except InvalidVersion as exc:
            raise _Unparseable(str(exc))
    raise _NoComparator(ecosystem)


def has_comparator(ecosystem):
    return ecosystem in NPM_ECOSYSTEMS | GO_ECOSYSTEMS | PEP440_ECOSYSTEMS


def is_prerelease(value, ecosystem):
    try:
        if ecosystem in NPM_ECOSYSTEMS | GO_ECOSYSTEMS:
            return _parse_semver(value)[3] == 0
        if ecosystem in PEP440_ECOSYSTEMS:
            return Version(value).is_prerelease
    except (_Unparseable, InvalidVersion):
        return False
    return False


class TargetChoice(NamedTuple):
    version: Optional[str]
    unparseable: List[str]
    reason: str
    skipped_prereleases: List[str]


def best_target_version(fixed_versions, ecosystem, installed=""):
    unparseable, prereleases, candidates = [], [], []
    for value in fixed_versions:
        value = (value or "").strip()
        if not value:
            continue
        try:
            parsed = _parse(value, ecosystem)
        except _NoComparator:
            return TargetChoice(None, [], f"no version ordering is defined for {ecosystem or 'this'} packages", [])
        except _Unparseable:
            unparseable.append(value)
            continue
        if is_prerelease(value, ecosystem):
            prereleases.append(value)
            continue
        candidates.append((parsed, value))

    if not candidates:
        reason = ""
        if prereleases and not unparseable:
            reason = "every available fix is a pre-release"
        elif unparseable:
            reason = "no reported fix version could be parsed"
        return TargetChoice(None, unparseable, reason, sorted(set(prereleases)))

    candidates.sort(key=lambda pair: pair[0])
    best_parsed, best = candidates[-1]

    if installed:
        try:
            installed_parsed = _parse(installed, ecosystem)
        except (_Unparseable, _NoComparator):
            installed_parsed = None
        if installed_parsed is not None and not (best_parsed > installed_parsed):
            return TargetChoice(None, unparseable, f"no reported fix is newer than the installed {installed}", sorted(set(prereleases)))

    return TargetChoice(best, unparseable, "", sorted(set(prereleases)))


def worst_installed_version(package_versions, ecosystem):
    present = [value.strip() for value in package_versions if (value or "").strip()]
    candidates = []
    for value in present:
        try:
            candidates.append((_parse(value, ecosystem), value))
        except (_Unparseable, _NoComparator):
            continue
    if not candidates:
        distinct = set(present)
        return distinct.pop() if len(distinct) == 1 else None
    candidates.sort(key=lambda pair: pair[0])
    return candidates[0][1]


def filter_and_sort_versions(versions, ecosystem, min_version=""):
    try:
        floor = _parse(min_version, ecosystem) if min_version else None
    except (_Unparseable, _NoComparator):
        return []
    parsed = []
    for value in versions:
        value = (value or "").strip()
        if not value:
            continue
        try:
            item = _parse(value, ecosystem)
        except (_Unparseable, _NoComparator):
            continue
        if floor is not None and not (item >= floor):
            continue
        parsed.append((item, value))
    parsed.sort(key=lambda pair: pair[0])
    return [value for _, value in parsed]
