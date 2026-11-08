import fnmatch
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .. import cache, project
from ..errors import UserError
from ..model import severity_rank
from ..versions import filter_and_sort_versions, is_prerelease
from . import grype_oracle, npm, osv, pypi

ECOSYSTEM = {"python": "PyPI", "pip": "PyPI", "pypi": "PyPI", "npm": "npm"}
CAP = 30


def _internal(name, patterns):
    return any(fnmatch.fnmatch(name.lower(), pattern.lower()) for pattern in patterns)


def _days_ago(stamp):
    try:
        moment = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, (datetime.now(timezone.utc) - moment).days)


def _fetcher(eco, action, config, root):
    if eco == "PyPI":
        index = project.pypi_index(config)
        return lambda: pypi.fetch(index, action.package_name)
    npmrc = project.load_npmrc(root, action.declared_in[0] if action.declared_in else "")
    registry = project.npm_registry(action.package_name, config, npmrc)
    auth = project.npm_auth(registry, npmrc)
    return lambda: npm.fetch(registry, action.package_name, auth)


def _load(eco, action, config, root, home, refresh):
    fetch = _fetcher(eco, action, config, root)
    try:
        return cache.registry_load(home, eco, action.package_name, fetch, refresh), None
    except UserError as err:
        message = str(err)
        if "HTTP 404" in message:
            message = f"{action.package_name} was not found on {message.split(' answered')[0]}"
        return None, message


def _window(releases, action):
    ordered = filter_and_sort_versions(list(releases), action.package_type, min_version=action.minimum)
    ordered = [value for value in ordered if not is_prerelease(value, action.package_type)]
    return ordered[:CAP], len(ordered) > CAP


def _reason(action, window, truncated, checked):
    if not window:
        return f"no published version at or above {action.minimum} was found on this registry"
    names = {"vulnerable": "vulnerable", "yanked": "yanked", "deprecated": "deprecated", "incompatible": "incompatible with the project's runtime"}
    counts = {}
    for entry in checked:
        counts[entry["verdict"]] = counts.get(entry["verdict"], 0) + 1
    detail = ", ".join(f"{count} {names[verdict]}" for verdict, count in counts.items() if verdict in names)
    scope = f"the next {len(window)} published versions ({window[0]} to {window[-1]})" if truncated else f"every published version from {window[0]} to {window[-1]}"
    return f"none of {scope} is usable: {detail}"


def _hits(item, grype_hits, osv_hits, severities):
    found = {}
    for vuln_id, severity in grype_hits.get(item, []):
        if vuln_id:
            found[vuln_id] = {"severity": severity, "sources": ["grype"]}
    for vuln_id in osv_hits.get(item, []):
        severity = None if vuln_id.startswith("MAL-") else severities.get(vuln_id)
        entry = found.setdefault(vuln_id, {"severity": severity, "sources": []})
        if "osv" not in entry["sources"]:
            entry["sources"].append("osv")
        if entry["severity"] is None and severity:
            entry["severity"] = severity
    return found


def _counts(vuln_id, entry, limit):
    return vuln_id.startswith("MAL-") or entry["severity"] is None or severity_rank(entry["severity"]) <= limit


def _fail(action, reason):
    action.upgrade = {"state": "not_verified", "minimum": action.minimum, "recommended": None, "reason": reason, "checked": []}


def run(actions, config, root, home, grype, work, refresh=False, budget=20.0):
    started = time.monotonic()
    targets = []
    for action in actions:
        if action.kind != "upgrade_dep":
            continue
        eco = ECOSYSTEM.get(action.package_type)
        if not eco:
            action.upgrade = {"state": "not_applicable"}
        elif not action.minimum:
            _fail(action, action.minimum_note or "there is no fix version to start from")
        elif _internal(action.package_name, config.registry.internal_packages):
            _fail(action, "internal package, never looked up")
        else:
            targets.append((action, eco))
    if not targets:
        return

    unique = {(eco, action.package_name): (action, eco) for action, eco in targets}
    with ThreadPoolExecutor(max_workers=8) as pool:
        loaded = dict(zip(unique, pool.map(lambda pair: _load(pair[1], pair[0], config, root, home, refresh), unique.values())))

    plans = []
    for action, eco in targets:
        data, error = loaded[(eco, action.package_name)]
        if data is None:
            _fail(action, error or "the registry could not be read")
            continue
        releases, age = data
        window, truncated = _window(releases, action)
        plans.append((action, eco, releases, age, window, truncated))

    queryable = {}
    for action, eco, releases, age, window, truncated in plans:
        for version in window:
            if not (releases[version].get("yanked") or releases[version].get("deprecated")):
                queryable[(eco, action.package_name, version)] = None
    problems, grype_hits, osv_hits, severities = [], {}, {}, {}
    sources = []
    if queryable and time.monotonic() - started < budget:
        try:
            grype_hits = grype_oracle.matches(grype, queryable, work)
            sources.append("grype")
        except UserError as err:
            problems.append(str(err))
        if config.registry.second_opinion == "osv" and time.monotonic() - started < budget:
            try:
                osv_hits = osv.query(queryable)
                severities = osv.severities([vuln_id for ids in osv_hits.values() for vuln_id in ids])
                sources.append("osv")
            except UserError as err:
                problems.append(str(err))
    elif queryable:
        problems.append(f"the {budget:.0f}-second time budget ran out")

    limit = severity_rank(config.severity.capitalize())
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for action, eco, releases, age, window, truncated in plans:
        if queryable and not sources:
            _fail(action, "; ".join(problems) or "advisories could not be checked")
            continue
        spec = project.python_spec(root, action.declared_in) if eco == "PyPI" else ""
        python_floor = pypi.lowest_python(spec) if spec else None
        checked, recommended, least = [], None, None
        for version in window:
            release = releases[version]
            if release.get("yanked"):
                checked.append({"version": version, "verdict": "yanked", "detail": str(release["yanked"])})
                continue
            if release.get("deprecated"):
                checked.append({"version": version, "verdict": "deprecated", "detail": str(release["deprecated"])})
                continue
            found = _hits((eco, action.package_name, version), grype_hits, osv_hits, severities)
            counting = {vid: entry for vid, entry in found.items() if _counts(vid, entry, limit)}
            if counting:
                known = [entry["severity"] for entry in counting.values() if entry["severity"]]
                worst = min(known, key=severity_rank) if known else None
                checked.append({
                    "version": version, "verdict": "vulnerable", "advisories": sorted(counting)[:3], "count": len(counting),
                    "severity": worst, "sources": sorted({s for entry in counting.values() for s in entry["sources"]}),
                })
                if least is None or len(counting) <= least["count"]:
                    least = {"version": version, "count": len(counting), "severity": worst}
                continue
            if eco == "PyPI" and not pypi.admits(release.get("requires_python"), python_floor):
                checked.append({"version": version, "verdict": "incompatible", "detail": f"needs Python {release['requires_python']}"})
                continue
            below = len(found)
            checked.append({"version": version, "verdict": "clean", "lower_advisories": below, "sources": sources})
            recommended = version
            break

        upgrade = {
            "state": "verified" if recommended else "none_clean", "minimum": action.minimum, "recommended": recommended,
            "checked": checked, "sources": sources, "problems": problems, "checked_at": stamp, "stale_seconds": age,
            "python_floor": python_floor or "", "floor": config.severity.capitalize(),
        }
        if recommended:
            release = releases[recommended]
            days = _days_ago(release.get("uploaded", ""))
            upgrade["release"] = {
                "released_days": days, "young": days is not None and days < config.registry.min_release_age_days,
                "requires_python": release.get("requires_python", ""), "engines": release.get("engines", ""),
                "provenance": bool(release.get("provenance")), "hashes": release.get("hashes", []),
            }
        else:
            upgrade["least_bad"] = least
            upgrade["reason"] = _reason(action, window, truncated, checked)
        action.upgrade = upgrade
