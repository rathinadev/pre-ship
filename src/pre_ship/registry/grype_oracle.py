import json
from urllib.parse import quote

from .._vendor.packaging.utils import canonicalize_name
from ..errors import UserError
from ..parsers import severity as normalise_severity
from ..runner import run


def purl(ecosystem, name, version):
    if ecosystem == "PyPI":
        return f"pkg:pypi/{canonicalize_name(name)}@{version}"
    return f"pkg:npm/{quote(name, safe='/')}@{version}"


def _key(ecosystem, name):
    return canonicalize_name(name) if ecosystem == "PyPI" else name


def matches(grype, candidates, work):
    items = list(candidates)
    listing = work / "candidates.purls"
    output = work / "candidates.json"
    listing.write_text("\n".join(purl(eco, name, version) for eco, name, version in items) + "\n", encoding="utf-8")
    try:
        done = run([grype.locate(), f"purl:{listing}", "-o", "json", "--file", str(output)], timeout=300, env=grype.env())
        if done.returncode != 0 or not output.is_file():
            raise UserError("grype could not check the candidate versions")
        data = json.loads(output.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise UserError("grype could not check the candidate versions") from None
    lookup = {(_key(eco, name), version): (eco, name, version) for eco, name, version in items}
    found = {item: [] for item in items}
    for match in data.get("matches", []):
        artifact = match.get("artifact") or {}
        eco = "PyPI" if artifact.get("type") in ("python",) else "npm"
        item = lookup.get((_key(eco, artifact.get("name", "")), artifact.get("version", "")))
        if item is None:
            continue
        vuln = match.get("vulnerability") or {}
        raw = str(vuln.get("severity") or "")
        found[item].append((str(vuln.get("id") or ""), None if raw.lower() == "unknown" else normalise_severity(raw)))
    return found
