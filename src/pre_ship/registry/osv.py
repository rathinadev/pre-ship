from concurrent.futures import ThreadPoolExecutor

from ..text import clean
from . import http

API = "https://api.osv.dev/v1"
CHUNK = 100
MAX_PAGES = 5
MAX_HYDRATE = 80
_SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}


def _collect(query, first):
    ids = [item["id"] for item in first.get("vulns", []) if item.get("id")]
    token = first.get("next_page_token")
    pages = 1
    while token and pages < MAX_PAGES:
        more = http.post_json(f"{API}/query", {**query, "page_token": token})
        ids += [item["id"] for item in more.get("vulns", []) if item.get("id")]
        token = more.get("next_page_token")
        pages += 1
    return ids


def query(candidates):
    found = {}
    items = list(candidates)
    for start in range(0, len(items), CHUNK):
        chunk = items[start:start + CHUNK]
        queries = [{"package": {"name": name, "ecosystem": eco}, "version": version} for eco, name, version in chunk]
        results = http.post_json(f"{API}/querybatch", {"queries": queries}).get("results", [])
        for key, one, result in zip(chunk, queries, results):
            found[key] = _collect(one, result)
    return found


def _hydrate_one(vuln_id):
    try:
        data = http.get_json(f"{API}/vulns/{vuln_id}")
    except http.RegistryError:
        return vuln_id, None
    label = str((data.get("database_specific") or {}).get("severity") or "").upper()
    return vuln_id, _SEVERITY.get(label)


def severities(ids):
    ids = sorted({i for i in ids if not i.startswith("MAL-")})
    result = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for vuln_id, severity in pool.map(_hydrate_one, ids[:MAX_HYDRATE]):
            result[vuln_id] = severity
    for vuln_id in ids[MAX_HYDRATE:]:
        result[vuln_id] = None
    return result


def label(vuln_id):
    return clean(vuln_id)[:40]
