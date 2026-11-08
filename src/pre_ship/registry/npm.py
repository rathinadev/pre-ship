from urllib.parse import quote

from . import http


def package_url(registry_url, name):
    return registry_url.rstrip("/") + "/" + quote(name, safe="@")


def fetch(registry_url, name, auth=None):
    url, embedded = http.split_credentials(package_url(registry_url, name))
    data = http.get_json(url, headers={"Accept": "application/json"}, auth=auth or embedded)
    versions = data.get("versions") if isinstance(data, dict) else None
    if not isinstance(versions, dict):
        raise http.RegistryError(f"{http.host_of(url)} sent a package document without versions")
    times = data.get("time") if isinstance(data.get("time"), dict) else {}
    releases = {}
    for version, meta in versions.items():
        if not isinstance(meta, dict):
            continue
        dist = meta.get("dist") if isinstance(meta.get("dist"), dict) else {}
        engines = meta.get("engines") if isinstance(meta.get("engines"), dict) else {}
        deprecated = meta.get("deprecated")
        releases[version] = {
            "deprecated": str(deprecated) if deprecated else "",
            "engines": str(engines.get("node") or ""),
            "uploaded": str(times.get(version) or ""),
            "hashes": [[f"{name.rsplit('/', 1)[-1]}-{version}.tgz", str(dist.get("integrity") or dist.get("shasum") or "")]],
            "provenance": bool(dist.get("attestations")),
        }
    return releases
