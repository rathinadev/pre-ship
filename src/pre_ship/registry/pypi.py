import json
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

from .._vendor.packaging.utils import (
    InvalidSdistFilename, InvalidWheelFilename, canonicalize_name, parse_sdist_filename, parse_wheel_filename,
)
from .._vendor.packaging.specifiers import InvalidSpecifier, SpecifierSet
from .._vendor.packaging.version import InvalidVersion, Version
from . import http

_ACCEPT = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.1"


def project_url(index_url, name):
    return index_url.rstrip("/") + "/" + canonicalize_name(name) + "/"


def _version_of(filename):
    try:
        if filename.endswith(".whl"):
            return str(parse_wheel_filename(filename)[1])
        if filename.endswith((".tar.gz", ".zip")):
            return str(parse_sdist_filename(filename)[1])
    except (InvalidWheelFilename, InvalidSdistFilename, InvalidVersion):
        return None
    return None


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.files = []
        self._current = None

    def handle_starttag(self, tag, attrs):
        if tag != "a":
            return
        attrs = dict(attrs)
        href = attrs.get("href") or ""
        fragment = urlsplit(href).fragment
        sha = fragment.split("=", 1)[1] if fragment.startswith("sha256=") else ""
        yanked = attrs.get("data-yanked")
        self._current = {
            "filename": unquote(urlsplit(href).path.rsplit("/", 1)[-1]), "hashes": {"sha256": sha} if sha else {},
            "requires-python": attrs.get("data-requires-python") or "",
            "yanked": (yanked if yanked else True) if yanked is not None else False,
            "upload-time": "", "provenance": bool(attrs.get("data-provenance")),
        }

    def handle_endtag(self, tag):
        if tag == "a" and self._current:
            self.files.append(self._current)
            self._current = None


def _files(content_type, raw):
    if "json" in content_type:
        data = json.loads(raw)
        return data.get("files") or []
    parser = _Links()
    parser.feed(raw.decode("utf-8", "replace"))
    return parser.files


def _releases(files):
    grouped = {}
    for item in files:
        version = _version_of(item.get("filename") or "")
        if version:
            grouped.setdefault(version, []).append(item)
    releases = {}
    for version, items in grouped.items():
        yanks = [item.get("yanked") for item in items]
        yanked = all(yanks)
        reason = next((y for y in yanks if isinstance(y, str) and y), "yanked") if yanked else ""
        uploads = sorted(item.get("upload-time") for item in items if item.get("upload-time"))
        spec = next((item.get("requires-python") for item in items if item.get("requires-python")), "")
        releases[version] = {
            "yanked": reason, "requires_python": spec, "uploaded": uploads[0] if uploads else "",
            "hashes": [[item["filename"], (item.get("hashes") or {}).get("sha256", "")] for item in items],
            "provenance": any(item.get("provenance") for item in items),
        }
    return releases


def fetch(index_url, name):
    url, auth = http.split_credentials(project_url(index_url, name))
    content_type, raw = http.request(url, headers={"Accept": _ACCEPT}, auth=auth)
    try:
        return _releases(_files(content_type, raw))
    except ValueError:
        raise http.RegistryError(f"{http.host_of(url)} sent something that isn't JSON") from None


def lowest_python(spec, candidates=("3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14", "3.15")):
    try:
        specifier = SpecifierSet(spec)
    except InvalidSpecifier:
        return None
    return next((value for value in candidates if Version(value) in specifier), None)


def admits(spec, python_version):
    if not spec or not python_version:
        return True
    try:
        return Version(python_version) in SpecifierSet(spec)
    except InvalidSpecifier:
        return True
