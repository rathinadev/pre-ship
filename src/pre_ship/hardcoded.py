import fnmatch
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from .filters import _matches, _normalise

EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
URL = re.compile(r"(?:https?|wss?|ftp)://[^\s\"'<>`\\^{}|]+", re.IGNORECASE)
TRAILING = ".,;:!?)]'\""
MARK = re.compile(r"pre-ship-allow(-next-line)?(?::\s*(email|url))?", re.IGNORECASE)
FILE_MARK = re.compile(r"pre-ship-allow-file", re.IGNORECASE)
HEAD_LINES = 10
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|<!--|--|;|%)")
DOC_FILES = re.compile(r"\.(md|mdx|rst|txt|adoc|rdoc)$|(^|/)(LICENSE|NOTICE|CHANGELOG|COPYING)[^/]*$", re.IGNORECASE)
META_FILES = re.compile(
    r"(^|/)(package\.json|pyproject\.toml|Cargo\.toml|composer\.json|go\.mod|[^/]*\.csproj)$|(^|/)\.github/"
    r"|(^|/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|Pipfile\.lock|composer\.lock|Cargo\.lock|go\.sum|npm-shrinkwrap\.json)$|\.(lock|min\.js|min\.css|svg)$"
)
TEST_FILES = re.compile(r"(^|/)(tests?|__tests__|__mocks__|fixtures?|mocks?|e2e|cypress|testdata)/|\.(test|spec|stories)\.[A-Za-z]+$|(^|/)(test_[^/]*|conftest\.py)$")
OWNER_FILES = re.compile(r"(^|/)CODEOWNERS$")
SKIP_PATH = re.compile(
    r"(^|/)(node_modules|dist|build|\.next|coverage|__pycache__|vendor|_vendor|\.venv|venv|site-packages)/"
    r"|\.(map|png|jpe?g|gif|ico|webp|woff2?|ttf|eot|otf|pdf|zip|gz|tgz|bz2|xz|jar|so|dylib|exe|dll|mp[34]|mov|class|pyc)$",
    re.IGNORECASE,
)
GIT_DIR = re.compile(r"(^|/)\.git/")
FILE_TLDS = frozenset(
    "png jpg jpeg gif svg webp ico css scss sass less js jsx ts tsx mjs cjs json yaml yml md html htm py pyc txt xml woff woff2 ttf eot map lock toml cfg ini sh java go rb php vue".split()
)
SAFE_DOMAINS = (
    "example.com", "example.org", "example.net", "example.edu", "localhost", "test.com",
    "w3.org", "json-schema.org", "purl.org", "schemas.microsoft.com", "schemas.openxmlformats.org",
    "schemas.xmlsoap.org", "apache.org", "opensource.org", "creativecommons.org", "gnu.org",
    "iana.org", "spdx.org", "ietf.org", "users.noreply.github.com",
    "docs.djangoproject.com", "docs.python.org", "developer.mozilla.org", "stackoverflow.com", "w3schools.com",
    "wikipedia.org", "readthedocs.io", "learn.microsoft.com", "docs.aws.amazon.com", "nodejs.org", "react.dev",
    "reactjs.org", "pypi.org", "npmjs.com", "fonts.googleapis.com", "fonts.gstatic.com",
)
SAFE_HOSTS = frozenset({"github.com", "www.github.com"})
SAFE_SUFFIXES = (".test", ".example", ".invalid", ".localhost")
PLACEHOLDER = re.compile(r"^(pass(word)?|pwd|secret|changeme|x+|\*+|redacted|[$<{%].*)$", re.IGNORECASE)
FILE_LIMIT = 25_000_000


@dataclass(frozen=True)
class Settings:
    emails: bool = True
    urls: bool = True
    comments: bool = False
    tests: bool = False
    strict: bool = False
    allow_domains: tuple = ()
    allow_emails: tuple = ()
    allow_urls: tuple = ()
    exclude: tuple = ()

    @classmethod
    def from_config(cls, config):
        found = config.hardcoded
        return cls(
            found.emails, found.urls, found.comments, found.tests, found.strict, found.allow_domains, found.allow_emails, found.allow_urls, found.exclude,
        )


@dataclass(frozen=True)
class Match:
    rule: str
    value: str
    file: str
    line: int


def _domain_allowed(host, extra):
    host = host.lower().rstrip(".")
    if host in SAFE_HOSTS or any(host == d or host.endswith("." + d) for d in SAFE_DOMAINS) or host.endswith(SAFE_SUFFIXES):
        return True
    for entry in extra:
        entry = entry.strip().lower()
        if not entry:
            continue
        if "*" in entry or "?" in entry:
            hit = fnmatch.fnmatch(host, entry)
        elif entry.startswith("."):
            hit = host.endswith(entry)
        else:
            hit = host == entry or host.endswith("." + entry)
        if hit:
            return True
    return False


def _ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _local(host):
    address = _ip(host)
    return bool(address) and (address.is_loopback or address.is_unspecified or str(address) == "169.254.169.254")


def _suppressed(text):
    here, nxt = set(), set()
    for found in MARK.finditer(text):
        kinds = {found.group(2).lower()} if found.group(2) else {"email", "url"}
        (nxt if found.group(1) else here).update(kinds)
    return here, nxt


def _user_info_spans(text):
    spans = []
    for found in URL.finditer(text):
        raw = found.group(0)
        authority = re.split(r"[/?#]", raw.split("://", 1)[1], maxsplit=1)[0]
        if "@" in authority:
            start = found.start() + raw.index("://") + 3
            spans.append((start, start + authority.rindex("@")))
    return spans


def _emails(text, settings):
    spans = _user_info_spans(text)
    for found in EMAIL.finditer(text):
        if any(found.start() < end and found.end() > begin for begin, end in spans):
            continue
        value = found.group(0)
        local, domain = value.rsplit("@", 1)
        if domain.rsplit(".", 1)[1].lower() in FILE_TLDS or local.lower() == "git":
            continue
        if _domain_allowed(domain, settings.allow_domains):
            continue
        if any(fnmatch.fnmatch(value.lower(), pattern.strip().lower()) for pattern in settings.allow_emails if pattern.strip()):
            continue
        yield "email-in-source", value


def _urls(text, settings):
    for found in URL.finditer(text):
        raw = found.group(0).rstrip(TRAILING)
        try:
            parts = urlsplit(raw)
            host = (parts.hostname or "").lower()
        except ValueError:
            continue
        if not host or ("." not in host and not _ip(host)):
            continue
        if parts.username and parts.password and not PLACEHOLDER.match(parts.password) and not _local(host):
            yield "url-with-credentials", ""
            continue
        if _local(host) or _domain_allowed(host, settings.allow_domains):
            continue
        if any(fnmatch.fnmatch(raw, p.strip()) if "*" in p else raw.startswith(p.strip()) for p in settings.allow_urls if p.strip()):
            continue
        yield "url-in-source", raw


def skipped(path, settings):
    patterns = tuple(_normalise(item) for item in settings.exclude if item.strip())
    if patterns and _matches(path, patterns):
        return True
    return bool(GIT_DIR.search(path)) if settings.strict else bool(SKIP_PATH.search(path))


def find(path, lines, settings):
    if skipped(path, settings):
        return []
    if any(number <= HEAD_LINES and FILE_MARK.search(text) for number, text in lines):
        return []
    docs, meta, owners = bool(DOC_FILES.search(path)), bool(META_FILES.search(path)), bool(OWNER_FILES.search(path))
    meta = meta or (not settings.tests and bool(TEST_FILES.search(path)))
    if settings.strict:
        docs = meta = owners = False
    found, carried = [], {}
    for number, text in lines:
        here, nxt = _suppressed(text)
        here |= carried.get(number, set())
        carried = {number + 1: nxt} if nxt else {}
        hits = []
        if settings.emails and "email" not in here and "@" in text and not owners:
            hits += list(_emails(text, settings))
        if settings.urls and "url" not in here and not meta and "://" in text and (settings.comments or settings.strict or not (docs or COMMENT.match(text))):
            hits += list(_urls(text, settings))
        found += [Match(rule, value, path, number) for rule, value in hits]
    return found


def lines_from_bytes(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    elif b"\0" in data[:8192]:
        return None
    else:
        text = data.decode("utf-8-sig", errors="replace")
    return list(enumerate(text.splitlines(), 1))


def read_lines(root, path, why=None):
    target = Path(root) / path
    try:
        if target.is_symlink() or not target.is_file():
            return []
        if target.stat().st_size > FILE_LIMIT:
            if why is not None:
                why["too large"] = why.get("too large", 0) + 1
            return []
        data = target.read_bytes()
    except OSError:
        if why is not None:
            why["unreadable"] = why.get("unreadable", 0) + 1
        return []
    lines = lines_from_bytes(data)
    if lines is None:
        if why is not None:
            why["binary"] = why.get("binary", 0) + 1
        return []
    return lines


def scan_files(root, files, settings, why=None):
    found = []
    for path in files:
        if not skipped(path, settings):
            found += find(path, read_lines(root, path, why), settings)
    return found


def _file_allowed(root, path):
    return any(FILE_MARK.search(text) for number, text in read_lines(root, path)[:HEAD_LINES])


def scan_added(added, settings, root=None):
    found = []
    for path, lines in added.items():
        hits = find(path, lines, settings)
        if hits and root and _file_allowed(root, path):
            continue
        found += hits
    return found
