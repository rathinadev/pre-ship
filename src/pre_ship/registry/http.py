import gzip
import io
import json
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64encode

from .. import PROG, __version__
from ..errors import UserError

MAX_BYTES = 40 * 1024 * 1024
TIMEOUT = 20


class RegistryError(UserError):
    pass


def split_credentials(url):
    parts = urllib.parse.urlsplit(url)
    if not parts.username:
        return url, None
    secret = f"{urllib.parse.unquote(parts.username)}:{urllib.parse.unquote(parts.password or '')}"
    host = parts.hostname + (f":{parts.port}" if parts.port else "")
    clean = urllib.parse.urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))
    return clean, "Basic " + b64encode(secret.encode()).decode()


def host_of(url):
    return urllib.parse.urlsplit(url).hostname or "the registry"


def request(url, data=None, headers=None, auth=None, timeout=TIMEOUT):
    scheme = urllib.parse.urlsplit(url).scheme
    if scheme not in ("http", "https"):
        raise RegistryError(f"{host_of(url)}: only http and https registries are supported")
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body)
    req.add_header("User-Agent", f"{PROG}/{__version__}")
    req.add_header("Accept-Encoding", "gzip")
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if auth:
        req.add_unredirected_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise RegistryError(f"{host_of(url)}: the response is too large")
            if response.headers.get("Content-Encoding") == "gzip":
                raw = gzip.GzipFile(fileobj=io.BytesIO(raw)).read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise RegistryError(f"{host_of(url)}: the response is too large")
            return response.headers.get("Content-Type", ""), raw
    except urllib.error.HTTPError as err:
        raise RegistryError(f"{host_of(url)} answered HTTP {err.code}") from None
    except (urllib.error.URLError, OSError, EOFError) as err:
        raise RegistryError(f"couldn't reach {host_of(url)}") from None


def get_json(url, headers=None, auth=None):
    _, raw = request(url, headers=headers, auth=auth)
    try:
        return json.loads(raw)
    except ValueError:
        raise RegistryError(f"{host_of(url)} sent something that isn't JSON") from None


def post_json(url, data, headers=None, auth=None):
    _, raw = request(url, data=data, headers=headers, auth=auth)
    try:
        return json.loads(raw)
    except ValueError:
        raise RegistryError(f"{host_of(url)} sent something that isn't JSON") from None
