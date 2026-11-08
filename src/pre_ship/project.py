import json
import os
import re
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

from ._vendor.packaging.utils import canonicalize_name

DEFAULT_INDEX = "https://pypi.org/simple"
DEFAULT_NPM = "https://registry.npmjs.org"
_PY_LOCKS = {"poetry.lock": "poetry", "uv.lock": "uv", "Pipfile.lock": "pipenv"}
_NODE_LOCKS = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "pnpm"}
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _read(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _toml(path):
    try:
        return tomllib.loads(_read(path))
    except tomllib.TOMLDecodeError:
        return {}


def manager(lockfile, root):
    path = Path(lockfile)
    folder = Path(root) / path.parent
    if path.name in _PY_LOCKS:
        return _PY_LOCKS[path.name]
    if path.name in _NODE_LOCKS:
        return _NODE_LOCKS[path.name]
    if path.name == "yarn.lock":
        berry = (folder / ".yarnrc.yml").is_file() or "__metadata:" in _read(folder / "yarn.lock")[:4000]
        return "yarn-berry" if berry else "yarn"
    if re.fullmatch(r"requirements.*\.txt", path.name):
        return "pip-tools" if (folder / f"{path.stem}.in").is_file() else "pip"
    return ""


def _requirement_names(text):
    names = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQUIREMENT.match(line)
        if match:
            names.add(canonicalize_name(match.group(1)))
    return names


def _pep508_names(items):
    return {canonicalize_name(m.group(1)) for item in items if isinstance(item, str) for m in [_REQUIREMENT.match(item)] if m}


def declared_names(root, lockfile, kind):
    path = Path(lockfile)
    folder = Path(root) / path.parent
    if kind == "pip-tools":
        return _requirement_names(_read(folder / f"{path.stem}.in"))
    if kind == "pip":
        return _requirement_names(_read(Path(root) / path))
    if kind in ("poetry", "uv"):
        data = _toml(folder / "pyproject.toml")
        project = data.get("project", {})
        names = _pep508_names(project.get("dependencies", []))
        for group in project.get("optional-dependencies", {}).values():
            names |= _pep508_names(group)
        for group in data.get("dependency-groups", {}).values():
            names |= _pep508_names(group)
        poetry = data.get("tool", {}).get("poetry", {})
        sections = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
        sections += [group.get("dependencies", {}) for group in poetry.get("group", {}).values()]
        for section in sections:
            names |= {canonicalize_name(name) for name in section if name.lower() != "python"}
        names |= _pep508_names(data.get("tool", {}).get("uv", {}).get("dev-dependencies", []))
        return names
    if kind == "pipenv":
        data = _toml(folder / "Pipfile")
        return {canonicalize_name(name) for section in ("packages", "dev-packages") for name in data.get(section, {})}
    try:
        manifest = json.loads(_read(folder / "package.json"))
    except ValueError:
        return set()
    names = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        value = manifest.get(section)
        if isinstance(value, dict):
            names |= set(value)
    return names


def _python_spec(folder):
    data = _toml(folder / "pyproject.toml")
    spec = data.get("project", {}).get("requires-python")
    if isinstance(spec, str) and spec.strip():
        return spec.strip()
    spec = data.get("tool", {}).get("poetry", {}).get("dependencies", {}).get("python")
    if isinstance(spec, str):
        match = re.fullmatch(r"\^(\d+)\.(\d+)(?:\.\d+)?", spec.strip())
        if match:
            return f">={match[1]}.{match[2]},<{int(match[1]) + 1}"
        match = re.fullmatch(r"~(\d+)\.(\d+)(?:\.\d+)?", spec.strip())
        if match:
            return f">={match[1]}.{match[2]},<{match[1]}.{int(match[2]) + 1}"
        return spec.strip()
    return ""


def python_spec(root, lockfiles):
    base = Path(root).resolve()
    for lockfile in lockfiles:
        folder = (base / lockfile).parent.resolve()
        while True:
            spec = _python_spec(folder)
            if spec:
                return spec
            if folder == base or base not in folder.parents:
                break
            folder = folder.parent
    return ""


class Npmrc:
    def __init__(self):
        self.registry = ""
        self.scopes = {}
        self.tokens = {}


def _expand(value, env):
    return re.sub(r"\$\{([^}]+)\}", lambda m: env.get(m.group(1), ""), value)


def _parse_npmrc(text, env, into):
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        value = _expand(value.strip("'\""), env)
        if key == "registry":
            into.registry = value
        elif key.startswith("@") and key.endswith(":registry"):
            into.scopes[key[: -len(":registry")]] = value
        elif key.startswith("//") and key.endswith(":_authToken") and value:
            into.tokens[key[: -len(":_authToken")]] = value
    return into


def load_npmrc(root, lockfile, env=None):
    env = os.environ if env is None else env
    found = Npmrc()
    user = env.get("NPM_CONFIG_USERCONFIG") or env.get("npm_config_userconfig") or (Path(env.get("HOME") or Path.home()) / ".npmrc")
    for path in (Path(user), Path(root) / ".npmrc", (Path(root) / lockfile).parent / ".npmrc"):
        if path.is_file():
            _parse_npmrc(_read(path), env, found)
    return found


def pypi_index(config, env=None):
    env = os.environ if env is None else env
    configured = config.registry.index_url
    if configured != DEFAULT_INDEX:
        return configured
    return env.get("PIP_INDEX_URL") or configured


def npm_registry(name, config, npmrc, env=None):
    env = os.environ if env is None else env
    if name.startswith("@") and "/" in name:
        scoped = npmrc.scopes.get(name.split("/", 1)[0])
        if scoped:
            return scoped
    configured = config.registry.npm_registry
    if configured != DEFAULT_NPM:
        return configured
    return env.get("NPM_CONFIG_REGISTRY") or env.get("npm_config_registry") or npmrc.registry or configured


def npm_auth(registry_url, npmrc):
    parts = urlsplit(registry_url)
    target = f"//{parts.netloc}{parts.path.rstrip('/')}/"
    for prefix, token in npmrc.tokens.items():
        if target.startswith(prefix if prefix.endswith("/") else prefix + "/"):
            return f"Bearer {token}"
    return None
