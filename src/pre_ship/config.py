import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .errors import UserError
from .text import clean

SEVERITIES = ("critical", "high", "medium", "low", "info")

# dotted key -> (type, default, allowed values)
SPEC = {
    "severity": ("str", "medium", SEVERITIES),
    "exclude": ("list", (), None),
    "fail_on": ("str", "", ("",) + SEVERITIES),
    "registry.verify": ("str", "auto", ("auto", "always", "never")),
    "registry.index_url": ("str", "https://pypi.org/simple", None),
    "registry.npm_registry": ("str", "https://registry.npmjs.org", None),
    "registry.internal_packages": ("list", (), None),
    "registry.second_opinion": ("str", "osv", ("osv", "none")),
    "registry.min_release_age_days": ("int", 7, None),
    "hardcoded.scan": ("bool", True, None),
    "hardcoded.emails": ("bool", True, None),
    "hardcoded.urls": ("bool", True, None),
    "hardcoded.comments": ("bool", False, None),
    "hardcoded.tests": ("bool", False, None),
    "hardcoded.strict": ("bool", False, None),
    "hardcoded.allow_domains": ("list", (), None),
    "hardcoded.allow_emails": ("list", (), None),
    "hardcoded.allow_urls": ("list", (), None),
    "hardcoded.exclude": ("list", (), None),
}
TABLES = ("registry", "hardcoded")


@dataclass(frozen=True)
class Registry:
    verify: str
    index_url: str
    npm_registry: str
    internal_packages: tuple
    second_opinion: str
    min_release_age_days: int


@dataclass(frozen=True)
class Hardcoded:
    scan: bool
    emails: bool
    urls: bool
    comments: bool
    tests: bool
    strict: bool
    allow_domains: tuple
    allow_emails: tuple
    allow_urls: tuple
    exclude: tuple


@dataclass(frozen=True)
class Config:
    severity: str
    exclude: tuple
    fail_on: str
    registry: Registry
    hardcoded: Hardcoded


def user_config_path(env=None):
    env = os.environ if env is None else env
    base = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base).expanduser() / "pre-ship" / "config.toml"


def scanner_home(env=None):
    env = os.environ if env is None else env
    return Path(env.get("PRE_SHIP_HOME") or Path.home() / ".pre-ship").expanduser()


def _coerce(key, value, source):
    kind, _, allowed = SPEC[key]
    if kind == "str":
        if not isinstance(value, str):
            raise UserError(f"{source}: '{key}' must be text.")
        value = value.strip()
        if allowed is not None:
            value = value.lower()
            if value not in allowed:
                choices = ", ".join(repr(item) for item in allowed if item)
                raise UserError(f"{source}: '{key}' must be one of {choices}.")
    elif kind == "int":
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise UserError(f"{source}: '{key}' must be a whole number, 0 or more.")
    elif kind == "bool":
        if not isinstance(value, bool):
            raise UserError(f"{source}: '{key}' must be true or false.")
    else:
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise UserError(f"{source}: '{key}' must be a list of text values.")
        value = tuple(item.strip() for item in value if item.strip())
    return value


def _take(found, key, value, source, warnings):
    if key not in SPEC:
        warnings.append(f"{source}: unknown setting '{key}' ignored.")
        return
    found[key] = _coerce(key, value, source)


def _from_toml(path, warnings):
    source = str(path)
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as err:
        raise UserError(f"{source}: can't be read ({err.strerror}).") from None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as err:
        raise UserError(f"{source}: isn't valid TOML ({clean(err)}).") from None
    found = {}
    for name, value in data.items():
        if name in TABLES and isinstance(value, dict):
            for sub, item in value.items():
                _take(found, f"{name}.{sub}", item, source, warnings)
        else:
            _take(found, name, value, source, warnings)
    return found


def _from_env(env):
    found = {}
    for key, (kind, _, _) in SPEC.items():
        name = "PRE_SHIP_" + key.replace(".", "_").upper()
        raw = env.get(name)
        if raw is None:
            continue
        if kind == "int":
            try:
                value = int(raw)
            except ValueError:
                raise UserError(f"{name}: must be a whole number.") from None
        elif kind == "bool":
            if raw.strip().lower() not in ("1", "0", "true", "false", "yes", "no", "on", "off"):
                raise UserError(f"{name}: must be true or false.")
            value = raw.strip().lower() in ("1", "true", "yes", "on")
        elif kind == "list":
            value = raw.split(",")
        else:
            value = raw
        found[key] = _coerce(key, value, name)
    return found


def _build(values):
    def group(prefix, cls):
        names = [key.split(".", 1)[1] for key in SPEC if key.startswith(prefix + ".")]
        return cls(**{name: values[f"{prefix}.{name}"] for name in names})

    return Config(
        severity=values["severity"],
        exclude=values["exclude"],
        fail_on=values["fail_on"],
        registry=group("registry", Registry),
        hardcoded=group("hardcoded", Hardcoded),
    )


def load(root=None, env=None, overrides=None):
    env = os.environ if env is None else env
    warnings = []
    layers = []
    user = user_config_path(env)
    if user.is_file():
        layers.append(_from_toml(user, warnings))
    if root is not None:
        repo = Path(root) / ".pre-ship.toml"
        if repo.is_file():
            layers.append(_from_toml(repo, warnings))
    layers.append(_from_env(env))
    layers.append({key: _coerce(key, value, "the command line") for key, value in (overrides or {}).items() if value is not None})
    merged = {key: default for key, (_, default, _) in SPEC.items()}
    for layer in layers:
        merged.update(layer)
    return _build(merged), warnings
