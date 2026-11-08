from pathlib import Path

from ._vendor.packaging.utils import canonicalize_name
from . import project

_NODE = {"npm", "pnpm", "yarn", "yarn-berry"}


def _plan(kind, name, version, direct, lock):
    notes, commands = [], []
    if kind == "pip-tools":
        pin = f"{name}=={version}"
        if direct:
            notes.append(f"{Path(lock).stem}.in: set {pin}")
        commands.append(f"pip-compile --generate-hashes --upgrade-package {pin}")
    elif kind == "pip":
        if direct:
            notes.append(f"{lock}: change the pin to {name}=={version}")
            commands.append(f"pip install -r {lock}")
        else:
            commands.append(f"pip show {name}")
            notes.append("bump the package that requires it")
    elif kind == "poetry":
        commands += [f"poetry add {name}@{version}"] if direct else [f"poetry update {name}", f"poetry show {name}"]
    elif kind == "uv":
        commands += [f"uv add {name}=={version}"] if direct else [
            f"uv lock --upgrade-package {name}=={version}", f"uv tree --invert --package {name}",
        ]
    elif kind == "pipenv":
        commands += [f"pipenv install {name}=={version}"] if direct else [f"pipenv update {name}", "pipenv graph --reverse"]
    elif kind == "npm":
        commands += [f"npm install {name}@{version}", "npm audit signatures"] if direct else [f"npm explain {name}"]
        if not direct:
            notes.append("bump the package that requires it, or add an overrides entry in package.json")
    elif kind == "pnpm":
        commands += [f"pnpm add {name}@{version}"] if direct else [f"pnpm why {name}"]
        if not direct:
            notes.append("bump the package that requires it, or add a pnpm.overrides entry")
    elif kind == "yarn-berry":
        commands += [f"yarn up {name}@{version}"] if direct else [f"yarn why {name}"]
        if not direct:
            notes.append("bump the package that requires it, or add a resolutions entry")
    elif kind == "yarn":
        commands += [f"yarn upgrade {name}@{version}"] if direct else [f"yarn why {name}"]
        if not direct:
            notes.append("bump the package that requires it, or add a resolutions entry")
    return notes, commands


def build(action, root):
    target = action.upgrade.get("recommended") or action.minimum
    if action.kind != "upgrade_dep" or not target or not action.declared_in:
        return {}
    lock = action.declared_in[0]
    kind = project.manager(lock, root)
    if not kind:
        return {}
    names = project.declared_names(root, lock, kind)
    key = action.package_name if kind in _NODE else canonicalize_name(action.package_name)
    direct = key in names or kind == "pip"
    notes, commands = _plan(kind, action.package_name, target, direct, lock)
    return {"manager": kind, "direct": direct, "version": target, "notes": notes, "commands": commands}
