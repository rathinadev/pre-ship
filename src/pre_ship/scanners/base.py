import json
import os
import re
import time
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

from ..errors import UserError
from ..runner import run as run_process
from ..text import clean

_VERSION = re.compile(r"(\d+\.\d+\.\d+)")


@dataclass
class Outcome:
    name: str
    status: str
    version: str = ""
    seconds: float = 0.0
    path: Path | None = None
    detail: str = ""
    warnings: list = field(default_factory=list)
    info: dict = field(default_factory=dict)


def table():
    text = resources.files("pre_ship").joinpath("data", "scanners.toml").read_text(encoding="utf-8")
    return tomllib.loads(text)


class Scanner:
    name = ""
    managed = ()
    version_args = ("--version",)
    timeout = 900
    accepted = (0,)

    def __init__(self, home):
        self.home = Path(home)

    def locate(self):
        installed = self.home.joinpath(*self.managed)
        return str(installed) if installed.is_file() else ""

    def env(self):
        env = dict(os.environ)
        env["PATH"] = os.pathsep.join([str(self.home / "venv" / "bin"), env.get("PATH", "")])
        return env

    def command(self, exe, out, ignored):
        raise NotImplementedError

    def inspect(self, data, outcome):
        pass

    def failure(self, done):
        text = clean(done.stderr or done.stdout).strip()
        last = text.splitlines()[-1] if text else ""
        return f"exit {done.returncode}: {last[:300]}" if last else f"exit {done.returncode}"

    def version(self):
        exe = self.locate()
        if not exe:
            return ""
        try:
            done = run_process([exe, *self.version_args], timeout=30, env=self.env())
        except UserError:
            return ""
        match = _VERSION.search(done.stdout or done.stderr or "")
        return match.group(1) if match else ""

    def run(self, root, out_dir, ignored):
        exe = self.locate()
        if not exe:
            return Outcome(self.name, "missing")
        out = Path(out_dir) / f"{self.name}.json"
        version = self.version()
        start = time.monotonic()
        try:
            done = run_process(self.command(exe, out, ignored), cwd=root, timeout=self.timeout, env=self.env())
        except UserError as err:
            return Outcome(self.name, "failed", version, time.monotonic() - start, detail=str(err))
        seconds = time.monotonic() - start
        if done.returncode not in self.accepted or not out.is_file():
            return Outcome(self.name, "failed", version, seconds, detail=self.failure(done))
        try:
            data = json.loads(out.read_text(encoding="utf-8"))
        except ValueError:
            return Outcome(self.name, "failed", version, seconds, detail=f"{self.name} wrote output that is not valid JSON.")
        outcome = Outcome(self.name, "ok", version, seconds, out)
        self.inspect(data, outcome)
        return outcome
