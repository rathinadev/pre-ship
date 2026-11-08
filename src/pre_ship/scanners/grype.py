import re

from ..errors import UserError
from ..runner import run
from ..text import clean
from .base import Scanner

_BUILT = re.compile(r"^\s*Built:\s*(\d{4}-\d{2}-\d{2})", re.MULTILINE)


class Grype(Scanner):
    name = "grype"
    managed = ("bin", "grype")

    def env(self):
        env = super().env()
        env["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
        env["GRYPE_DB_CACHE_DIR"] = str(self.home / "grype-db")
        return env

    def command(self, exe, out, ignored):
        cmd = [exe, "dir:.", "-o", "json", "--file", str(out), "--add-cpes-if-none"]
        for name in ignored:
            cmd += ["--exclude", f"./{name.rstrip('/')}/**"]
        return cmd

    def failure(self, done):
        text = f"{done.stderr or ''}{done.stdout or ''}"
        if "max allowed age" in text.lower():
            return "the database is older than Grype accepts and could not be updated. Connect to the network and run pre-ship again"
        return super().failure(done)

    def inspect(self, data, outcome):
        outcome.info["findings"] = len(data.get("matches", []))
        built = ((data.get("descriptor") or {}).get("db") or {}).get("status", {}).get("built", "")
        if built:
            outcome.info["database_built"] = clean(built)[:10]

    def update_database(self):
        try:
            done = run([self.locate(), "db", "update"], timeout=600, env=self.env())
        except UserError as err:
            return False, str(err)
        return done.returncode == 0, clean(done.stderr or done.stdout).strip()

    def database_built(self):
        try:
            done = run([self.locate(), "db", "status"], timeout=60, env=self.env())
        except UserError:
            return ""
        match = _BUILT.search(done.stdout or done.stderr or "")
        return match.group(1) if match and not match.group(1).startswith("0001") else ""
