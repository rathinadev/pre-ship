from .base import Scanner

DEFAULT_EXCLUDES = ".svn,CVS,.bzr,.hg,.git,__pycache__,.tox,.eggs,*.egg"


class Bandit(Scanner):
    name = "bandit"
    managed = ("venv", "bin", "bandit")
    accepted = (0, 1)

    def command(self, exe, out, ignored):
        cmd = [
            exe, "--recursive", ".", "--severity-level", "low", "--confidence-level", "low",
            "--format", "json", "--output", str(out),
        ]
        folders = [name for name in ignored if "," not in name]
        if folders:
            extra = ",".join(f"./{name}" for name in folders)
            cmd += ["--exclude", f"{DEFAULT_EXCLUDES},{extra}"]
        return cmd

    def inspect(self, data, outcome):
        outcome.info["findings"] = len(data.get("results", []))
        outcome.info["files"] = len([key for key in data.get("metrics", {}) if key != "_totals"])
        if data.get("errors"):
            outcome.warnings.append(f"{len(data['errors'])} files could not be analysed")
