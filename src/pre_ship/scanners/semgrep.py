from ..text import clean
from .base import Scanner, table

PARSE_ERRORS = {"PartialParsing", "SyntaxError", "LexicalError", "ParseError", "SpecifiedParseError"}


def _kind(error):
    kind = error.get("type")
    if isinstance(kind, list) and kind:
        kind = kind[0]
    return str(kind)


class Semgrep(Scanner):
    name = "semgrep"
    managed = ("venv", "bin", "semgrep")
    timeout = 1500
    accepted = (0, 1)

    def command(self, exe, out, ignored):
        cmd = [exe, "scan"]
        for config in table()["semgrep"]["configs"]:
            cmd += ["--config", config]
        return cmd + ["--json", "--output", str(out), "--quiet", "--disable-version-check", "."]

    def failure(self, done):
        message = super().failure(done)
        if done.returncode == 2 and ":" not in message:
            message += " (Semgrep usually stops like this when it can't download its rules from semgrep.dev; check your network or proxy)"
        return message

    def inspect(self, data, outcome):
        outcome.info["findings"] = len(data.get("results", []))
        parse, other = set(), {}
        for error in data.get("errors", []):
            path = error.get("path") or ""
            if _kind(error) in PARSE_ERRORS:
                parse.add(path)
            else:
                other.setdefault(_kind(error), set()).add(path)
        if parse:
            outcome.warnings.append(f"{len(parse)} files could not be fully parsed")
        for kind, paths in sorted(other.items()):
            outcome.warnings.append(f"{len(paths)} files had a {clean(kind)} error")
