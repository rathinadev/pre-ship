from dataclasses import dataclass

from .bandit import Bandit
from .base import Outcome, Scanner, table
from .grype import Grype
from .hardcoded import Hardcoded
from .semgrep import Semgrep

__all__ = ["Check", "Outcome", "build", "check"]


@dataclass
class Check:
    scanner: Scanner
    path: str
    version: str
    expected: str

    @property
    def name(self):
        return self.scanner.name

    @property
    def missing(self):
        return not self.path

    @property
    def differs(self):
        return bool(self.version and self.expected and self.version != self.expected)


def build(home, config=None):
    scanners = [Semgrep(home), Bandit(home), Grype(home)]
    if config is None or config.hardcoded.scan:
        scanners.append(Hardcoded(home, config))
    return scanners


def check(scanners):
    expected = table()
    return [
        Check(item, item.locate(), item.version(), str(expected.get(item.name, {}).get("version", "")))
        for item in scanners
    ]
