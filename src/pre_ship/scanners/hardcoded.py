import json
import time
from dataclasses import asdict
from pathlib import Path

from .. import git, hardcoded as rules
from .base import Outcome, Scanner


class Hardcoded(Scanner):
    name = "hardcoded"

    def __init__(self, home, config=None):
        super().__init__(home)
        self.settings = rules.Settings.from_config(config) if config else rules.Settings()

    def locate(self):
        return "built-in"

    def version(self):
        return "built-in"

    def run(self, root, out_dir, ignored):
        start = time.monotonic()
        try:
            why = {}
            matches = rules.scan_files(root, git.scan_files(root), self.settings, why)
            out = Path(out_dir) / "hardcoded.json"
            out.write_text(json.dumps([asdict(item) for item in matches]), encoding="utf-8")
        except OSError as err:
            return Outcome(self.name, "failed", "built-in", time.monotonic() - start, detail=err.strerror or str(err))
        outcome = Outcome(self.name, "ok", "built-in", time.monotonic() - start, out)
        outcome.info["findings"] = len(matches)
        if why:
            outcome.warnings.append("not read: " + ", ".join(f"{count} {reason}" for reason, count in sorted(why.items())))
        return outcome
