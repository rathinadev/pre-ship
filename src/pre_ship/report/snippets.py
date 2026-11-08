from pathlib import Path

from ..model import is_secret_rule as _is_secret_rule
from ..text import clean

_MAX_WIDTH = 160


def is_secret_rule(finding):
    return _is_secret_rule(finding.check_id)


def excerpt(root, finding, context=2, limit=8):
    base = Path(root).resolve()
    try:
        path = (base / finding.file_path).resolve()
        if not path.is_relative_to(base) or not path.is_file():
            return None
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    first = finding.line or 1
    last = max(finding.end_line or first, first)
    start = max(1, first - context)
    end = min(len(lines), last + context, start + limit - 1)
    return [(number, clean(lines[number - 1])[:_MAX_WIDTH], first <= number <= last) for number in range(start, end + 1)]
