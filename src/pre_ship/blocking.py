import os


def mark():
    path = os.environ.get("PRE_SHIP_BLOCKED_FILE")
    if path:
        try:
            with open(path, "w") as handle:
                handle.write("1")
        except OSError:
            pass
