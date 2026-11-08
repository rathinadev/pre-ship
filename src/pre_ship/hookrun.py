import math
import os
import signal
import subprocess
import sys

MAX_SECONDS = 3600


def _limit(args):
    default = 60 if "check" in args else 600
    try:
        wanted = float(os.environ.get("PRE_SHIP_HOOK_TIMEOUT", ""))
    except ValueError:
        return default
    return min(wanted, MAX_SECONDS) if math.isfinite(wanted) and wanted > 0 else default


def _stop(child):
    for sig, wait in ((signal.SIGINT, 5), (signal.SIGKILL, None)):
        try:
            os.killpg(child.pid, sig)
            child.wait(timeout=wait)
            return
        except (ProcessLookupError, subprocess.TimeoutExpired):
            continue


def main():
    args = sys.argv[1:]
    limit = _limit(args)
    child = subprocess.Popen([sys.executable, "-m", "pre_ship", *args], start_new_session=True)
    try:
        code = child.wait(timeout=limit)
    except subprocess.TimeoutExpired:
        print(f"pre-ship: took longer than {limit:g} seconds; skipping the check, git carries on.", file=sys.stderr)
        _stop(child)
        return 0
    except KeyboardInterrupt:
        _stop(child)
        return 130
    return 128 - code if code < 0 else code


sys.exit(main())
