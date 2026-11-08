from . import PROG, __version__
from ._vendor.packaging.version import InvalidVersion, Version
from .errors import UserError
from .registry import http

URL = "https://pypi.org/pypi/pre-ship/json"


def run():
    try:
        newest = str(http.get_json(URL)["info"]["version"])
    except (UserError, KeyError, TypeError) as err:
        raise UserError(f"couldn't look up the newest release ({err})") from None
    try:
        newer = Version(newest) > Version(__version__)
    except InvalidVersion:
        newer = newest != __version__
    if not newer:
        print(f"{PROG}: you already run the newest release ({__version__}).")
        return 0
    print(f"{PROG}: a newer release is available: {newest} (you have {__version__}). Upgrade with:")
    print("  pipx upgrade pre-ship")
    print("  pip install --upgrade pre-ship")
    return 0
