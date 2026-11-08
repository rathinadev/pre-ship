import sys


def _start():
    try:
        from .cli import main
        return main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        return 130
    except BaseException as err:
        print(f"pre-ship: error: could not start ({type(err).__name__}: {err}).", file=sys.stderr)
        return 2


sys.exit(_start())
