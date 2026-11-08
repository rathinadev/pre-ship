NOTICE = "pre-ship is open source (Apache-2.0)."

_ART = (
    '  ####   ####   #####        ####  #   #  #####  ####',
    '  #   #  #   #  #           #      #   #    #    #   #',
    '  ####   ####   ####   ###   ###   #####    #    ####',
    '  #      #  #   #               #  #   #    #    #',
    '  #      #   #  #####       ####   #   #  #####  #',
)


def banner(version):
    tagline = f"  pre-ship {version} | catch hardcoded values and known vulnerabilities before you ship"
    return "\n".join(_ART) + "\n\n" + tagline + "\n"


def wanted(stream):
    return stream.isatty()
