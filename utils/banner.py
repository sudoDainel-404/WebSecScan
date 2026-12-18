"""Startup banner for WebSecScan."""

import platform

from utils.colors import cyan, grey
from version import __version__

_LOGO = r"""
 __    __     _    ____
/ / /\ \ \___| |__/ ___|  ___  ___ _ __
\ \/  \/ / _ \ '_ \___ \ / _ \/ __| '_ \
 \  /\  /  __/ |_) |__) |  __/ (__| | | |
  \/  \/ \___|_.__/____/ \___|\___|_| |_|
"""


def print_banner() -> None:
    print(cyan(_LOGO))
    py = platform.python_version()
    print(grey(f"  WebSecScan v{__version__}  |  Python {py}  |  passive & non-destructive"))
    print(grey("  Only run this against sites you own or are authorized to test.\n"))
