"""
Minimal ANSI color helper (no external dependency).

Colors are automatically disabled when stdout is not a terminal, or when
the NO_COLOR / WEBSECSCAN_NO_COLOR environment variable is set, so piping
output to a file or another program stays clean.
"""

import os
import sys

_ENABLED = sys.stdout.isatty() and not (
    os.environ.get("NO_COLOR") or os.environ.get("WEBSECSCAN_NO_COLOR")
)

_CODES = {
    "red": "31",
    "green": "32",
    "yellow": "33",
    "blue": "34",
    "magenta": "35",
    "cyan": "36",
    "grey": "90",
    "bold": "1",
}


def _wrap(code: str, text: str) -> str:
    if not _ENABLED:
        return text
    return f"\033[{code}m{text}\033[0m"


def red(text: str) -> str:
    return _wrap(_CODES["red"], text)


def green(text: str) -> str:
    return _wrap(_CODES["green"], text)


def yellow(text: str) -> str:
    return _wrap(_CODES["yellow"], text)


def blue(text: str) -> str:
    return _wrap(_CODES["blue"], text)


def magenta(text: str) -> str:
    return _wrap(_CODES["magenta"], text)


def cyan(text: str) -> str:
    return _wrap(_CODES["cyan"], text)


def grey(text: str) -> str:
    return _wrap(_CODES["grey"], text)


def bold(text: str) -> str:
    return _wrap(_CODES["bold"], text)


def ok(text: str) -> str:
    return green(f"[+] {text}")


def warn(text: str) -> str:
    return yellow(f"[!] {text}")


def err(text: str) -> str:
    return red(f"[-] {text}")


def info(text: str) -> str:
    return cyan(f"[*] {text}")


def severity(level: str, text: str) -> str:
    """Color a string according to a finding's severity level."""
    colorer = {
        "critical": red,
        "high": red,
        "medium": yellow,
        "low": cyan,
        "info": grey,
    }.get(level, grey)
    return colorer(text)
