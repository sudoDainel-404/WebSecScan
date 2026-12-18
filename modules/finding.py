"""Shared data model for a single scan finding."""

from dataclasses import dataclass, field
from typing import Optional

from config import SEVERITY_ORDER


@dataclass
class Finding:
    module: str                  # e.g. "headers", "ssl", "exposure"
    severity: str                # critical | high | medium | low | info
    title: str                   # short one-line summary
    detail: str                  # longer explanation of the issue
    evidence: str = ""           # what was actually observed (header value, path, etc.)
    recommendation: str = ""     # how to fix it
    url: Optional[str] = None

    def sort_key(self):
        return (SEVERITY_ORDER.get(self.severity, 99), self.module, self.title)
