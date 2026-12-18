"""
Checks for common sensitive files/paths being publicly accessible.

This ONLY sends a GET to each path and looks at the status code and a
small content snippet to decide whether something real is exposed there.
It never attempts to read, parse, download in full, or make use of
whatever it finds (e.g. it does not try to use leaked credentials or
clone an exposed .git repo) - the point is to report that the path is
reachable, not to extract its contents.
"""

from typing import List
from urllib.parse import urljoin

import config
from modules.finding import Finding
from modules.http_client import fetch

# Generic "soft 404" pages (server returns HTTP 200 for everything) would
# cause false positives. We fetch one random, almost-certainly-missing path
# first and use it as a baseline to compare content length / status against.
_PROBE_PATH = "websecscan-nonexistent-check-8f3a1c2e/"


def _looks_like_real_hit(body: str, status: int, baseline_status: int, baseline_len: int) -> bool:
    if status >= 400:
        return False
    # If the baseline "random path" also returned 200 with very similar
    # length, this server fakes 200s for everything (soft-404) - skip it.
    if baseline_status == status and abs(len(body) - baseline_len) < 25:
        return False
    return True


def check(base_url: str) -> List[Finding]:
    findings: List[Finding] = []

    baseline = fetch(urljoin(base_url, _PROBE_PATH))
    baseline_status = baseline.status if baseline.ok else 0
    baseline_len = len(baseline.body) if baseline.ok else 0

    for path, severity, explanation in config.SENSITIVE_PATHS:
        url = urljoin(base_url, path)
        result = fetch(url)
        if not result.ok:
            continue

        if severity == "info":
            # These are "nice to see" informational paths (robots.txt etc.) -
            # only report if actually present with a clean 200.
            if result.status == 200 and _looks_like_real_hit(result.body, result.status, baseline_status, baseline_len):
                findings.append(Finding(
                    module="exposure", severity="info",
                    title=f"{path} is present",
                    detail=explanation, url=result.final_url,
                ))
            continue

        if _looks_like_real_hit(result.body, result.status, baseline_status, baseline_len):
            findings.append(Finding(
                module="exposure", severity=severity,
                title=f"Publicly accessible: /{path}",
                detail=explanation,
                evidence=f"HTTP {result.status} at {result.final_url}",
                recommendation="Remove this file/path from the publicly served directory, "
                               "or block access to it at the web-server level.",
                url=result.final_url,
            ))

    return findings
