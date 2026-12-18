"""Lightweight technology fingerprinting from one already-fetched homepage response."""

from typing import List

import config
from modules.finding import Finding
from modules.http_client import HttpResult


def check(base_url: str, result: HttpResult) -> List[Finding]:
    findings: List[Finding] = []
    if not result.ok:
        return findings

    headers = {k.lower(): v for k, v in (result.headers or {}).items()}
    body_lower = result.body.lower()
    cookies = headers.get("set-cookie", "").lower()

    detected = []
    for tech, sig in config.TECH_SIGNATURES.items():
        hit = False
        for needle in sig.get("meta", []):
            if needle.lower() in body_lower:
                hit = True
                break
        if not hit:
            for hname, hval in sig.get("header", {}).items():
                actual = headers.get(hname.lower(), "")
                if hval.lower() in actual.lower():
                    hit = True
                    break
        if not hit:
            for ck in sig.get("cookie", []):
                if ck.lower() in cookies:
                    hit = True
                    break
        if hit:
            detected.append(tech)

    if detected:
        findings.append(Finding(
            module="tech", severity="info",
            title="Detected technologies: " + ", ".join(sorted(detected)),
            detail="Knowing the stack helps prioritize which CVEs/advisories to watch for. "
                   "This is informational, not a vulnerability by itself.",
            url=result.final_url,
        ))

    return findings
