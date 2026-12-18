"""
CORS (Cross-Origin Resource Sharing) misconfiguration check.

We send a normal GET with an Origin header carrying a harmless, clearly
foreign test domain, and look at what the server reflects back. We never
try to actually read cross-origin data (there's nothing client-side here
to exploit the misconfiguration with) - we only inspect the response
headers, which is what a real attacker's browser would also see.
"""

from typing import List

from modules.finding import Finding
from modules.http_client import fetch

_PROBE_ORIGIN = "https://websecscan-probe.invalid"


def check(base_url: str) -> List[Finding]:
    findings: List[Finding] = []
    result = fetch(base_url, extra_headers={"Origin": _PROBE_ORIGIN})
    if not result.ok or not result.headers:
        return findings

    headers = {k.lower(): v for k, v in result.headers.items()}
    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials", "").lower()

    if acao == "*" and acac == "true":
        findings.append(Finding(
            module="cors", severity="critical",
            title="CORS allows any origin together with credentials",
            detail="Access-Control-Allow-Origin: * combined with "
                   "Access-Control-Allow-Credentials: true is invalid per spec but some "
                   "proxies/frameworks still enforce it, letting any website read "
                   "authenticated responses from a logged-in visitor's browser.",
            evidence="Access-Control-Allow-Origin: * / Access-Control-Allow-Credentials: true",
            recommendation="Return a specific, validated Origin instead of '*' when credentials are allowed.",
            url=result.final_url,
        ))
    elif acao == _PROBE_ORIGIN:
        sev = "critical" if acac == "true" else "high"
        findings.append(Finding(
            module="cors", severity=sev,
            title="CORS reflects arbitrary Origin header",
            detail="The server echoed back our made-up test Origin instead of checking it "
                   "against an allow-list, meaning any website can make the victim's "
                   f"browser fetch data from this site{' with their session cookies' if acac=='true' else ''}.",
            evidence=f"Sent 'Origin: {_PROBE_ORIGIN}' -> received 'Access-Control-Allow-Origin: {acao}'",
            recommendation="Validate the Origin header against an explicit allow-list server-side.",
            url=result.final_url,
        ))
    elif acao == "*":
        findings.append(Finding(
            module="cors", severity="info",
            title="CORS allows any origin (no credentials)",
            detail="Access-Control-Allow-Origin: * is present without credentials allowed - "
                   "acceptable for a fully public API, worth confirming that's intentional.",
            evidence="Access-Control-Allow-Origin: *",
            url=result.final_url,
        ))

    return findings
