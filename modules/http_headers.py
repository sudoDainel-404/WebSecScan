"""Checks HTTP response and security headers. Read-only: a single GET."""

from typing import List

import config
from modules.finding import Finding
from modules.http_client import HttpResult, fetch


def check(base_url: str, result: HttpResult = None) -> List[Finding]:
    findings = []
    result = result or fetch(base_url)

    if not result.ok:
        findings.append(Finding(
            module="headers", severity="info", title="Could not fetch homepage",
            detail=result.error, url=base_url,
        ))
        return findings

    headers = {k.title(): v for k, v in (result.headers or {}).items()}

    # 1. Missing security headers
    for name, (sev, explanation) in config.SECURITY_HEADERS.items():
        if name == "X-Frame-Options" and "Content-Security-Policy" in headers:
            if "frame-ancestors" in headers.get("Content-Security-Policy", "").lower():
                continue  # covered by CSP instead
        if name not in headers:
            findings.append(Finding(
                module="headers", severity=sev,
                title=f"Missing {name} header",
                detail=explanation,
                recommendation=f"Add a '{name}' response header.",
                url=result.final_url,
            ))

    # 2. Information disclosure via fingerprinting headers
    for name in config.FINGERPRINT_HEADERS:
        if name in headers and headers[name]:
            findings.append(Finding(
                module="headers", severity="low",
                title=f"{name} header reveals software/version",
                detail="Exposing exact server/framework versions makes it easier "
                       "for an attacker to look up known vulnerabilities for that version.",
                evidence=f"{name}: {headers[name]}",
                recommendation=f"Suppress or generalize the '{name}' header.",
                url=result.final_url,
            ))

    # 3. HTTPS redirect check (only meaningful if we were given an http:// URL)
    if base_url.lower().startswith("http://"):
        if result.final_url.lower().startswith("https://"):
            pass  # good: redirected to https
        else:
            findings.append(Finding(
                module="headers", severity="high",
                title="Site does not redirect HTTP to HTTPS",
                detail="Visitors who type the plain http:// address stay unencrypted, "
                       "exposing them to interception/downgrade attacks.",
                recommendation="Add a server-side redirect from HTTP to HTTPS.",
                url=base_url,
            ))

    # 4. Cookies without Secure/HttpOnly/SameSite — http_client joins repeated
    #    Set-Cookie headers with "\n" so we can recover each one here.
    raw_cookies = []
    if result.headers:
        for k, v in result.headers.items():
            if k.lower() == "set-cookie":
                raw_cookies.extend(v.split("\n"))
    for cookie in raw_cookies:
        cookie_name = cookie.split("=", 1)[0].strip()
        lower = cookie.lower()
        missing = []
        if "secure" not in lower and result.final_url.startswith("https"):
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            findings.append(Finding(
                module="headers", severity="medium",
                title=f"Cookie '{cookie_name}' missing {'/'.join(missing)} flag(s)",
                detail="Cookies without these flags are more vulnerable to theft via "
                       "XSS (missing HttpOnly), interception over plain HTTP (missing Secure), "
                       "or CSRF (missing SameSite).",
                evidence=cookie,
                recommendation=f"Set the {'/'.join(missing)} attribute(s) on this cookie.",
                url=result.final_url,
            ))

    return findings
