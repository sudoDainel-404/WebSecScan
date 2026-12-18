"""
TLS/SSL configuration check.

Only performs a read-only TLS handshake and certificate inspection
(socket connect + wrap_socket) — never sends any HTTP request here.
"""

import datetime
import socket
import ssl
from typing import List
from urllib.parse import urlparse

from modules.finding import Finding

WEAK_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]
CERT_EXPIRY_WARNING_DAYS = 14


def check(base_url: str, timeout: float = 8) -> List[Finding]:
    findings: List[Finding] = []
    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        findings.append(Finding(
            module="ssl", severity="high", title="Site is not served over HTTPS",
            detail="The scanned URL uses plain HTTP, so traffic (including any "
                   "logins or cookies) can be read or altered in transit.",
            recommendation="Serve the site over HTTPS with a valid certificate.",
            url=base_url,
        ))
        return findings

    host = parsed.hostname
    port = parsed.port or 443

    # --- Certificate validity (verified handshake) ---
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                cipher = ssock.cipher()
    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            module="ssl", severity="critical", title="Invalid / untrusted TLS certificate",
            detail="Browsers will show a security warning to visitors. "
                   f"Verification error: {e.verify_message if hasattr(e, 'verify_message') else e}",
            recommendation="Install a valid certificate from a trusted CA (e.g. Let's Encrypt).",
            url=base_url,
        ))
        return findings
    except Exception as e:
        findings.append(Finding(
            module="ssl", severity="info", title="Could not complete TLS handshake",
            detail=str(e), url=base_url,
        ))
        return findings

    # --- Expiry ---
    try:
        not_after = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.datetime.utcnow()).days
        if days_left < 0:
            findings.append(Finding(
                module="ssl", severity="critical", title="TLS certificate has expired",
                detail=f"Certificate expired on {cert['notAfter']}.",
                recommendation="Renew the TLS certificate immediately.", url=base_url,
            ))
        elif days_left <= CERT_EXPIRY_WARNING_DAYS:
            findings.append(Finding(
                module="ssl", severity="medium", title="TLS certificate expiring soon",
                detail=f"Certificate expires in {days_left} day(s), on {cert['notAfter']}.",
                recommendation="Renew the TLS certificate before it expires.", url=base_url,
            ))
    except Exception:
        pass

    # --- Protocol version actually negotiated by our (modern) client ---
    if proto in WEAK_PROTOCOLS:
        findings.append(Finding(
            module="ssl", severity="high", title=f"Weak TLS protocol negotiated: {proto}",
            detail=f"The server accepted a connection using {proto}, which has known "
                   "weaknesses and is deprecated.",
            recommendation="Disable SSLv2/SSLv3/TLS 1.0/1.1; support only TLS 1.2+.",
            url=base_url,
        ))

    # --- Does the server ALSO still accept legacy protocols? ---
    # A modern Python client negotiates TLS1.2/1.3 by default, which can hide
    # the fact the server still accepts old, weak versions for older clients.
    # We test this directly with a protocol-capped handshake (no certificate
    # trust decision is made here - we only check whether the handshake
    # completes at all under that legacy protocol ceiling).
    for legacy_name, legacy_version in (("TLSv1", ssl.TLSVersion.TLSv1),
                                         ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            legacy_ctx.check_hostname = False
            legacy_ctx.verify_mode = ssl.CERT_NONE
            legacy_ctx.minimum_version = legacy_version
            legacy_ctx.maximum_version = legacy_version
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with legacy_ctx.wrap_socket(sock, server_hostname=host):
                    pass
            findings.append(Finding(
                module="ssl", severity="high",
                title=f"Server still accepts {legacy_name} connections",
                detail=f"Even though a modern client negotiated {proto}, the server did "
                       f"not refuse a handshake capped at {legacy_name}, which remains "
                       "reachable by legacy/forced-downgrade clients.",
                recommendation=f"Disable {legacy_name} support in the server's TLS configuration.",
                url=base_url,
            ))
        except ssl.SSLError:
            pass  # good: server rejected the legacy protocol
        except Exception:
            pass  # network hiccup on this probe - not conclusive, skip silently

    # --- Cipher strength (rough heuristic) ---
    if cipher:
        cipher_name, _, bits = cipher
        if bits and bits < 128:
            findings.append(Finding(
                module="ssl", severity="high", title=f"Weak cipher negotiated: {cipher_name} ({bits}-bit)",
                detail="The negotiated cipher suite offers weak encryption strength.",
                recommendation="Disable weak/export ciphers in the server's TLS configuration.",
                url=base_url,
            ))
        if any(weak in cipher_name for weak in ("RC4", "DES", "MD5", "NULL", "EXPORT")):
            findings.append(Finding(
                module="ssl", severity="critical", title=f"Insecure cipher negotiated: {cipher_name}",
                detail="This cipher suite is considered broken/insecure.",
                recommendation="Remove this cipher suite from the server's TLS configuration.",
                url=base_url,
            ))

    return findings
