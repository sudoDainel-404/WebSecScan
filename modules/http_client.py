"""
A small, safe HTTP client used by every module.

Design rules (why this file exists instead of just calling urllib everywhere):
  - Every request is GET or HEAD only. No POST/PUT/DELETE, ever.
  - Every request carries a short timeout and a capped read size, so a
    single slow/huge response can't hang or exhaust the scanner.
  - Redirects are followed manually (capped at config.MAX_REDIRECTS) so we
    always know, and can report, the final URL that was actually reached.
  - TLS certificate errors are caught and returned as data (a Finding),
    never silently swallowed by disabling verification.
  - A tiny per-host delay (config.REQUEST_DELAY) keeps the scan gentle.
"""

import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import urljoin, urlparse

import config

_last_request_time: Dict[str, float] = {}
MAX_BODY_BYTES = 300_000  # cap what we read into memory


@dataclass
class HttpResult:
    ok: bool
    status: int = 0
    headers: Optional[Dict[str, str]] = None
    body: str = ""
    final_url: str = ""
    error: str = ""
    tls_error: bool = False


class _NoRedirect(urllib.request.HTTPErrorProcessor):
    """Stops urllib from auto-following redirects so we can do it ourselves."""

    def http_response(self, request, response):
        return response

    https_response = http_response


def _merge_headers(pairs) -> Dict[str, str]:
    """Combine repeated headers (e.g. multiple Set-Cookie) joined by newline,
    so callers can still .split('\\n') to recover each individual value."""
    merged: Dict[str, str] = {}
    for k, v in pairs:
        if k in merged:
            merged[k] = merged[k] + "\n" + v
        else:
            merged[k] = v
    return merged


def _throttle(url: str) -> None:
    host = urlparse(url).netloc
    now = time.monotonic()
    last = _last_request_time.get(host, 0)
    wait = config.REQUEST_DELAY - (now - last)
    if wait > 0:
        time.sleep(wait)
    _last_request_time[host] = time.monotonic()


def fetch(url: str, method: str = "GET", extra_headers: Optional[dict] = None,
          follow_redirects: bool = True, timeout: float = None) -> HttpResult:
    """Perform a single safe GET/HEAD request, following redirects manually."""
    timeout = timeout or config.DEFAULT_TIMEOUT
    headers = {"User-Agent": config.USER_AGENT, "Accept": "*/*"}
    if extra_headers:
        headers.update(extra_headers)

    current_url = url
    redirects_left = config.MAX_REDIRECTS if follow_redirects else 0
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    while True:
        _throttle(current_url)
        req = urllib.request.Request(current_url, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                resp_headers = _merge_headers(resp.getheaders())
                raw = resp.read(MAX_BODY_BYTES)
                body = raw.decode(resp.headers.get_content_charset() or "utf-8", errors="replace")

            if status in (301, 302, 303, 307, 308) and redirects_left > 0 and "Location" in resp_headers:
                current_url = urljoin(current_url, resp_headers["Location"])
                redirects_left -= 1
                continue

            return HttpResult(ok=True, status=status, headers=resp_headers, body=body, final_url=current_url)

        except urllib.error.HTTPError as e:
            # HTTPError is still a real response (e.g. 404, 403) - not a transport failure
            try:
                resp_headers = _merge_headers(e.headers.items()) if e.headers else {}
                raw = e.read(MAX_BODY_BYTES) if hasattr(e, "read") else b""
                body = raw.decode("utf-8", errors="replace")
            except Exception:
                resp_headers, body = {}, ""
            return HttpResult(ok=True, status=e.code, headers=resp_headers, body=body, final_url=current_url)

        except ssl.SSLCertVerificationError as e:
            return HttpResult(ok=False, error=str(e), final_url=current_url, tls_error=True)
        except urllib.error.URLError as e:
            # Only a genuine certificate-trust problem counts as "this really is an
            # HTTPS endpoint, just with a bad cert" (tls_error=True). A generic
            # ssl.SSLError such as WRONG_VERSION_NUMBER means the server on this
            # port isn't speaking TLS at all (e.g. it's actually plain HTTP), so
            # that must NOT be treated the same - the caller should fall back to
            # plain http:// instead of reporting a fake certificate issue.
            is_cert_issue = isinstance(e.reason, ssl.SSLCertVerificationError)
            return HttpResult(ok=False, error=str(e.reason), final_url=current_url, tls_error=is_cert_issue)
        except (socket.timeout, ConnectionError, OSError) as e:
            return HttpResult(ok=False, error=str(e), final_url=current_url)
