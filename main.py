#!/usr/bin/env python3
"""
WebSecScan - a passive, non-destructive website security scanner.

It fetches public pages and performs read-only checks (HTTP response headers,
TLS/certificate configuration, cookie flags, CORS behaviour, and whether
common sensitive files/paths are publicly reachable), then produces a
plain-language report of what it found and how to fix it.

It never sends exploit payloads, never attempts to brute-force or guess
credentials, never modifies or deletes anything on the target, and never
floods the target with requests (see config.REQUEST_DELAY).

Only scan sites you own or that you have explicit, documented authorization
to test. Scanning a site without authorization may be illegal in your
jurisdiction even when the checks themselves are passive.
"""

import argparse
import sys
from urllib.parse import urlparse

import config
from utils.banner import print_banner
from utils.colors import bold, err, info, ok, warn
from version import __version__

from modules import cors, exposure, http_headers, report, ssl_tls, tech_detect
from modules.http_client import fetch


def normalize_target(raw: str) -> str:
    """Accept a bare domain or a full URL; default to https, falling back to http."""
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw


def resolve_scheme(url: str) -> str:
    """If https fails outright, retry as plain http so the scan can still run
    (and the HTTPS/redirect findings will flag the lack of encryption)."""
    result = fetch(url, method="HEAD")
    if result.ok or result.tls_error:
        return url
    if url.startswith("https://"):
        http_url = "http://" + url[len("https://"):]
        retry = fetch(http_url, method="HEAD")
        if retry.ok:
            return http_url
    return url


def confirm_authorization(target: str, assume_yes: bool) -> bool:
    host = urlparse(target).hostname or target
    print(warn(f"You are about to scan: {host}"))
    print(warn("Only proceed if you own this site or have explicit, documented authorization to test it."))
    if assume_yes:
        return True
    try:
        answer = input(f"Type the domain ('{host}') to confirm authorization and continue: ").strip()
    except EOFError:
        return False
    return answer == host


def run_scan(target: str) -> list:
    all_findings = []

    print(info(f"Fetching {target} ..."))
    homepage = fetch(target)
    if not homepage.ok and not homepage.tls_error:
        print(err(f"Could not reach {target}: {homepage.error}"))
        return all_findings

    print(info("Checking HTTP security headers & cookies ..."))
    all_findings += http_headers.check(target, result=homepage)

    print(info("Checking TLS/certificate configuration ..."))
    all_findings += ssl_tls.check(target)

    print(info("Checking CORS configuration ..."))
    all_findings += cors.check(target)

    print(info("Fingerprinting technologies ..."))
    all_findings += tech_detect.check(target, homepage)

    print(info(f"Probing {len(config.SENSITIVE_PATHS)} common sensitive paths (read-only) ..."))
    all_findings += exposure.check(target)

    return all_findings


def main():
    parser = argparse.ArgumentParser(
        prog="websecscan",
        description="Passive, non-destructive website security scanner.",
    )
    parser.add_argument("target", nargs="?", help="Domain or URL to scan, e.g. example.com")
    parser.add_argument("-y", "--yes", action="store_true",
                         help="Skip the interactive authorization prompt (for CI/automation you already authorized).")
    parser.add_argument("--json", metavar="PATH", help="Write a JSON report to this path.")
    parser.add_argument("--html", metavar="PATH", help="Write an HTML report to this path.")
    parser.add_argument("-v", "--version", action="version", version=f"WebSecScan {__version__}")
    args = parser.parse_args()

    print_banner()

    target_raw = args.target
    if not target_raw:
        try:
            target_raw = input("Target domain or URL: ").strip()
        except EOFError:
            target_raw = ""
    if not target_raw:
        print(err("No target given."))
        sys.exit(1)

    target = normalize_target(target_raw)

    if not confirm_authorization(target, args.yes):
        print(err("Authorization not confirmed. Aborting."))
        sys.exit(1)

    target = resolve_scheme(target)

    findings = run_scan(target)

    report.print_console_report(target, findings)

    if args.json:
        report.write_json_report(target, findings, args.json)
        print(ok(f"JSON report written to {args.json}"))
    if args.html:
        report.write_html_report(target, findings, args.html)
        print(ok(f"HTML report written to {args.html}"))

    print(bold("\nDone."))


if __name__ == "__main__":
    main()
