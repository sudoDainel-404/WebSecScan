# 🛡️ WebSecScan

A **passive, non-destructive** website security scanner. Point it at a domain
you own or are authorized to test, and it reports — in plain language — what's
misconfigured and how to fix it.

## ⚠️ Responsible use

- Only scan domains you **own** or have **explicit, written authorization** to test.
- WebSecScan is intentionally **passive**: it never sends exploit payloads, never
  brute-forces credentials, never attempts to modify or delete anything on the
  target, and never floods it with requests (a small delay is enforced between
  requests to the same host).
- Every scan starts with an authorization prompt that you must confirm by
  typing the target domain (skip it with `--yes` only in your own CI, where
  you already control authorization).
- Scanning a system without authorization can be illegal in your country even
  when every individual check is harmless on its own — you are responsible for
  how you use this tool.

## ✨ What it checks

| Module | What it looks at |
|---|---|
| 🧾 **HTTP headers** | Missing security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), server/version fingerprinting leaks, missing HTTP→HTTPS redirect |
| 🍪 **Cookies** | Missing `Secure` / `HttpOnly` / `SameSite` flags on `Set-Cookie` headers |
| 🔒 **TLS / certificate** | Certificate trust & expiry, weak/deprecated protocol versions (SSLv3/TLS1.0/1.1), weak cipher suites |
| 🌐 **CORS** | Reflected/wildcard `Access-Control-Allow-Origin`, especially combined with `Access-Control-Allow-Credentials: true` |
| 📂 **Exposure** | Whether common sensitive paths are publicly reachable: `.git/`, `.env`, backup/SQL dumps, `.htpasswd`, exposed API schemas, etc. — existence-only checks, nothing is downloaded or exploited |
| 🧩 **Tech fingerprint** | Lightweight, Wappalyzer-style detection of CMS/framework/server from headers, cookies and page markup |

Every finding includes: **severity**, **what was observed**, **why it matters**,
and a **concrete fix**.

## 📦 Installation

Requires only the Python standard library (3.8+) — nothing to install.

```bash
git clone https://github.com/sudoDaniel-404/WebSecScan.git
cd WebSecScan
python3 main.py example.com
```

## 🚀 Usage

```bash
# Interactive (asks you to confirm the domain before scanning)
python3 main.py example.com

# Non-interactive (only use where you already control authorization, e.g. your own CI)
python3 main.py example.com --yes

# Save reports
python3 main.py example.com --json report.json --html report.html
```

```
usage: websecscan [-h] [-y] [--json PATH] [--html PATH] [-v] [target]

positional arguments:
  target         Domain or URL to scan, e.g. example.com

options:
  -h, --help     show this help message and exit
  -y, --yes      Skip the interactive authorization prompt
  --json PATH    Write a JSON report to this path
  --html PATH    Write an HTML report to this path
  -v, --version  show program's version number and exit
```

## ⚙️ Configuration

Environment variables (no config file needed):

| Variable | Effect |
|---|---|
| `WEBSECSCAN_DELAY` | Seconds between requests to the same host (default `0.3`) |
| `NO_COLOR` / `WEBSECSCAN_NO_COLOR` | Disable colored terminal output |

The list of security headers, sensitive paths, and tech-detection signatures
checked is in [`config.py`](config.py) — edit it to add your own checks.

## 📤 Reports

- **Console** — always printed, sorted by severity, with a summary count per level.
- **JSON** (`--json`) — machine-readable, good for CI pipelines / diffing scans over time.
- **HTML** (`--html`) — a dark, readable report you can share with a client or your team.

## 🚫 What this tool deliberately does *not* do

- No denial-of-service / flooding, no stress testing.
- No credential brute-forcing or password guessing.
- No active exploitation (no SQL injection payloads, no XSS injection, no file upload attempts).
- No downloading/exfiltrating the contents of anything it finds exposed — it
  reports that a path is reachable, not what's inside it.
- No deauthentication, ARP spoofing, or any attack beyond plain, authorized
  application-layer HTTP(S)/TLS requests.

If you need active exploitation testing, that's a different, much higher-risk
category of tool that requires a scoped, written engagement — WebSecScan is
built for routine self-assessment and monitoring, not offensive testing.

## 📌 Known limitations

- Detects *configuration* issues, not custom application logic bugs (e.g. it
  won't find a business-logic flaw specific to your app's code).
- The sensitive-path check is existence-only against a fixed list in
  `config.py` — it is not a full directory brute-forcer.
- TLS checks require a direct TCP connection to port 443; environments that
  block outbound raw sockets (some sandboxes/CI runners) will only report the
  HTTP-layer findings.

## 📁 Project structure

```
WebSecScan/
├── main.py              # CLI entry point
├── config.py            # all tunable rules: headers, paths, signatures
├── version.py
├── requirements.txt      # intentionally empty - stdlib only
├── modules/
│   ├── http_client.py    # shared safe GET/HEAD helper (timeouts, redirects, TLS errors)
│   ├── finding.py        # Finding data model
│   ├── http_headers.py   # security headers + cookies
│   ├── ssl_tls.py        # certificate + protocol + cipher checks
│   ├── cors.py           # CORS misconfiguration
│   ├── exposure.py       # sensitive path exposure
│   ├── tech_detect.py    # technology fingerprinting
│   └── report.py         # console / JSON / HTML report generation
├── utils/
│   ├── colors.py
│   └── banner.py
├── pyproject.toml
├── LICENSE
└── .gitignore
```

## 📜 License

MIT — see [LICENSE](LICENSE).
