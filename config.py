"""
Central configuration for WebSecScan.

Everything here is read-only / non-destructive by design: every network
check this project performs is a plain HTTP(S) GET or HEAD request, or a
TLS handshake inspection. Nothing here sends exploit payloads, nothing
attempts to modify, delete or brute-force anything on the target.
"""

import os

# --- Networking ----------------------------------------------------------

USER_AGENT = "WebSecScan/1.0 (+https://github.com/; authorized-security-scan)"
DEFAULT_TIMEOUT = 8          # seconds, per request
MAX_REDIRECTS = 5
# Minimum delay between requests to the same host (seconds). Keeps the scan
# gentle on the target instead of hammering it.
REQUEST_DELAY = float(os.environ.get("WEBSECSCAN_DELAY", "0.3"))

# --- Security headers we check for (OWASP Secure Headers Project) --------
# name -> (severity if missing, short explanation)
SECURITY_HEADERS = {
    "Strict-Transport-Security": ("high", "HSTS not set: browsers may fall back to plain HTTP, enabling downgrade/MITM attacks."),
    "Content-Security-Policy": ("high", "CSP not set: increases impact of any XSS found on the site."),
    "X-Frame-Options": ("medium", "No clickjacking protection (X-Frame-Options or frame-ancestors in CSP)."),
    "X-Content-Type-Options": ("low", "MIME-sniffing protection missing (nosniff)."),
    "Referrer-Policy": ("low", "No Referrer-Policy: full URLs may leak to third parties via the Referer header."),
    "Permissions-Policy": ("low", "No Permissions-Policy: browser features (camera, geolocation...) are not restricted."),
}

# Headers that should NOT reveal implementation details
FINGERPRINT_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]

# --- Common sensitive paths (existence-only check, GET/HEAD, no payload) --
SENSITIVE_PATHS = [
    (".git/config", "critical", "Exposed .git directory can leak full source code and history."),
    (".git/HEAD", "critical", "Exposed .git directory can leak full source code and history."),
    (".env", "critical", "Exposed .env file can leak secrets, DB credentials, API keys."),
    (".env.local", "critical", "Exposed .env file can leak secrets, DB credentials, API keys."),
    ("wp-config.php.bak", "critical", "Backup of WordPress config can leak DB credentials."),
    ("config.php.bak", "critical", "Backup config file can leak credentials."),
    (".DS_Store", "low", "Leaks directory listing of files on the server (macOS artifact)."),
    ("backup.zip", "high", "Publicly accessible backup archive."),
    ("backup.sql", "critical", "Publicly accessible database dump."),
    ("database.sql", "critical", "Publicly accessible database dump."),
    (".htpasswd", "critical", "Exposed basic-auth credential file."),
    ("phpinfo.php", "medium", "phpinfo() output leaks server/software configuration details."),
    ("server-status", "medium", "Apache mod_status may leak internal request/IP information."),
    (".well-known/security.txt", "info", "security.txt present (good practice, not a finding)."),
    ("robots.txt", "info", "robots.txt present."),
    ("sitemap.xml", "info", "sitemap.xml present."),
    ("admin/", "info", "Possible admin panel path responds."),
    ("wp-login.php", "info", "WordPress login page detected."),
    ("swagger.json", "medium", "Exposed API schema (swagger/openapi) may reveal internal endpoints."),
    ("openapi.json", "medium", "Exposed API schema (swagger/openapi) may reveal internal endpoints."),
    (".vscode/sftp.json", "critical", "Exposed editor deployment config can leak server credentials."),
    ("id_rsa", "critical", "Exposed private SSH key."),
    ("composer.json", "info", "Dependency manifest present (low risk, version-fingerprinting only)."),
    ("package.json", "info", "Dependency manifest present (low risk, version-fingerprinting only)."),
]

# --- Tech-detection signatures (very small, header/cookie/meta based) -----
TECH_SIGNATURES = {
    "WordPress": {"meta": ["wp-content", "wp-includes"], "header": {}},
    "Drupal": {"meta": ["Drupal.settings", "/sites/default/"], "header": {"X-Generator": "Drupal"}},
    "Joomla": {"meta": ["/components/com_", "Joomla!"], "header": {}},
    "Laravel": {"meta": [], "header": {}, "cookie": ["laravel_session", "XSRF-TOKEN"]},
    "Django": {"meta": ["csrfmiddlewaretoken"], "header": {}, "cookie": ["csrftoken", "sessionid"]},
    "Express/Node.js": {"meta": [], "header": {"X-Powered-By": "Express"}},
    "PHP": {"meta": [], "header": {}, "cookie": ["PHPSESSID"]},
    "ASP.NET": {"meta": [], "header": {}, "cookie": ["ASP.NET_SessionId"]},
    "Nginx": {"meta": [], "header": {"Server": "nginx"}},
    "Apache": {"meta": [], "header": {"Server": "Apache"}},
    "Cloudflare": {"meta": [], "header": {"Server": "cloudflare"}},
    "React": {"meta": ["__react", "data-reactroot", "react-dom"], "header": {}},
    "Vue.js": {"meta": ["__vue__", "data-v-"], "header": {}},
    "jQuery": {"meta": ["jquery"], "header": {}},
    "Bootstrap": {"meta": ["bootstrap"], "header": {}},
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_COLOR_KEY = {
    "critical": "red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "grey",
}
