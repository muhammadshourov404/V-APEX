"""
V-APEX Module: V-SHIELD Web Security, SSL, Paths & JS Auditor
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import concurrent.futures
import re
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section

UA = "V-APEX/1.0.0 (Authorized Web Audit; +https://github.com/muhammadshourov404)"

SEC_HEADERS = [
    ("Strict-Transport-Security", "HIGH", 15, "Enable HSTS with max-age>=31536000; includeSubDomains."),
    ("Content-Security-Policy", "HIGH", 15, "Define a strict CSP to mitigate XSS & data injection."),
    ("X-Frame-Options", "MEDIUM", 10, "Set X-Frame-Options to DENY or SAMEORIGIN against clickjacking."),
    ("X-Content-Type-Options", "MEDIUM", 10, "Set X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "LOW", 5, "Set strict-origin-when-cross-origin."),
    ("Permissions-Policy", "LOW", 5, "Restrict camera, microphone, and geolocation APIs."),
]

SENSITIVE_PATHS = [
    (".env", "CRITICAL", "Remove .env from webroot and rotate exposed credentials."),
    (".git/HEAD", "CRITICAL", "Block access to .git directory in web server config."),
    ("backup.zip", "HIGH", "Remove backup archives from public web directories."),
    ("phpinfo.php", "MEDIUM", "Delete phpinfo.php from production servers."),
    (".htaccess", "MEDIUM", "Deny public access to .htaccess files."),
    ("swagger.json", "INFO", "Restrict API docs if intended for internal use only."),
    ("robots.txt", "INFO", "Review robots.txt for sensitive disallowed paths."),
    (".well-known/security.txt", "GOOD", "Great! Security contact policy is published."),
]


def _fetch(url: str, timeout: float = 6.0):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.geturl(), r.status, body, hdrs
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        return e.geturl(), e.code, body, {k.lower(): v for k, v in e.headers.items()}
    except Exception:
        return url, 0, "", {}


def run_web_audit(raw_target: str, timeout: float = 6.0) -> dict:
    url = raw_target.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")
    host = urllib.parse.urlparse(url).hostname or url

    section(f"V-SHIELD WEB & SSL AUDIT :: {url}")
    final_url, status, body, headers = _fetch(url, timeout)
    if status == 0:
        print(f" {RED}[✘] Could not connect to {url}{RESET}")
        return {"score": 0, "sections": []}

    is_https = final_url.startswith("https://")
    score = 20 if is_https else 0
    header_items = []
    path_items = []

    print(f" {CYAN}•{RESET} Final URL : {WHITE}{final_url}{RESET} (HTTP {GREEN}{status}{RESET})")
    print(f" {CYAN}•{RESET} Server    : {YELLOW}{headers.get('server', 'Hidden')}{RESET}")

    for h_name, sev, pts, fix in SEC_HEADERS:
        val = headers.get(h_name.lower())
        if val:
            score += pts
            print(f" {GREEN}[✔] {h_name:<26}{RESET} {GRAY}({val[:35]}){RESET}")
            header_items.append({"label": h_name, "severity": "PASS", "status": "Present", "detail": val[:60], "fix": "-"})
        else:
            col = RED if sev == "HIGH" else (YELLOW if sev == "MEDIUM" else GRAY)
            print(f" {RED}[✘] {h_name:<26}{RESET} {col}[MISSING - {sev}]{RESET}")
            header_items.append({"label": h_name, "severity": sev, "status": "Missing", "detail": "Header not set", "fix": fix})

    if is_https:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    tls_ver = ss.version() or "TLS"
                    exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days = (exp - datetime.now(timezone.utc)).days
                    score += 20
                    print(f" {GREEN}[✔] SSL/TLS Valid{RESET} ({WHITE}{tls_ver}{RESET} | Expires in {CYAN}{days} days{RESET})")
                    header_items.append({"label": "SSL/TLS Certificate", "severity": "PASS", "status": tls_ver, "detail": f"Valid ({days} days left)", "fix": "-"})
        except Exception as e:
            print(f" {RED}[✘] SSL Error: {e}{RESET}")
            header_items.append({"label": "SSL/TLS Certificate", "severity": "CRITICAL", "status": "Invalid", "detail": str(e), "fix": "Install a valid trusted TLS certificate."})

    _, _, base_body, _ = _fetch(f"{final_url.rstrip('/')}/vapex_soft404_probe_8821", timeout)
    base_len = len(base_body)
    print(f"\n {CYAN}[*]{RESET} Auditing sensitive paths & misconfigurations...")
    lock = threading.Lock()

    def check_p(item):
        p, sev, fix = item
        _, st, p_body, _ = _fetch(f"{final_url.rstrip('/')}/{p}", timeout)
        if st in (200, 401, 403):
            if st == 200 and base_len > 0 and abs(len(p_body) - base_len) < 35:
                return
            with lock:
                col = RED if sev in ("CRITICAL", "HIGH") else (YELLOW if sev == "MEDIUM" else CYAN)
                print(f"   {col}[HTTP {st}] /{p:<26} ({sev}){RESET}")
                path_items.append({"label": f"/{p}", "severity": sev, "status": f"HTTP {st}", "detail": f"{len(p_body)} bytes", "fix": fix})

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        ex.map(check_p, SENSITIVE_PATHS)

    apis = sorted(set(re.findall(r'["\'](/(?:api|v1|v2|graphql|auth)[^"\'\s<>]{1,50})["\']', body)))
    if apis:
        print(f" {CYAN}[*]{RESET} API Endpoints in HTML: {GREEN}{', '.join(apis[:5])}{RESET}")

    score = min(score, 100)
    print(f"\n {GREEN}[✔] Web Audit Score:{RESET} {CYAN}{score}/100{RESET}")
    return {
        "score": score,
        "sections": [
            {"name": "HTTP Security Headers & SSL/TLS", "items": header_items},
            {"name": "Exposed Paths & Misconfigurations", "items": path_items},
        ]
    }
