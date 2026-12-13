"""
V-APEX Module: V-SHIELD Recon (OSINT, DNS, RDAP & Subdomains)
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import concurrent.futures
import json
import socket
import threading
import urllib.parse
import urllib.request
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section

UA = "V-APEX/1.0.0 (Authorized Recon; +https://github.com/muhammadshourov404)"


def clean_domain(raw: str) -> str:
    t = raw.strip().lower()
    if "://" in t:
        t = urllib.parse.urlparse(t).hostname or t
    else:
        t = t.split("/")[0].split(":")[0]
    return t[4:] if t.startswith("www.") else t


def _get_json(url: str, timeout: float = 7.0):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", errors="ignore"))
    except Exception:
        return None


def _get_text(url: str, timeout: float = 7.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="ignore")
    except Exception:
        return ""


def run_recon(target: str, resolve_subs: bool = True, threads: int = 30) -> dict:
    domain = clean_domain(target)
    report_items = []
    data = {"domain": domain, "ipv4": "N/A", "dns": {}, "live_subdomains": []}

    section(f"V-SHIELD RECON :: {domain}")
    try:
        ip = socket.gethostbyname(domain)
        data["ipv4"] = ip
    except socket.gaierror:
        print(f" {RED}[✘] Could not resolve domain: {domain}{RESET}")
        return {"data": data, "report_section": {"name": "Domain & DNS Recon", "items": []}}

    geo = _get_json(f"https://ipinfo.io/{ip}/json") or {}
    org = geo.get("org", "N/A")
    loc = f"{geo.get('city', 'N/A')}, {geo.get('country', 'N/A')}"
    print(f" {CYAN}•{RESET} Primary IPv4 : {GREEN}{ip}{RESET}")
    print(f" {CYAN}•{RESET} Org / ASN    : {YELLOW}{org}{RESET}")
    print(f" {CYAN}•{RESET} Location     : {WHITE}{loc}{RESET}")
    report_items.append({"label": "Primary IP / ASN", "severity": "INFO", "status": ip, "detail": f"{org} ({loc})", "fix": "-"})

    rdap = _get_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}") or {}
    created = expires = "N/A"
    for ev in rdap.get("events", []):
        if ev.get("eventAction") == "registration":
            created = ev.get("eventDate", "")[:10]
        elif ev.get("eventAction") == "expiration":
            expires = ev.get("eventDate", "")[:10]
    print(f" {CYAN}•{RESET} Registration : Created {GREEN}{created}{RESET} | Expires {YELLOW}{expires}{RESET}")

    rtypes = ["A", "AAAA", "MX", "NS", "TXT"]

    def q_dns(rt):
        res = _get_json(f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type={rt}")
        vals = [a.get("data", "").strip() for a in res.get("Answer", [])] if res and "Answer" in res else []
        return rt, [v for v in vals if v]

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        for rt, vals in ex.map(q_dns, rtypes):
            if vals:
                data["dns"][rt] = vals
                print(f" {GREEN}{rt:<5}{RESET} -> {WHITE}{', '.join(vals[:3])}{RESET}")
                report_items.append({"label": f"DNS ({rt})", "severity": "INFO", "status": f"{len(vals)} record(s)", "detail": ", ".join(vals[:3]), "fix": "-"})

    if resolve_subs:
        print(f" {CYAN}[*]{RESET} Enumerating passive subdomains...")
        subs = set()
        crt = _get_json(f"https://crt.sh/?q=%.{urllib.parse.quote(domain)}&output=json", timeout=10.0)
        if isinstance(crt, list):
            for entry in crt:
                for line in entry.get("name_value", "").splitlines():
                    s = line.strip().lower().lstrip("*.")
                    if s.endswith(domain) and " " not in s:
                        subs.add(s)
        ht = _get_text(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}")
        if ht and "error" not in ht.lower():
            for line in ht.splitlines():
                if "," in line:
                    s = line.split(",")[0].strip().lower()
                    if s.endswith(domain):
                        subs.add(s)

        live = []
        lock = threading.Lock()

        def res_sub(s):
            try:
                sip = socket.gethostbyname(s)
                with lock:
                    live.append((s, sip))
            except Exception:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            ex.map(res_sub, sorted(subs))
        live.sort()
        data["live_subdomains"] = live
        print(f" {GREEN}[✔]{RESET} Live Subdomains: {CYAN}{len(live)}{RESET}/{len(subs)}")
        for s, sip in live[:15]:
            print(f"   {GREEN}[LIVE]{RESET} {WHITE}{s:<34}{RESET} -> {CYAN}{sip}{RESET}")
        if live:
            report_items.append({
                "label": "Live Subdomains",
                "severity": "INFO",
                "status": f"{len(live)} live",
                "detail": ", ".join(f"{s} ({sip})" for s, sip in live[:8]),
                "fix": "Ensure unused subdomains are decommissioned."
            })

    return {"data": data, "report_section": {"name": "Domain & DNS Recon", "items": report_items}}
