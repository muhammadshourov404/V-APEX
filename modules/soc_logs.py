"""
V-APEX Module: V-SOC Server Log Threat Hunter
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import os
import re
from collections import Counter
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section

THREAT_PATTERNS = [
    ("SQL Injection", "CRITICAL", re.compile(r"(union\s+select|or\s+1=1|sleep\(|information_schema|benchmark\(|'--)", re.I)),
    ("XSS Attempt", "HIGH", re.compile(r"(<script|onerror=|onload=|javascript:|alert\()", re.I)),
    ("Path Traversal / LFI", "CRITICAL", re.compile(r"(\.\./\.\.|/etc/passwd|win\.ini|/proc/self)", re.I)),
    ("Sensitive File Probe", "MEDIUM", re.compile(r"(\.env|\.git/HEAD|wp-login\.php|phpmyadmin|xmlrpc\.php)", re.I)),
]


def run_log_hunter(log_path: str) -> dict:
    section(f"V-SOC LOG THREAT HUNTER :: {log_path}")
    if not os.path.isfile(log_path):
        print(f" {RED}[✘] Log file not found: {log_path}{RESET}")
        return {"report_section": {"name": "Server Log Threat Hunt", "items": []}}

    total_lines = 0
    ip_counts = Counter()
    threat_hits = []
    threat_ips = Counter()

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line_no, line in enumerate(f, 1):
            total_lines += 1
            ip_m = re.match(r"^(\d+\.\d+\.\d+\.\d+)", line)
            ip = ip_m.group(1) if ip_m else "Unknown"
            ip_counts[ip] += 1

            for t_name, sev, pat in THREAT_PATTERNS:
                if pat.search(line):
                    threat_ips[ip] += 1
                    threat_hits.append((line_no, ip, t_name, sev, line.strip()[:75]))
                    break

    print(f" {CYAN}•{RESET} Total Lines Analyzed : {WHITE}{total_lines}{RESET}")
    print(f" {CYAN}•{RESET} Unique IPs           : {WHITE}{len(ip_counts)}{RESET}")
    print(f" {CYAN}•{RESET} Suspicious Events    : {RED if threat_hits else GREEN}{len(threat_hits)}{RESET}\n")

    items = []
    if threat_hits:
        print(f" {WHITE}[!] DETECTED ATTACK SIGNATURES (Top 20){RESET}")
        print(f" {GRAY}{'─'*58}{RESET}")
        for lno, ip, t_name, sev, snippet in threat_hits[:20]:
            col = RED if sev == "CRITICAL" else (YELLOW if sev == "HIGH" else CYAN)
            print(f" {col}[{sev:<8}]{RESET} Line {lno:<5} | {WHITE}{ip:<15}{RESET} | {YELLOW}{t_name}{RESET}")
            items.append({"label": f"{t_name} ({ip})", "severity": sev, "status": f"Line {lno}", "detail": snippet, "fix": "Block offending IP at WAF/Firewall if malicious."})

        print(f"\n {WHITE}[*] TOP OFFENDING IPs{RESET}")
        for ip, cnt in threat_ips.most_common(5):
            print(f"   {RED}•{RESET} {WHITE}{ip:<16}{RESET} -> {YELLOW}{cnt} suspicious request(s){RESET}")
    else:
        print(f" {GREEN}[✔] No common web attack signatures detected in log.{RESET}")

    return {"report_section": {"name": "Server Log Threat Hunt", "items": items}}
