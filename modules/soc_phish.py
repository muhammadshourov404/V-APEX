"""
V-APEX Module: V-SOC Phishing Email (.eml) Header & Link Analyzer
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import email
import os
import re
from email import policy
from urllib.parse import urlparse
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}


def _extract_domain(addr: str) -> str:
    m = re.search(r"@([A-Za-z0-9.-]+)", addr or "")
    return m.group(1).lower() if m else ""


def run_phish_analysis(eml_path: str) -> dict:
    section(f"V-SOC PHISHING ANALYZER :: {eml_path}")
    if not os.path.isfile(eml_path):
        print(f" {RED}[✘] File not found: {eml_path}{RESET}")
        return {"report_section": {"name": "Phishing Email Analysis", "items": []}}

    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    frm = str(msg.get("From", "N/A"))
    ret = str(msg.get("Return-Path", "N/A"))
    rto = str(msg.get("Reply-To", "N/A"))
    subj = str(msg.get("Subject", "N/A"))
    auth = str(msg.get("Authentication-Results", ""))

    print(f" {CYAN}•{RESET} Subject     : {WHITE}{subj}{RESET}")
    print(f" {CYAN}•{RESET} From        : {YELLOW}{frm}{RESET}")
    print(f" {CYAN}•{RESET} Return-Path : {WHITE}{ret}{RESET}")
    if rto != "N/A":
        print(f" {CYAN}•{RESET} Reply-To    : {WHITE}{rto}{RESET}")

    items = []
    risk_score = 0

    d_from = _extract_domain(frm)
    d_ret = _extract_domain(ret)
    d_rto = _extract_domain(rto)

    if d_from and d_ret and d_from != d_ret:
        risk_score += 35
        print(f" {RED}[!] SPOOFING ALERT:{RESET} From ({d_from}) != Return-Path ({d_ret})")
        items.append({"label": "Domain Mismatch", "severity": "HIGH", "status": "Mismatch", "detail": f"From: {d_from} vs Return: {d_ret}", "fix": "Verify sender identity before trusting."})
    if d_from and d_rto and d_from != d_rto:
        risk_score += 25
        print(f" {YELLOW}[!] REPLY-TO ALERT:{RESET} From ({d_from}) != Reply-To ({d_rto})")
        items.append({"label": "Reply-To Mismatch", "severity": "MEDIUM", "status": "Mismatch", "detail": f"Reply-To: {d_rto}", "fix": "Replies may go to an attacker-controlled address."})

    for proto in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{proto}=(\w+)", auth, re.IGNORECASE)
        res = m.group(1).lower() if m else "none"
        if res == "pass":
            print(f" {GREEN}[✔] {proto.upper():<6}:{RESET} {GREEN}PASS{RESET}")
            items.append({"label": f"Email Auth ({proto.upper()})", "severity": "PASS", "status": "PASS", "detail": "Authenticated", "fix": "-"})
        else:
            risk_score += 15
            col = RED if res in ("fail", "softfail") else YELLOW
            print(f" {col}[✘] {proto.upper():<6}:{RESET} {col}{res.upper()}{RESET}")
            items.append({"label": f"Email Auth ({proto.upper()})", "severity": "MEDIUM", "status": res.upper(), "detail": "Authentication missing or failed", "fix": "Treat email with caution."})

    received = msg.get_all("Received", [])
    ips = []
    for r in received:
        ips.extend(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", str(r)))
    if ips:
        print(f" {CYAN}•{RESET} Relay IPs   : {GRAY}{', '.join(dict.fromkeys(ips[:4]))}{RESET}")

    body_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_text += part.get_content() + "\n"
                except Exception:
                    pass
    else:
        try:
            body_text = msg.get_content()
        except Exception:
            pass

    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]+", body_text)))
    print(f"\n {WHITE}[*] EXTRACTED URLS ({len(urls)}){RESET}")
    for u in urls[:15]:
        host = urlparse(u).hostname or ""
        flag = ""
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            flag = f" {RED}[RAW IP URL!]{RESET}"
            risk_score += 20
        elif host in SHORTENERS:
            flag = f" {YELLOW}[SHORTENER]{RESET}"
            risk_score += 10
        elif "xn--" in host:
            flag = f" {RED}[PUNYCODE / IDN!]{RESET}"
            risk_score += 20
        print(f"   {CYAN}•{RESET} {WHITE}{u[:65]}{RESET}{flag}")

    verdict = "HIGH PHISHING RISK" if risk_score >= 50 else ("SUSPICIOUS" if risk_score >= 25 else "LIKELY LEGITIMATE")
    v_col = RED if risk_score >= 50 else (YELLOW if risk_score >= 25 else GREEN)
    print(f"\n {WHITE}VERDICT :{RESET} {v_col}{verdict} (Risk Score: {min(risk_score,100)}/100){RESET}")
    return {"report_section": {"name": "Phishing Email Analysis", "items": items}}
