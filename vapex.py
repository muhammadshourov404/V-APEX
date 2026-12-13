#!/usr/bin/env python3
"""
V-APEX (v1.0.0) - Unified Red Audit, Blue SOC & Ethical Training Framework
Author  : V4MPIR3 (https://github.com/muhammadshourov404)
License : MIT (Open Source)
"""

import argparse
import os
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, show_banner
from core.reporter import generate_html_report, save_json_report
from modules.shield_recon import run_recon
from modules.shield_scan import run_port_scan
from modules.shield_web import run_web_audit
from modules.soc_phish import run_phish_analysis
from modules.soc_logs import run_log_hunter
from modules.soc_crypto import run_aes_vault, run_hash_id, run_hash_integrity, run_password_audit
from lab.vlab_server import start_vlab


def run_full_shield_audit(target: str, html_out: str | None = None, json_out: str | None = None):
    recon_res = run_recon(target)
    scan_res = run_port_scan(target)
    web_res = run_web_audit(target)

    sections = [recon_res["report_section"], scan_res["report_section"]] + web_res.get("sections", [])
    score = web_res.get("score")

    if html_out:
        if generate_html_report(html_out, "V-SHIELD Full Security Audit", target, score, sections):
            print(f"\n {GREEN}[✔] Dark-Theme HTML Report saved:{RESET} {WHITE}{html_out}{RESET}")
    if json_out:
        if save_json_report(json_out, {"target": target, "score": score, "sections": sections}):
            print(f" {GREEN}[✔] JSON Report saved:{RESET} {WHITE}{json_out}{RESET}")


def interactive_dashboard():
    while True:
        os.system("clear")
        show_banner()
        print(f"""
 {WHITE}RED AUDIT ENGINE (V-SHIELD - Authorized Targets):{RESET}
  {CYAN}[1]{RESET} {WHITE}Full Automated Security Audit{RESET}  {GRAY}(Recon + Ports + Web/SSL + HTML Report){RESET}
  {CYAN}[2]{RESET} {WHITE}Domain, DNS & Subdomain Recon{RESET}  {GRAY}(IP, ASN, RDAP, DNS, Live Subdomains){RESET}
  {CYAN}[3]{RESET} {WHITE}Port & Banner Scanner{RESET}          {GRAY}(Multi-threaded TCP + Service Banner){RESET}
  {CYAN}[4]{RESET} {WHITE}Web Security & Path Auditor{RESET}    {GRAY}(OWASP Headers, SSL, Paths, APIs){RESET}

 {WHITE}BLUE TEAM SOC & FORENSICS (V-SOC):{RESET}
  {CYAN}[5]{RESET} {WHITE}Phishing Email (.eml) Analyzer{RESET} {GRAY}(SPF/DKIM/DMARC, Spoofing & URLs){RESET}
  {CYAN}[6]{RESET} {WHITE}Server Log Threat Hunter{RESET}       {GRAY}(Detect SQLi, XSS, LFI & Attack IPs){RESET}
  {CYAN}[7]{RESET} {WHITE}Crypto, Integrity & AES Vault{RESET}  {GRAY}(Hash, Integrity, Entropy, AES-256){RESET}

 {WHITE}ETHICAL TRAINING PLATFORM (V-LAB):{RESET}
  {CYAN}[8]{RESET} {WHITE}Start Local Practice Web Lab{RESET}   {GRAY}(Safe 127.0.0.1 SQLi & XSS Lab){RESET}

  {RED}[0]{RESET} {WHITE}Exit V-APEX{RESET}
""")
        choice = input(f" {GREEN}V4MPIR3@V-APEX > {RESET}").strip()

        if choice == "1":
            t = input(f" {CYAN}Authorized Target Domain/URL: {RESET}").strip()
            if t:
                rep = input(f" {CYAN}Save HTML Report path [reports/audit.html]: {RESET}").strip() or "reports/audit.html"
                run_full_shield_audit(t, html_out=rep)
        elif choice == "2":
            t = input(f" {CYAN}Authorized Target Domain: {RESET}").strip()
            if t:
                run_recon(t)
        elif choice == "3":
            t = input(f" {CYAN}Authorized Target IP/Domain: {RESET}").strip()
            if t:
                run_port_scan(t)
        elif choice == "4":
            t = input(f" {CYAN}Authorized Target URL: {RESET}").strip()
            if t:
                run_web_audit(t)
        elif choice == "5":
            p = input(f" {CYAN}Path to .eml email file: {RESET}").strip()
            if p:
                run_phish_analysis(p)
        elif choice == "6":
            p = input(f" {CYAN}Path to server access.log: {RESET}").strip()
            if p:
                run_log_hunter(p)
        elif choice == "7":
            print(f"\n  {CYAN}(a){RESET} Hash & File Integrity  {CYAN}(b){RESET} Hash ID  {CYAN}(c){RESET} Password Audit  {CYAN}(d){RESET} AES Encrypt  {CYAN}(e){RESET} AES Decrypt")
            sub = input(f"  {GREEN}Select [a-e]: {RESET}").strip().lower()
            if sub == "a":
                is_f = input(f"  {CYAN}Hash File? (y/n): {RESET}").strip().lower() == "y"
                val = input(f"  {CYAN}Enter {'File Path' if is_f else 'Text'}: {RESET}").strip()
                exp = input(f"  {CYAN}Expected SHA-256 (Enter to skip): {RESET}").strip() or None
                run_hash_integrity(val, is_f, exp)
            elif sub == "b":
                run_hash_id(input(f"  {CYAN}Enter Hash: {RESET}").strip())
            elif sub == "c":
                import getpass
                run_password_audit(getpass.getpass(f"  {CYAN}Enter Password (hidden): {RESET}"))
            elif sub in ("d", "e"):
                fp = input(f"  {CYAN}Enter File Path: {RESET}").strip()
                run_aes_vault(fp, decrypt=(sub == "e"))
        elif choice == "8":
            start_vlab(8088)
        elif choice == "0":
            print(f"\n {GREEN}[✔] Exiting V-APEX. Stay Ethical, V4MPIR3!{RESET}\n")
            break
        else:
            print(f"\n {RED}[✘] Invalid option.{RESET}")

        input(f"\n {GRAY}Press Enter to continue...{RESET}")


def main():
    parser = argparse.ArgumentParser(
        prog="v-apex",
        description="V-APEX v1.0.0 - Unified Red Audit, Blue SOC & Ethical Training Framework by V4MPIR3",
        epilog="Run without arguments to launch the Interactive Dashboard!"
    )
    sub = parser.add_subparsers(dest="cmd")

    p_audit = sub.add_parser("audit", help="Full V-SHIELD Security Audit (Recon + Scan + Web)")
    p_audit.add_argument("-u", "--target", required=True, help="Authorized Target Domain/URL")
    p_audit.add_argument("--html", help="Save Dark-Theme HTML report")
    p_audit.add_argument("--json", help="Save JSON report")

    p_phish = sub.add_parser("phish", help="Analyze .eml file for phishing indicators")
    p_phish.add_argument("file", help="Path to .eml file")

    p_log = sub.add_parser("logs", help="Hunt server logs for attack signatures")
    p_log.add_argument("file", help="Path to log file")

    p_lab = sub.add_parser("lab", help="Start V-LAB local training server (127.0.0.1)")
    p_lab.add_argument("-p", "--port", type=int, default=8088, help="Port (Default: 8088)")

    args = parser.parse_args()
    if not args.cmd:
        try:
            interactive_dashboard()
        except KeyboardInterrupt:
            print(f"\n\n {YELLOW}[!] Exiting V-APEX cleanly...{RESET}\n")
        return

    show_banner()
    if args.cmd == "audit":
        run_full_shield_audit(args.target, html_out=args.html, json_out=args.json)
    elif args.cmd == "phish":
        run_phish_analysis(args.file)
    elif args.cmd == "logs":
        run_log_hunter(args.file)
    elif args.cmd == "lab":
        start_vlab(args.port)


if __name__ == "__main__":
    main()
