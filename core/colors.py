"""
V-APEX Core UI, Colors & Banner Engine
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

RED = "\033[1;31m"
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
PURPLE = "\033[1;35m"
GRAY = "\033[0;90m"
WHITE = "\033[1;37m"
RESET = "\033[0m"

VERSION = "1.0.0"
AUTHOR = "V4MPIR3"
GITHUB = "https://github.com/muhammadshourov404"


def show_banner(subtitle: str = "Unified Red Audit • Blue SOC • Training Lab"):
    banner = rf"""{RED}
 __   __       _   ___ ___ __  __
 \ \ / /___   /_\ | _ \ __|\ \/ /
  \ V /|___| / _ \|  _/ _|  >  < 
   \_/      /_/ \_\_| |___|/_/\_\{RESET} {CYAN}v{VERSION}{RESET}
{GRAY}────────────────────────────────────────────────────────────{RESET}
 {GREEN}[+] Operator :{RESET} {RED}{AUTHOR}{RESET} ({CYAN}{GITHUB}{RESET})
 {GREEN}[+] Engine   :{RESET} {WHITE}{subtitle}{RESET}
 {YELLOW}[!] Notice   :{RESET} {WHITE}Authorized Auditing, Defense & Education Only{RESET}
{GRAY}────────────────────────────────────────────────────────────{RESET}"""
    print(banner)


def section(title: str):
    print(f"\n{WHITE}[*] {title}{RESET}")
    print(f"{GRAY}{'─'*60}{RESET}")
