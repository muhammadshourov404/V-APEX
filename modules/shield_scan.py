"""
V-APEX Module: V-SHIELD Port Scanner & Banner Grabber
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import concurrent.futures
import socket
import ssl
import threading
import time
import urllib.parse
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 27017
]

RISKY_PORTS = {
    21: ("HIGH", "Disable unencrypted FTP; use SFTP."),
    23: ("CRITICAL", "Disable plaintext Telnet; use SSH."),
    445: ("HIGH", "Restrict SMB access to internal VPN/LAN only."),
    3306: ("HIGH", "Do not expose MySQL directly to the internet."),
    3389: ("HIGH", "Restrict RDP behind VPN or firewall."),
    6379: ("CRITICAL", "Never expose Redis without auth & firewall."),
}


def _grab_banner(ip: str, host: str, port: int, timeout: float) -> str:
    try:
        if port in (443, 8443):
            ctx = ssl.create_default_context()
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    ss.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    raw = ss.recv(1024).decode("utf-8", errors="ignore")
        elif port in (80, 8000, 8080):
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                raw = sock.recv(1024).decode("utf-8", errors="ignore")
        else:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                try:
                    raw = sock.recv(1024).decode("utf-8", errors="ignore")
                except socket.timeout:
                    sock.sendall(b"\r\n")
                    raw = sock.recv(1024).decode("utf-8", errors="ignore")
        for line in raw.splitlines():
            if line.lower().startswith("server:"):
                return line.strip()[:55]
        lines = [l.strip() for l in raw.splitlines() if l.strip()]
        return (" | ".join(lines[:2]))[:55]
    except Exception:
        return ""


def run_port_scan(target: str, ports: list[int] | None = None, threads: int = 50, timeout: float = 1.5) -> dict:
    host = urllib.parse.urlparse(target).hostname if "://" in target else target.split("/")[0].split(":")[0]
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        print(f" {RED}[✘] Could not resolve host: {host}{RESET}")
        return {"open_ports": [], "report_section": {"name": "Open Ports & Services", "items": []}}

    scan_list = ports or TOP_PORTS
    section(f"V-SHIELD PORT SCAN :: {host} ({ip})")
    print(f" {CYAN}[*]{RESET} Scanning {WHITE}{len(scan_list)}{RESET} ports (Threads: {threads}, Timeout: {timeout}s)...\n")

    open_ports = []
    report_items = []
    lock = threading.Lock()
    start = time.time()

    def worker(p: int):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                if s.connect_ex((ip, p)) == 0:
                    try:
                        svc = socket.getservbyport(p, "tcp")
                    except OSError:
                        svc = "unknown"
                    banner = _grab_banner(ip, host, p, timeout)
                    sev, fix = RISKY_PORTS.get(p, ("INFO", "Verify this port is intentionally public."))
                    with lock:
                        open_ports.append({"port": p, "service": svc, "banner": banner, "severity": sev})
                        report_items.append({
                            "label": f"Port {p}/tcp ({svc})",
                            "severity": sev,
                            "status": "OPEN",
                            "detail": banner or "No banner",
                            "fix": fix
                        })
                        print(f" {GREEN}{str(p)+'/tcp':<10}{RESET} {CYAN}OPEN{RESET}  {YELLOW}{svc:<12}{RESET} {GRAY}{banner or '-'}{RESET}")
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        ex.map(worker, scan_list)

    print(f"\n {GREEN}[✔] Port Scan Complete!{RESET} {CYAN}{len(open_ports)}{RESET} open port(s) in {YELLOW}{time.time()-start:.2f}s{RESET}.")
    return {"open_ports": sorted(open_ports, key=lambda x: x["port"]), "report_section": {"name": "Open Ports & Services", "items": report_items}}
