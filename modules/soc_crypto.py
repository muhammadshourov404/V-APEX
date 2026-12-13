"""
V-APEX Module: V-SOC Cryptography, Integrity & AES-256 Vault
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import getpass
import hashlib
import math
import os
import re
import shutil
import string
import subprocess
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section


def run_hash_integrity(target: str, is_file: bool = False, expected_sha256: str | None = None):
    section("V-SOC HASH & FILE INTEGRITY")
    algos = {"MD5": hashlib.md5(), "SHA-1": hashlib.sha1(), "SHA-256": hashlib.sha256(), "SHA-512": hashlib.sha512()}
    if is_file:
        if not os.path.isfile(target):
            print(f" {RED}[✘] File not found: {target}{RESET}")
            return
        with open(target, "rb") as f:
            while chunk := f.read(65536):
                for h in algos.values():
                    h.update(chunk)
    else:
        for h in algos.values():
            h.update(target.encode("utf-8"))

    for name, h in algos.items():
        print(f" {GREEN}{name:<8}:{RESET} {CYAN}{h.hexdigest()}{RESET}")

    if expected_sha256:
        if algos["SHA-256"].hexdigest().lower() == expected_sha256.strip().lower():
            print(f" {GREEN}[✔] INTEGRITY VERIFIED: SHA-256 matches!{RESET}")
        else:
            print(f" {RED}[✘] TAMPER ALERT: SHA-256 mismatch!{RESET}")


def run_hash_id(h_str: str):
    h = h_str.strip()
    section("V-SOC HASH IDENTIFIER")
    matches = []
    if h.startswith(("$2a$", "$2b$", "$2y$")) and len(h) == 60:
        matches.append("bcrypt")
    elif h.startswith("$argon2"):
        matches.append("Argon2")
    elif h.startswith("$6$"):
        matches.append("SHA-512 Crypt")
    elif re.fullmatch(r"[a-fA-F0-9]+", h):
        l = len(h)
        table = {32: "MD5 / NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"}
        if l in table:
            matches.append(table[l])
    print(f" {CYAN}•{RESET} Length : {YELLOW}{len(h)}{RESET}")
    print(f" {GREEN}•{RESET} Match  : {WHITE}{', '.join(matches) if matches else 'Unknown format'}{RESET}")


def run_password_audit(pw: str):
    section("V-SOC PASSWORD ENTROPY AUDIT")
    pool = (26 if any(c.islower() for c in pw) else 0) + (26 if any(c.isupper() for c in pw) else 0) + (10 if any(c.isdigit() for c in pw) else 0) + (32 if any(c in string.punctuation for c in pw) else 0)
    entropy = len(pw) * math.log2(pool) if (pw and pool) else 0.0
    rating, col = ("FORTRESS", GREEN) if entropy >= 90 else (("STRONG", GREEN) if entropy >= 70 else (("MODERATE", CYAN) if entropy >= 50 else (("WEAK", YELLOW) if entropy >= 35 else ("VERY WEAK", RED))))
    print(f" {CYAN}•{RESET} Length  : {WHITE}{len(pw)} chars{RESET}")
    print(f" {CYAN}•{RESET} Entropy : {YELLOW}{entropy:.2f} bits{RESET}")
    print(f" {CYAN}•{RESET} Rating  : {col}{rating}{RESET}")


def run_aes_vault(filepath: str, decrypt: bool = False):
    section(f"V-SOC AES-256 VAULT ({'DECRYPT' if decrypt else 'ENCRYPT'})")
    if not shutil.which("openssl"):
        print(f" {RED}[✘] 'openssl' not installed. Run: pkg install -y openssl-tool{RESET}")
        return
    if not os.path.isfile(filepath):
        print(f" {RED}[✘] File not found: {filepath}{RESET}")
        return
    out = filepath[:-4] if (decrypt and filepath.endswith(".enc")) else (filepath + ".dec" if decrypt else filepath + ".enc")
    pw = getpass.getpass(f" {CYAN}Enter Passphrase: {RESET}")
    if not pw:
        print(f" {RED}[✘] Empty passphrase.{RESET}")
        return
    env = os.environ.copy()
    env["VAPEX_AES"] = pw
    cmd = ["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-salt", "-in", filepath, "-out", out, "-pass", "env:VAPEX_AES"]
    if decrypt:
        cmd.insert(2, "-d")
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode == 0:
        print(f" {GREEN}[✔] Saved to:{RESET} {WHITE}{out}{RESET}")
    else:
        print(f" {RED}[✘] Failed (Wrong passphrase or invalid file).{RESET}")
