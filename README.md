# V-APEX (v1.0.0)
**Unified Red Audit, Blue SOC & Ethical Training Framework**  
Built by **V4MPIR3** (`muhammadshourov404`)

### ⚠️ Legal & Ethical Disclaimer
> Strictly for **authorized security auditing, defensive SOC analysis, and local classroom training**. Zero simulation—100% real diagnostics.

### 🔥 Core Engines
1. **V-SHIELD (Red Audit):** Automated Recon, Port & Banner Scanner, OWASP Headers, SSL/TLS, Sensitive Paths & Dark-Theme HTML Report Generator.
2. **V-SOC (Blue Team):** Phishing `.eml` Analyzer (`SPF/DKIM/DMARC`), Server Log Threat Hunter (`SQLi/XSS/LFI`), File Integrity & AES-256 Vault.
3. **V-LAB (Training):** Safe `127.0.0.1` Local Web Lab demonstrating SQLi & XSS vulnerabilities alongside their secure code fixes.

### 🚀 Installation & Usage (Termux / Linux)
```bash
git clone https://github.com/muhammadshourov404/V-APEX.git
cd V-APEX
chmod +x vapex.py && ln -sf ~/my-tools/V-APEX/vapex.py ~/my-tools/bin/v-apex
v-apex
# Launch Interactive Mega-Dashboard
python3 vapex.py

# Or run CLI Audit with HTML Report
python3 vapex.py audit -u https://github.com --html reports/github.html

