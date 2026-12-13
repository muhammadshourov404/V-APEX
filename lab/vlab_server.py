"""
V-APEX Module: V-LAB Local Sandboxed Ethical Hacking Training Lab
Author: V4MPIR3 (https://github.com/muhammadshourov404)
"""

import html
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from core.colors import CYAN, GRAY, GREEN, RED, RESET, WHITE, YELLOW, section


def init_db():
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
    cur.execute("INSERT INTO users VALUES (1, 'admin', 'S3cur3_V4MPIR3_P@ss!', 'Administrator')")
    cur.execute("INSERT INTO users VALUES (2, 'student', 'learn123', 'Student')")
    conn.commit()
    return conn


DB_CONN = init_db()


class VLabHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_html(self, body: str, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            self._send_html(self._page_home())
        elif parsed.path == "/sqli":
            user = params.get("user", [""])[0]
            pw = params.get("pass", [""])[0]
            mode = params.get("mode", ["vuln"])[0]
            self._send_html(self._page_sqli(user, pw, mode))
        elif parsed.path == "/xss":
            q = params.get("q", [""])[0]
            mode = params.get("mode", ["vuln"])[0]
            self._send_html(self._page_xss(q, mode))
        else:
            self._send_html("<h1>404 - Not Found</h1>", 404)

    def _layout(self, title: str, content: str) -> str:
        return f"""<!DOCTYPE html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1">
<title>V-LAB :: {html.escape(title)}</title>
<style>
  body{{background:#0a0e14;color:#e6edf3;font-family:system-ui,sans-serif;padding:20px;max-width:720px;margin:auto;}}
  .card{{background:#131922;border:1px solid #263040;border-radius:10px;padding:18px;margin-bottom:16px;}}
  h1,h2{{color:#00e5ff;margin-top:0;}} a{{color:#00ff9c;text-decoration:none;}}
  input,select,button{{padding:10px;margin:6px 0;width:100%;box-sizing:border-box;background:#0a0e14;color:#fff;border:1px solid #30363d;border-radius:6px;}}
  button{{background:#ff3366;border:none;font-weight:700;cursor:pointer;}}
  code{{background:#1f2937;padding:2px 6px;border-radius:4px;color:#ffb86c;}}
  .ok{{color:#00ff9c;}} .err{{color:#ff3366;}}
</style></head><body>
<div class="card"><h1>V-LAB Training Environment</h1>
<p>Localhost Only (<code>127.0.0.1</code>) | Author: <strong>V4MPIR3</strong> | <a href="/">Home</a></p></div>
{content}
</body></html>"""

    def _page_home(self) -> str:
        return self._layout("Home", """
<div class="card"><h2>Available Practice Modules</h2>
<ul>
  <li><a href="/sqli">1. SQL Injection (Vulnerable vs Parameterized Fix)</a></li>
  <li><a href="/xss">2. Reflected XSS (Unescaped vs html.escape Fix)</a></li>
</ul>
<p>Tip: You can also scan <code>http://127.0.0.1:8088</code> with <strong>V-SHIELD</strong> to see missing security headers!</p>
</div>""")

    def _page_sqli(self, user: str, pw: str, mode: str) -> str:
        result_html = ""
        if user or pw:
            cur = DB_CONN.cursor()
            try:
                if mode == "secure":
                    cur.execute("SELECT username, role FROM users WHERE username=? AND password=?", (user, pw))
                else:
                    query = f"SELECT username, role FROM users WHERE username='{user}' AND password='{pw}'"
                    cur.execute(query)
                row = cur.fetchone()
                if row:
                    result_html = f"<p class='ok'>[✔] Logged in as: <strong>{html.escape(row[0])}</strong> ({html.escape(row[1])})</p>"
                else:
                    result_html = "<p class='err'>[✘] Invalid credentials.</p>"
            except Exception as e:
                result_html = f"<p class='err'>SQL Error: {html.escape(str(e))}</p>"

        return self._layout("SQLi Lab", f"""
<div class="card"><h2>SQL Injection Lab</h2>
<form method="GET" action="/sqli">
  <label>Mode:</label>
  <select name="mode">
    <option value="vuln" {'selected' if mode=='vuln' else ''}>Vulnerable (String Concatenation)</option>
    <option value="secure" {'selected' if mode=='secure' else ''}>Secure (Parameterized Query)</option>
  </select>
  <input name="user" placeholder="Username (Try: admin' -- )" value="{html.escape(user)}">
  <input name="pass" placeholder="Password" value="{html.escape(pw)}">
  <button type="submit">Test Login</button>
</form>
{result_html}
<p><small>Secure Fix: Always use parameterized queries <code>cur.execute("... WHERE username=?", (user,))</code>.</small></p>
</div>""")

    def _page_xss(self, q: str, mode: str) -> str:
        output = ""
        if q:
            rendered = html.escape(q) if mode == "secure" else q
            output = f"<p>Search Results for: <strong>{rendered}</strong></p>"
        return self._layout("XSS Lab", f"""
<div class="card"><h2>Reflected XSS Lab</h2>
<form method="GET" action="/xss">
  <select name="mode">
    <option value="vuln" {'selected' if mode=='vuln' else ''}>Vulnerable (Raw Reflection)</option>
    <option value="secure" {'selected' if mode=='secure' else ''}>Secure (HTML Escaped)</option>
  </select>
  <input name="q" placeholder="Search term (Try: <script>alert(1)</script>)" value="{html.escape(q)}">
  <button type="submit">Search</button>
</form>
{output}
<p><small>Secure Fix: Always escape user output with <code>html.escape()</code> and enforce a strict CSP header.</small></p>
</div>""")


def start_vlab(port: int = 8088):
    section(f"V-LAB LOCAL TRAINING SERVER :: http://127.0.0.1:{port}")
    print(f" {GREEN}[✔]{RESET} Bound strictly to {WHITE}127.0.0.1:{port}{RESET} (Safe Localhost Only)")
    print(f" {CYAN}[*]{RESET} Open in phone browser: {YELLOW}http://127.0.0.1:{port}{RESET}")
    print(f" {GRAY}[i] Press Ctrl+C to stop the lab server.{RESET}\n")
    server = HTTPServer(("127.0.0.1", port), VLabHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n {YELLOW}[!] V-LAB server stopped cleanly.{RESET}")
        server.server_close()
