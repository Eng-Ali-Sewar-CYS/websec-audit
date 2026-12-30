"""Check HTTP headers, JSON and redirect handling on local fixtures only."""
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
env["NO_PROXY"] = "127.0.0.1,localhost"
endpoints = {}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/upgrade":
            self.send_response(302)
            self.send_header("Location", endpoints["https"] + "/")
            self.end_headers()
            return
        if self.path == "/downgrade":
            self.send_response(302)
            self.send_header("Location", endpoints["http"] + "/")
            self.end_headers()
            return
        if self.path != "/":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Set-Cookie", "session=fixture; Secure; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>QA fixture</title>")

def audit(url, *extra):
    p = subprocess.run(
        [str(binary), url, "--timeout", "2", "--json", "--insecure", *extra],
        env=env, capture_output=True, text=True, check=True, timeout=20,
    )
    report = json.loads(p.stdout)
    assert 0 <= report["score"] <= 100
    assert report["http_status"] == 200
    return report

def finding(report, key):
    return next(x for x in report["findings"] if x["id"] == key)

with tempfile.TemporaryDirectory() as tmp:
    key, cert = Path(tmp) / "key.pem", Path(tmp) / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=20,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as plain, \
         http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as tls:
        tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
        endpoints["http"] = f"http://127.0.0.1:{plain.server_port}"
        endpoints["https"] = f"https://127.0.0.1:{tls.server_port}"
        threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (plain, tls)]
        for t in threads:
            t.start()
        try:
            http_report = audit(endpoints["http"] + "/")
            assert finding(http_report, "csp")["status"] == "pass"
            assert finding(http_report, "https")["status"] == "fail"
            upgraded = audit(endpoints["http"] + "/upgrade")
            assert upgraded["final_url"].startswith("https://")
            assert finding(upgraded, "https")["status"] == "pass", "HTTP to HTTPS redirect misclassified"
            downgraded = audit(endpoints["https"] + "/downgrade")
            assert downgraded["final_url"].startswith("http://")
            assert finding(downgraded, "https")["status"] == "fail", "HTTPS to HTTP downgrade misclassified"
            assert finding(downgraded, "hsts")["status"] == "info", "HSTS on HTTP is ineffective"
        finally:
            for server in (plain, tls):
                server.shutdown()

print("PASS: local header audit, score/JSON, HTTPS upgrade, HTTPS downgrade, HSTS evaluation")
