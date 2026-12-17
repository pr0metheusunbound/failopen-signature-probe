"""manual_target.py — ручная тестовая цель для проверки чекера руками.

Запуск:
    python3 tests/manual_target.py failopen 8901   # принимает всё
    python3 tests/manual_target.py strict   8902   # проверяет HMAC-SHA256 тела, ключ s3cret

Счётчик пришедших запросов: GET /hits (сам счётчик не считается).
Только локальная проверка инструмента, не для продакшена.
"""
import hashlib, hmac, json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = b"s3cret"
MODE = sys.argv[1] if len(sys.argv) > 1 else "failopen"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8899
hits = {"n": 0}

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _h(self):
        if self.path != "/hits":
            hits["n"] += 1
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        if self.path == "/hits":
            self.send_response(200); self.end_headers()
            self.wfile.write(str(hits["n"]).encode()); return
        if MODE == "failopen" or self.path.startswith("/failopen"):
            self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}'); return
        sig = self.headers.get("X-Signature") or ""
        exp = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        if not sig or not hmac.compare_digest(sig, exp):
            self.send_response(403); self.end_headers(); self.wfile.write(b"denied"); return
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"ok":true}')
    do_POST = _h
    do_GET = _h

HTTPServer(("127.0.0.1", PORT), H).serve_forever()
