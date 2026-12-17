#!/usr/bin/env python3
"""tests/test_fail_open_sig.py — проверка чекера на локальном стенде.

Поднимает два эндпоинта:
  /strict    — отклоняет любую подпись, кроме правильной HMAC (то есть должен дать вердикт OK)
  /failopen  — принимает всё (должен дать вердикт FAIL-OPEN)

Запуск: python3 tests/test_fail_open_sig.py   (или make test)
Только stdlib.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import check_fail_open_sig as chk  # noqa: E402

SECRET = b"s3cret"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # тишина в тестах
        pass

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if self.path.startswith("/failopen"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        sig = self.headers.get("X-Signature")
        expected = hmac.new(SECRET, body, hashlib.sha256).hexdigest()
        if not sig or not hmac.compare_digest(sig, expected):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"denied")
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    do_POST = _handle
    do_GET = _handle


def run_case(base: str, header: str) -> tuple:
    body = b'{"event":"fail-open-probe"}'
    rows = []
    for name, value, expectation in chk.VARIANTS:
        req = chk.build_request(base, header, value, body, "POST")
        code, text, err = chk.probe(req, 5.0)
        rows.append({"variant": name, "header": header, "value": repr(value),
                     "code": code, "result": chk.classify(code), "expectation": expectation,
                     "note": err or ""})
        if err:
            raise AssertionError(f"запрос не выполнен: {err}")
    return chk.verdict(rows), rows


def main() -> int:
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(f"стенд на 127.0.0.1:{port}")

    failures = []
    try:
        v_open, rows_open = run_case(f"http://127.0.0.1:{port}/failopen", "X-Signature")
        print(f"  /failopen  → {v_open[0]}  ({len(rows_open)} вариантов)")
        if v_open[0] != "FAIL-OPEN":
            failures.append(f"/failopen должен быть FAIL-OPEN, получено {v_open[0]}")

        v_strict, rows_strict = run_case(f"http://127.0.0.1:{port}/strict", "X-Signature")
        print(f"  /strict    → {v_strict[0]}  ({len(rows_strict)} вариантов)")
        if v_strict[0] != "OK":
            failures.append(f"/strict должен быть OK, получено {v_strict[0]}")
            for r in rows_strict:
                print("     ", r["variant"], r["code"], r["result"])
    finally:
        srv.shutdown()

    if failures:
        print("\nПРОВАЛ:")
        for f in failures:
            print("  -", f)
        return 1
    print("\nвсе проверки пройдены")
    return 0


if __name__ == "__main__":
    sys.exit(main())
