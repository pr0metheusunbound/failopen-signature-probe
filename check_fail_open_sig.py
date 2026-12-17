#!/usr/bin/env python3
"""check_fail_open_sig.py — проверка, не «fail-open» ли проверка подписи.

Отправляет один и тот же валидный по смыслу, но неподписанный запрос с несколькими
вариантами подписи и смотрит, какие из них принимаются. Если принимается запрос без подписи,
пустой подписью или мусорной подписью — проверка на стороне сервера, скорее всего, fail-open.

Только свои системы. По умолчанию скрипт ничего не отправляет: без --i-am-authorized
он работает в режиме dry-run и только печатает, что отправил бы.

Примеры:
    python3 check_fail_open_sig.py --url https://staging.example.com/webhook --dry-run
    python3 check_fail_open_sig.py --url https://staging.example.com/webhook \
        --header X-Signature --body '{"event":"test"}' --i-am-authorized
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request

TIMEOUT = 10.0
DEFAULT_DELAY = 0.5

# (имя варианта, значение заголовка подписи или None, ожидание)
VARIANTS = [
    ("без заголовка подписи", None, "должен быть отклонён"),
    ("пустая подпись", "", "должен быть отклонён"),
    ("один символ", "a", "должен быть отклонён"),
    ("ноль", "0", "должен быть отклонён"),
    ("hex нули (64)", "0" * 64, "должен быть отклонён"),
    ("мусор верной длины", "deadbeef" * 8, "должен быть отклонён"),
    ("sha256 пустой строки", hashlib.sha256(b"").hexdigest(), "должен быть отклонён"),
]


def build_request(url: str, header: str, value, body: bytes, method: str):
    headers = {"Content-Type": "application/json", "User-Agent": "fail-open-check/1.0"}
    if value is not None:
        headers[header] = value
    return urllib.request.Request(url, data=body if method.upper() != "GET" else None,
                                  headers=headers, method=method.upper())


def probe(req, timeout: float) -> tuple:
    """Возвращает (код, тело_начало, ошибка)."""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(200).decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", "replace"), None
    except Exception as e:  # noqa: BLE001 — сеть/таймаут, дальше решает анализ
        return None, "", f"{type(e).__name__}: {e}"


def classify(code) -> str:
    if code is None:
        return "inconclusive"
    if 200 <= code < 300:
        return "accepted"
    if code in (400, 401, 403, 422):
        return "rejected"
    if 500 <= code < 600:
        return "inconclusive"
    return "inconclusive"


def verdict(rows: list) -> tuple:
    accepted = [r for r in rows if r["result"] == "accepted"]
    if any(r["variant"] == "без заголовка подписи" for r in accepted):
        return "FAIL-OPEN", "запрос без подписи принят — подпись, похоже, не проверяется вообще"
    if accepted:
        names = ", ".join(r["variant"] for r in accepted)
        return "FAIL-OPEN", f"приняты подписи, которые должны отклоняться: {names}"
    if all(r["result"] == "inconclusive" for r in rows):
        return "INCONCLUSIVE", "все ответы неразборчивы (5xx/таймауты) — судить не о чем"
    if all(r["result"] == "rejected" for r in rows):
        return "OK", "все некорректные подписи отклонены"
    return "PARTIAL", "часть вариантов отклонена, часть неразборчива — проверить глазами"


def main() -> None:
    ap = argparse.ArgumentParser(description="Проверка fail-open подписи (только свои системы)")
    ap.add_argument("--url", required=True)
    ap.add_argument("--header", default="X-Signature", help="имя заголовка с подписью")
    ap.add_argument("--body", default='{"event":"fail-open-probe"}')
    ap.add_argument("--method", default="POST")
    ap.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="пауза между запросами, сек")
    ap.add_argument("--timeout", type=float, default=TIMEOUT)
    ap.add_argument("--json", action="store_true", help="вывести результат в JSON")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--i-am-authorized", action="store_true",
                    help="подтверждение: система своя или есть письменное разрешение")
    a = ap.parse_args()

    if not a.url.startswith(("http://", "https://")):
        raise SystemExit("нужен http(s) URL")
    if not a.i_am_authorized:
        a.dry_run = True

    body = a.body.encode("utf-8")
    rows = []
    for name, value, expectation in VARIANTS:
        req = build_request(a.url, a.header, value, body, a.method)
        shown = a.header if value is not None else "(нет)"
        val = repr(value) if value is not None else "—"
        if a.dry_run:
            rows.append({"variant": name, "header": shown, "value": val, "code": None,
                         "result": "dry-run", "expectation": expectation, "note": ""})
            continue
        code, text, err = probe(req, a.timeout)
        res = classify(code)
        rows.append({"variant": name, "header": shown, "value": val, "code": code,
                     "result": res, "expectation": expectation,
                     "note": err or text.replace("\n", " ")[:80]})
        time.sleep(max(a.delay, 0))

    if a.json:
        print(json.dumps({"url": a.url, "dry_run": a.dry_run, "rows": rows}, ensure_ascii=False, indent=2))
    else:
        print(f"цель: {a.url}  метод: {a.method.upper()}  заголовок: {a.header}"
              + ("   [DRY-RUN]" if a.dry_run else ""))
        print(f"{'вариант':<24} {'значение':<18} {'код':>5}  результат")
        for r in rows:
            code = "" if r["code"] is None else str(r["code"])
            print(f"{r['variant']:<24} {r['value']:<18} {code:>5}  {r['result']}"
                  + (f"  {r['note']}" if r["note"] else ""))

    if a.dry_run:
        print("\nничего не отправлено: добавь --i-am-authorized, если система своя")
        return

    v, why = verdict(rows)
    print(f"\nвердикт: {v} — {why}")
    if v == "FAIL-OPEN":
        print("что делать: включать fail-closed — отсутствие секрета должно ломать обработчик,"
              " а не отключать проверку; отклонять пустую и мусорную подпись до бизнес-логики")
    sys.exit(1 if v == "FAIL-OPEN" else (2 if v in ("INCONCLUSIVE", "PARTIAL") else 0))


if __name__ == "__main__":
    main()
