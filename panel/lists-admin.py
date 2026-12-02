#!/usr/bin/env python3
"""Списки маршрутизации: подписанные запросы к генератору подписок.

    lists-admin.py state         источники, итог, расписание, приложения (JSON)
    lists-admin.py entries       все записи списков (JSON)
    lists-admin.py sync [ID ...] синхронизировать источники; без ID — все

Зовёт его админка на medbot (по SSH, как и остальные действия), а
подписывает запросы он сам: общий с воркером ключ лежит только здесь, в
/opt/panel/lists-admin.key (его создаёт subs/deploy.sh), и только у воркера.
На medbot ключа нет — и токенов через админку никто не вводит.

Адрес генератора — UPSTREAM из /opt/panel/sub-mirror.env.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

KEY_FILE = Path("/opt/panel/lists-admin.key")
MIRROR_ENV = Path("/opt/panel/sub-mirror.env")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
TIMEOUT = 90          # синхронизация качает все источники — до 15 с каждый


def sign(key: str, method: str, path: str, body: bytes, now: int | None = None) -> dict[str, str]:
    """Подпись запроса: HMAC-SHA256 от времени, метода, пути и хеша тела.
    Та же формула — в subs/worker.js (adminAllowed)."""
    now = int(time.time()) if now is None else now
    message = f"{now}\n{method}\n{path}\n{hashlib.sha256(body).hexdigest()}"
    return {"x-admin-time": str(now),
            "x-admin-sign": hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()}


def upstream() -> str:
    for line in MIRROR_ENV.read_text().splitlines():
        k, _, v = line.strip().partition("=")
        if k.strip() == "UPSTREAM" and v.strip():
            return v.strip().rstrip("/")
    raise SystemExit(f"в {MIRROR_ENV} нет UPSTREAM")


def call(method: str, path: str, payload: dict | None = None) -> dict:
    if not KEY_FILE.exists():
        raise SystemExit(f"нет {KEY_FILE}: генератор выкатывали без ключа админки — запустите vpnctl worker")
    key = KEY_FILE.read_text().strip()
    body = json.dumps(payload).encode() if payload is not None else b""
    headers = {**sign(key, method, path, body),
               # Стандартный агент Python-urllib Cloudflare отбивает 403.
               "User-Agent": "vpn-lists-admin/1.0", "Content-Type": "application/json"}
    request = urllib.request.Request(upstream() + path, data=body if method == "POST" else None,
                                     headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as answer:
            return json.loads(answer.read().decode())
    except urllib.error.HTTPError as exc:
        text = exc.read().decode(errors="replace")[:300]
        try:
            text = json.loads(text).get("error", text)
        except (ValueError, AttributeError):
            pass
        if exc.code == 404:
            text = "генератор не узнал подпись — ключ здесь и у воркера разный (vpnctl worker это чинит)"
        raise SystemExit(f"генератор ответил HTTP {exc.code}: {text}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise SystemExit(f"генератор недоступен: {exc}") from None


def main(argv: list[str]) -> None:
    action = argv[1] if len(argv) > 1 else ""
    if action == "state" and len(argv) == 2:
        result = call("GET", "/admin/state")
    elif action == "entries" and len(argv) == 2:
        result = call("GET", "/admin/entries")
    elif action == "sync":
        ids = argv[2:]
        bad = [i for i in ids if not ID_RE.match(i)]
        if bad or len(ids) > 20:
            raise SystemExit(f"неверный id источника: {' '.join(bad)[:80]}")
        result = call("POST", "/admin/sync", {"ids": ids} if ids else {})
    else:
        raise SystemExit(__doc__)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv)
