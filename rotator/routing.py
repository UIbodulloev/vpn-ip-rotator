"""Списки маршрутизации для админки: что идёт мимо VPN, а что — через него.

Сами списки живут в генераторе подписок (Cloudflare Worker, хранилище KV):
он качает источники по расписанию и по кнопке, держит последнюю хорошую
версию и собирает из неё подписку. Админка на medbot достаёт их через
помощника на VPN-сервере (panel/lists-admin.py) — так же по SSH, как и все
остальные действия, и без ключей на medbot.

Здесь — только разбор ответа генератора, сведение записей в одну таблицу,
поиск и страницы. Без сети: всё проверяется тестами на готовых ответах.
"""
from __future__ import annotations

import math
import re
from typing import Any

SCRIPT = "/opt/panel/lists-admin.py"
SOURCE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")

LIST_TITLES = {"direct": "Мимо VPN", "proxy": "Через VPN"}
KIND_TITLES = {"suffix": "домен и поддомены", "cidr": "IP-подсеть", "zone": "зона целиком"}
FORMAT_TITLES = {"domains": "домены с поддоменами", "cidr": "IP-подсети"}
# Состояние источника: (подпись, цвет плашки).
STATE_TITLES = {"live": ("обновлён", "ok"), "kept": ("ошибка — оставлен прежний", "bad"),
                "failed": ("ошибка", "bad"), "never": ("ещё не синхронизирован", "warn"), "off": ("выключен", "")}
TRIGGER_TITLES = {"cron": "по расписанию", "admin": "вручную из админки"}

# Встроенное в генератор: не из источников, а прямо в коде.
BUILTIN = {"builtin:zones": "встроено: российские зоны",
           "builtin:ipcheck": "встроено: сервисы «какой у меня адрес»"}

PER_PAGE = 50


def build(entries: dict[str, Any]) -> list[dict[str, Any]]:
    """Все записи одной таблицей. Одна строка — одно значение в одном списке;
    если оно пришло из нескольких источников, они перечислены вместе."""
    rows: dict[tuple[str, str], dict[str, Any]] = {}
    blocked = set(entries.get("blocked_effective") or [])

    def add(value: str, kind: str, lst: str, source: str, title: str) -> None:
        row = rows.setdefault((value, lst), {"value": value, "kind": kind, "list": lst,
                                             "sources": [], "titles": []})
        if source not in row["sources"]:
            row["sources"].append(source)
            row["titles"].append(title)

    for src in entries.get("sources") or []:
        kind = "cidr" if src.get("format") == "cidr" else "suffix"
        for value in (entries.get("items") or {}).get(src["id"]) or []:
            add(value, kind, src.get("list", "direct"), src["id"], src.get("title") or src["id"])
    builtin = entries.get("builtin") or {}
    for zone in builtin.get("ru_tlds") or []:
        add(zone, "zone", "direct", "builtin:zones", BUILTIN["builtin:zones"])
    for host in builtin.get("ip_check") or []:
        add(host, "suffix", "direct", "builtin:ipcheck", BUILTIN["builtin:ipcheck"])

    for row in rows.values():
        row["effect"] = effect(row, blocked)
    return sorted(rows.values(), key=lambda r: (r["value"], r["list"]))


def effect(row: dict[str, Any], blocked: set[str]) -> str:
    """Что запись делает на деле. Список «через VPN» в подписку попадает не
    целиком: всё нероссийское и так идёт через VPN, поэтому нужны только те
    заблокированные домены, которые иначе ушли бы напрямую."""
    if row["list"] == "direct":
        return "мимо VPN"
    if row["kind"] == "cidr" or row["value"] in blocked:
        return "через VPN — правило действует"
    return "через VPN и без правила"


def search(rows: list[dict[str, Any]], q: str = "", lst: str = "", source: str = "", kind: str = "",
           page: int = 1, per: int = PER_PAGE) -> dict[str, Any]:
    q = q.strip().lower()
    shown = [r for r in rows
             if (not lst or r["list"] == lst) and (not kind or r["kind"] == kind)
             and (not source or source in r["sources"]) and (not q or q in r["value"])]
    pages = max(1, math.ceil(len(shown) / per))
    page = min(max(1, page), pages)
    return {"rows": shown[(page - 1) * per: page * per], "total": len(shown), "page": page, "pages": pages}


def counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    out = {"direct": 0, "proxy": 0, "direct_cidr": 0, "proxy_active": 0}
    for r in rows:
        out[r["list"]] += 1
        if r["list"] == "direct" and r["kind"] == "cidr":
            out["direct_cidr"] += 1
        if r["list"] == "proxy" and r["effect"].endswith("действует"):
            out["proxy_active"] += 1
    return out


def sync_lines(run: dict[str, Any]) -> list[str]:
    """Итог синхронизации по строке на источник — для журнала задачи."""
    lines = []
    for r in run.get("results") or []:
        state = STATE_TITLES.get(r.get("state"), (r.get("state"), ""))[0]
        line = f"{r.get('title') or r.get('id')}: {r.get('count', 0)} записей"
        if r.get("state") == "live":
            line += f" (+{r.get('added') or 0} / −{r.get('removed') or 0}), {state}"
        else:
            line += f" — {state}: {r.get('error') or '?'}"
        lines.append(line)
    return lines or ["Нечего синхронизировать: включённых источников нет."]
