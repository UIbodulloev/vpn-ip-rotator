"""История адресов сервера и разбор блокировок — для раздела «Адреса».

Источник — бессрочный журнал смен адреса (State.rotations) и статистика
трафика по адресам (Stats.address_stats). Здесь только счёт: периоды жизни
адресов, группировка по неделям и месяцам, сводка «что общего у блокировок».
Без сети и без базы — всё проверяется тестами на готовых списках.
"""
from __future__ import annotations

import statistics
import time
from typing import Any

MSK = 3 * 3600
MONTHS = ("январь", "февраль", "март", "апрель", "май", "июнь", "июль", "август", "сентябрь", "октябрь",
          "ноябрь", "декабрь")
MONTHS_GEN = ("января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября",
              "ноября", "декабря")
WEEKDAYS = ("понедельник", "вторник", "среда", "четверг", "пятница", "суббота", "воскресенье")
DAYPARTS = (("ночь, 0–6", 0, 6), ("утро, 6–12", 6, 12), ("день, 12–18", 12, 18), ("вечер, 18–24", 18, 24))


def periods(rotations: list[dict], current_ip: str, now: float) -> list[dict[str, Any]]:
    """Каждый адрес: когда появился, когда ушёл, сколько прожил и чем кончился.

    rotations — от новых к старым: {"ts", "from", "to", "zone", "mode", "reason", "probe"?, "was"?}.
    Результат — тоже от новых к старым; kind: now / blocked / manual."""
    rotations = [r for r in rotations if not str(r.get("to", "")).startswith("(")]      # холостые прогоны
    out: list[dict[str, Any]] = []
    if rotations:
        out.append({"ip": current_ip or rotations[0].get("to"), "start": rotations[0]["ts"], "end": None,
                    "zone": rotations[0].get("zone"), "kind": "now", "entry": {}})
    for i, r in enumerate(rotations):
        older = rotations[i + 1] if i + 1 < len(rotations) else None
        start = older["ts"] if older and older.get("to") == r.get("from") else None
        auto = str(r.get("reason", "")).startswith("auto")
        out.append({"ip": r.get("from"), "start": start, "end": r["ts"], "zone": (older or {}).get("zone"),
                    "kind": "blocked" if auto else "manual", "mode": r.get("mode"), "entry": r})
    for p in out:
        p["lived"] = ((p["end"] or now) - p["start"]) if p["start"] else None
    return out


def enrich(rows: list[dict[str, Any]], stats: dict[str, dict[str, Any]], started: float) -> list[dict[str, Any]]:
    """Добавить к периодам трафик и скорость. Адреса, жившие до начала учёта
    трафика, остаются без чисел (traffic = None), а не с нулём."""
    for p in rows:
        s = stats.get(p["ip"] or "") or {}
        was = (p.get("entry") or {}).get("was") or {}
        counted = bool(s) or bool(was) or (p["end"] is None) or (p["end"] or 0) >= started
        p["traffic"] = (s.get("total") or was.get("traffic") or 0) if counted else None
        p["by_proto"] = ({k: s[k] for k in ("hy2", "vless", "awg") if s.get(k)} or was.get("by_proto") or {}) \
            if counted else {}
        p["peak_hour"] = s.get("peak_hour") or was.get("peak_hour") or 0
        p["clients"] = s.get("clients") or was.get("clients") or 0
        p["peak_online"] = s.get("peak_online") if s.get("peak_online") is not None else was.get("peak_online")
        # Средняя скорость — только если учёт шёл всю жизнь адреса: иначе
        # делили бы неполный трафик на полный срок.
        whole = p["start"] is not None and p["start"] >= started
        p["speed"] = (p["traffic"] * 8 / p["lived"] / 1e6) if p["traffic"] and p["lived"] and whole else None
        p["peak_speed"] = p["peak_hour"] * 8 / 3600 / 1e6 if p["peak_hour"] else None
    return rows


def _local(ts: float) -> time.struct_time:
    return time.gmtime(ts + MSK)


def group_key(ts: float, by: str) -> tuple[tuple, str]:
    """(ключ для сортировки, заголовок) недели или месяца, куда попадает момент."""
    t = _local(ts)
    if by == "month":
        return (t.tm_year, t.tm_mon), f"{MONTHS[t.tm_mon - 1].capitalize()} {t.tm_year}"
    monday = ts - t.tm_wday * 86400
    a, b = _local(monday), _local(monday + 6 * 86400)
    left = f"{a.tm_mday}" if a.tm_mon == b.tm_mon else f"{a.tm_mday} {MONTHS_GEN[a.tm_mon - 1]}"
    return (a.tm_year, a.tm_yday), f"{left}–{b.tm_mday} {MONTHS_GEN[b.tm_mon - 1]}"


def groups(rows: list[dict[str, Any]], by: str, now: float) -> list[dict[str, Any]]:
    """Периоды по неделям или месяцам (по дате появления адреса), от новых к
    старым, с итогами: сколько адресов, сколько блокировок, трафик, средний срок."""
    out: dict[tuple, dict[str, Any]] = {}
    for p in rows:
        key, title = group_key(p["start"] or p["end"] or now, by)
        g = out.setdefault(key, {"title": title, "rows": []})
        g["rows"].append(p)
    result = []
    for key in sorted(out, reverse=True):
        g = out[key]
        lived = [p["lived"] for p in g["rows"] if p["lived"] and p["kind"] != "now"]
        g["blocked"] = sum(1 for p in g["rows"] if p["kind"] == "blocked")
        g["traffic"] = sum(p.get("traffic") or 0 for p in g["rows"])
        g["avg_lived"] = sum(lived) / len(lived) if lived else None
        result.append(g)
    return result


def insights(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Что общего у блокировок. Данных мало (несколько в месяц), поэтому здесь
    только счёт по корзинам, без «выводов»: выводы делает человек."""
    blocked = [p for p in rows if p["kind"] == "blocked"]
    lived = sorted(p["lived"] for p in blocked if p["lived"])
    out: dict[str, Any] = {"count": len(blocked), "with_details": sum(1 for p in blocked if p["entry"].get("probe"))}
    if lived:
        out["lived"] = {"min": lived[0], "median": statistics.median(lived), "max": lived[-1]}
    hours = [_local(p["end"]).tm_hour for p in blocked]
    out["dayparts"] = [(title, sum(1 for h in hours if a <= h < b)) for title, a, b in DAYPARTS]
    days = [_local(p["end"]).tm_wday for p in blocked]
    out["weekdays"] = [(WEEKDAYS[i], days.count(i)) for i in range(7)]
    nets: dict[str, list[float]] = {}
    for p in blocked:
        net = ".".join(str(p["ip"] or "?").split(".")[:2]) + ".x.x"
        nets.setdefault(net, []).append(p["lived"] or 0)
    out["nets"] = sorted(((net, len(v), sum(v) / len(v)) for net, v in nets.items()), key=lambda x: (-x[1], x[0]))
    traffic = sorted(p["traffic"] for p in blocked if p.get("traffic"))
    if traffic:
        out["traffic_median"] = statistics.median(traffic)
    rates = sorted(p["traffic"] / (p["lived"] / 86400) for p in blocked if p.get("traffic") and p["lived"]
                   and p.get("speed") is not None)
    if rates:
        out["per_day_median"] = statistics.median(rates)
    noticed = [p["entry"]["probe"].get("noticed_after") for p in blocked
               if (p["entry"].get("probe") or {}).get("noticed_after") is not None]
    if noticed:
        out["noticed_median"] = statistics.median(noticed)
    return out
