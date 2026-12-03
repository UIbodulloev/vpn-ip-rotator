"""Страницы админки. Каждая возвращает (заголовок, активный раздел, содержимое)."""
from __future__ import annotations

import calendar
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from . import blocks, modes, routing
from .admin_ops import ISSUE_KINDS, Ops
from .admin_ui import (END_TITLES, ORDER_JS, PROTO_COLOR, PROTO_NAME, PROTO_ORDER, ago, avatar, axis, badge, bar_list, bars, button, change,
                       clock, day,
                       esc, flash, head, icon, kpi, kv, legend, line_chart, mbps, plain, seg, share, size, span,
                       stacked_bars, stat_row, table_view, timeline, when)
from .stats import Stats

MSK = 3 * 3600


@dataclass
class Ctx:
    bot: Any
    stats: Stats
    ops: Ops
    csrf: str
    q: dict[str, str] = field(default_factory=dict)
    note: str = ""                    # готовая плашка после действия
    now: float = field(default_factory=time.time)

    @property
    def snap(self) -> dict:
        return self.stats.latest or {}

    @property
    def state(self):
        return self.bot.engine.state


def link(path: str, **params) -> str:
    query = urllib.parse.urlencode({k: v for k, v in params.items() if v not in ("", None)})
    return path + ("?" + query if query else "")


# --- Сводные данные -----------------------------------------------------------

def month_start(now: float, back: int = 0) -> int:
    """Начало месяца по московскому времени; back=1 — прошлого месяца."""
    t = time.gmtime(now + MSK)
    year, month = t.tm_year, t.tm_mon - back
    while month < 1:
        year, month = year - 1, month + 12
    return calendar.timegm((year, month, 1, 0, 0, 0)) - MSK


# Что сторож пишет про проверку → что это значит. Не всё, что не «ok», — сбой:
# «поднят» и «перезапущен» — уже починено, «нет» — такого контейнера нет вовсе,
# а память, диск, нагрузка и приоритеты — показатели, а не «да/нет».
CHECK_OK = ("ok", "отвечает", "работает", "свежие", "нет")
CHECK_FIXED = ("поднят", "перезапущен")
CHECK_MEASURES = ("память", "диск", "нагрузка", "своп")


def check_state(key: str, value: str) -> str:
    """ok — в порядке, fixed — сторож только что починил сам, info — показатель, bad — сбой."""
    if key in CHECK_MEASURES:
        return "info"
    if key == "приоритеты":
        return "bad" if str(value).startswith("не вышло") else "info"
    return "ok" if value in CHECK_OK else "fixed" if value in CHECK_FIXED else "bad"


def people(c: Ctx) -> list[dict]:
    """Все, кто пользуется VPN: ключи (VLESS + Hysteria2) и клиенты AmneziaWG."""
    snap, now = c.snap, c.now
    traffic = {(r["proto"], r["client"]): r for r in c.stats.clients(mtd_since=month_start(now))}
    online = (snap.get("guard") or {}).get("online") or {}
    blocks = {b.get("user") for b in (snap.get("guard") or {}).get("blocks") or []}
    vless, hy2 = snap.get("vless") or {}, snap.get("hy2") or {}
    # Кто есть — решает панель, а не статистика: она отстаёт до 5 минут, а
    # Hysteria2 помнит трафик удалённого ключа до своего перезапуска.
    # Только что выданный ключ трафика ещё не имеет, но в списке он нужен.
    existing = c.ops.key_names()
    names = (set(vless) | set(hy2)) - {"_error"}
    if existing is not None:
        names = existing
    awg31 = c.ops.awg31_known()
    uuid_of = {k["name"]: k["uuid"] for k in c.ops.keys()}
    binds = c.ops.bindings()
    out = []
    for name in sorted(names):
        bound = binds.get(uuid_of.get(name, "")) or {}
        v, h = vless.get(name) or {}, hy2.get(name) or {}
        tv, th = traffic.get(("vless", name), {}), traffic.get(("hy2", name), {})
        live = bool(online.get(name)) or bool(h.get("online"))
        seen = max(v.get("last_seen", 0), tv.get("last_hour", 0), th.get("last_hour", 0))
        out.append({"kind": "key", "name": name, "protos": [p for p, t in (("hy2", th), ("vless", tv)) if t.get("all")]
                    or ["hy2", "vless"], "live": live, "seen": now if live else seen,
                    "nets": len(online.get(name) or {}), "blocked": name in blocks,
                    "enabled": v.get("enabled", True),
                    "devices": len(bound.get("devices") or []), "denied": bound.get("denied", 0),
                    "day": tv.get("day", 0) + th.get("day", 0), "month": tv.get("month", 0) + th.get("month", 0),
                    "mtd": tv.get("mtd", 0) + th.get("mtd", 0),
                    "all": tv.get("all", 0) + th.get("all", 0),
                    "href": link("/person", k="key", n=name)})
    for p in snap.get("awg") or []:
        if p.get("server") == "awg31" and awg31 is not None and p.get("name") not in awg31:
            continue                              # конфиг отозван, снимок ещё не обновился
        t = traffic.get(("awg", p.get("name")), {})
        live = snap.get("ts", now) - p.get("handshake", 0) < 180
        out.append({"kind": "awg", "name": p.get("name"), "server": p.get("server"), "protos": ["awg"],
                    "live": live, "seen": p.get("handshake", 0), "nets": 0, "blocked": False, "enabled": True,
                    "day": t.get("day", 0), "month": t.get("month", 0), "all": t.get("all", 0),
                    "mtd": t.get("mtd", 0),
                    "href": link("/person", k="awg", n=p.get("name"), s=p.get("server"))})
    return out


def rotation_periods(history: list[dict], current_ip: str, now: float) -> list[dict]:
    """Каждый адрес: когда появился, когда ушёл, сколько прожил и почему сменён.
    history — от новых к старым: {"ts", "from", "to", "zone", "mode", "reason"}."""
    periods = []
    if history:
        periods.append({"ip": current_ip or history[0].get("to"), "start": history[0]["ts"], "end": None,
                        "zone": history[0].get("zone"), "why": "сейчас", "auto": False})
    for i, r in enumerate(history):
        older = history[i + 1] if i + 1 < len(history) else None
        start = older["ts"] if older and older.get("to") == r.get("from") else None
        auto = str(r.get("reason", "")).startswith("auto")
        periods.append({"ip": r.get("from"), "start": start, "end": r["ts"],
                        "zone": (older or {}).get("zone"), "mode": r.get("mode"), "auto": auto,
                        "why": "сам: адрес заблокирован" if auto else "вручную"})
    for p in periods:
        p["lived"] = ((p["end"] or now) - p["start"]) if p["start"] else None
    return periods


def alerts(c: Ctx) -> list[tuple[str, str]]:
    """Что требует внимания — для плашки на обзоре."""
    out = []
    snap, system = c.snap, (c.snap.get("system") or {})
    if not snap:
        return [("warn", "Статистики ещё нет — первый снимок придёт в течение 5 минут после запуска бота.")]
    if c.now - snap.get("collected", 0) > 20 * 60:
        out.append(("bad", f"Снимок с VPN-сервера не обновлялся {span(c.now - snap.get('collected', 0))} — "
                           "сервер мог стать недоступен."))
    try:
        stuck = [l["name"] for l in device_links(c) if l["stuck"]]
    except Exception:                                      # noqa: BLE001 — тревога не должна ронять обзор
        stuck = []
    if stuck:
        out.append(("warn", "Ссылку открыли не в приложении, и VPN-приложение получает отказ: "
                            + esc(", ".join(stuck)) + " — <a href='/devices'><u>исправить</u></a>."))
    for b in (snap.get("guard") or {}).get("blocks") or []:
        out.append(("warn", f"Ключ «{esc(b.get('user'))}» работал на двух устройствах — лишнее отрезано "
                            f"(<a href='{link('/person', k='key', n=b.get('user'))}'><u>открыть</u></a>)."))
    bad = [CHECK_TITLES.get(k, k) for k, v in (system.get("watchdog") or {}).items() if check_state(k, str(v)) == "bad"]
    if bad:
        out.append(("bad", "Сторож здоровья видит проблему: " + esc(", ".join(bad)) +
                    " — <a href='/health'><u>подробнее</u></a>."))
    if (system.get("disk_pct") or 0) >= 88:
        out.append(("warn", f"Диск VPN-сервера занят на {system.get('disk_pct')}%."))
    if (system.get("mem_avail") or 999) < 120:
        out.append(("warn", f"Свободной памяти на VPN-сервере всего {system.get('mem_avail')} МБ."))
    if c.state["paused"]:
        out.append(("warn", "Автоматика на паузе: при блокировке адрес сам не сменится. "
                            "<a href='/addresses'><u>Включить</u></a>."))
    if c.state["pending"]:
        out.append(("bad", "Есть незавершённая смена адреса — <a href='/server'><u>разобраться</u></a>."))
    return out


# --- Обзор --------------------------------------------------------------------

def overview(c: Ctx) -> tuple[str, str, str]:
    rng = c.q.get("d", "m")
    if rng not in ("m", "7", "30", "90"):
        rng = "m"
    now, snap, st = c.now, c.snap, c.state
    this_month, last_month = month_start(now), month_start(now, 1)
    # Показатель «Трафик» — всегда с начала месяца, и сравнение — с теми же
    # числами прошлого месяца (а не с «прошлыми 30 днями»).
    mtd = sum(c.stats.by_proto(this_month).values())
    mtd_prev = sum(c.stats.by_proto(last_month, min(this_month, last_month + int(now) - this_month)).values())
    if rng == "m":
        since = this_month
        days = int((now + MSK) // 86400 - (this_month + MSK) // 86400) + 1
        period, rng_key = "с начала месяца", "mtd"
    else:
        days = int(rng)
        since = int(now) - days * 86400
        period, rng_key = f"за {days} дн.", ("all" if days == 90 else "month")
    cur = c.stats.by_proto(since)
    series = c.stats.daily(days, shift=MSK)
    if rng == "m":
        # Месяц рисуем целиком: дни впереди пустые — видно, какая часть месяца прошла.
        t = time.gmtime(now + MSK)
        left = calendar.monthrange(t.tm_year, t.tm_mon)[1] - days
        series += [(series[-1][0] + 86400 * k, {}) for k in range(1, left + 1)]
    ppl = people(c)
    live = [p for p in ppl if p["live"]]
    history = list(st["history"] or [])
    rot30 = [r for r in history if now - r["ts"] < 30 * 86400]
    periods = rotation_periods(history, st["ipv4"], now)
    lived = [p["lived"] for p in periods[1:] if p["lived"] and p["end"] and now - p["end"] < 30 * 86400]
    started = c.stats.started()

    top = sorted(ppl, key=lambda p: -p.get(rng_key, 0))
    top_items = [(p["name"], p["href"], p[rng_key], p["protos"][0]) for p in top if p.get(rng_key)][:7]
    top_title = {"mtd": "с начала месяца", "month": "за 30 дн.", "all": "за всё время"}[rng_key]

    out = [c.note, head("Обзор", f"Данные обновляются каждые 5 минут · последний снимок {ago(snap.get('collected'), now)}",
                        f'<a class="btn primary" href="/people/new">{icon("plus")}Выдать ключ</a>')]
    out += [flash(k, t) for k, t in alerts(c)]
    out.append('<div class="grid g4">')
    out.append(kpi("Онлайн сейчас", f"{len(live)}<span class='muted' style='font-size:16px'> / {len(ppl)}</span>",
                   f"ключей {sum(1 for p in live if p['kind'] == 'key')} · AmneziaWG "
                   f"{sum(1 for p in live if p['kind'] == 'awg')}", "people"))
    # Сравнивать можно, только если в прошлом месяце учёт уже шёл с первого числа.
    versus = (change(mtd, mtd_prev) + "<span>к тем же числам прошлого месяца</span>" if started <= last_month
              else f"<span>сравнить пока не с чем: учёт идёт с {day(started)}</span>")
    out.append(kpi("Трафик с начала месяца", size(mtd), versus, "pulse"))
    out.append(kpi("Текущий адрес", f"<span style='font-size:19px'>{esc(st['ipv4'] or '—')}</span>",
                   lives(now - history[0]["ts"] if history else None, st["zone"]), "globe"))
    out.append(kpi("Смен адреса за 30 дней", str(len(rot30)),
                   f"адрес живёт в среднем {span(sum(lived) / len(lived)) if lived else '—'}", "refresh"))
    out.append("</div>")

    out.append('<div class="grid g21 sec">')
    out.append(f'<div class="card"><div class="card-head"><div><h2>Трафик по дням</h2>'
               f'<p class="sub">по протоколам · время московское</p></div>'
               f'{seg([("m", "/", "Месяц"), ("7", "/?d=7", "7 дн"), ("30", "/?d=30", "30 дн"), ("90", "/?d=90", "90 дн")], rng)}</div>'
               f'{legend()}{stacked_bars(series, upto=now)}</div>')
    out.append(f'<div class="card"><h2>По протоколам</h2><p class="sub">доля трафика {period}</p>'
               f'{stat_row([("Всего", size(sum(cur.values())))])}{share(cur)}</div>')
    out.append("</div>")

    out.append('<div class="grid g2 sec">')
    out.append(f'<div class="card"><div class="card-head"><div><h2>Больше всех</h2>'
               f'<p class="sub">трафик {top_title}</p></div>'
               f'<a class="btn sm ghost" href="/people">Все →</a></div>{bar_list(top_items, "трафика пока не было")}</div>')
    out.append(f'<div class="card"><div class="card-head"><div><h2>Скорость за сутки</h2>'
               f'<p class="sub">весь трафик через сервер</p></div>'
               f'<a class="btn sm ghost" href="/addresses">Подробнее →</a></div>{speed_block(c, 24, 150)}</div>')
    out.append("</div>")

    events = list(reversed(snap.get("events") or []))[:6]
    out.append(f'<div class="sec card"><div class="card-head"><div><h2>События</h2>'
               f'<p class="sub">сторож устройств и сторож здоровья</p></div>'
               f'<a class="btn sm ghost" href="/health#events">Все →</a></div>{feed(events)}</div>')
    out.append(f'<p class="muted small sec">Учёт трафика ведётся с {when(started)}.</p>')
    return "Обзор", "/", "".join(out)


def lives(seconds: float | None, zone: str | None) -> str:
    """Сколько живёт текущий адрес — выделено: по этому числу судят, давно ли не блокировали."""
    text = f"живёт {span(seconds)}" if seconds is not None else "срок неизвестен"
    return f'<span class="badge hl">{esc(text)}</span><span>{esc(zone or "")}</span>'


def speed_block(c: Ctx, hours: int, height: int = 170) -> str:
    """Скорость за период: три числа (пик, среднее, сейчас) и линия под ними."""
    pts = c.stats.speed_series(hours)
    if len(pts) < 2 or not any(v for _, v in pts):
        return '<div class="empty">трафика за этот период не было</div>'
    values = [v for _, v in pts]
    long = hours > 48
    return (stat_row([("Пик", mbps(max(values))), ("В среднем", mbps(sum(values) / len(values))),
                      ("Сейчас", mbps(values[-1]))])
            + line_chart(pts, fmt=mbps, height=height, label="Скорость", x_fmt=day if long else clock,
                         tip_fmt=(lambda t: f"{day(t)} {clock(t)}") if long else clock))


def online_block(c: Ctx, hours: int, height: int = 170) -> str:
    """Сколько подключено одновременно: ключи и AmneziaWG вместе."""
    pts = c.stats.online_series(hours)
    if len(pts) < 2:
        return '<div class="empty">данных пока мало — график появится через час-другой</div>'
    values = [v for _, v in pts]
    long = hours > 48
    return (stat_row([("Пик", plain(max(values))), ("В среднем", f"{sum(values) / len(values):.1f}".replace(".", ",")),
                      ("Сейчас", plain(values[-1]))])
            + line_chart(pts, fmt=plain, height=height, label="Подключено", whole=True, x_fmt=day if long else clock,
                         tip_fmt=(lambda t: f"{day(t)} {clock(t)}") if long else clock))


# Виды событий для фильтра: (подпись, какие kind сюда входят).
EVENT_GROUPS = {"fail": ("Сбои и перезапуски", ("down", "restarted", "recovered")),
                "tight": ("Нехватка ресурсов", ("tight", "oom")),
                "dev": ("Устройства", ("blocked", "shared", "unblocked")),
                "clean": ("Уборка диска", ("cleaned",))}


def stored_events(c: Ctx) -> list[dict]:
    """События из базы бота (копятся полгода); пока база пуста — из последнего снимка."""
    rows = c.stats.events(int(c.now) - 180 * 86400)
    return rows or list(reversed(c.snap.get("events") or []))


def event_filter(events: list[dict], kind: str, on_day: str) -> list[dict]:
    kinds = EVENT_GROUPS[kind][1] if kind in EVENT_GROUPS else None
    return [e for e in events if (kinds is None or e.get("kind") in kinds)
            and (not on_day or day(e.get("t") or 0) == on_day)]


def event_buckets(events: list[dict], now: float) -> list[dict]:
    """События (от новых к старым) по раскрывающимся группам: последний день —
    отдельно и раскрыт; дальше по дням в пределах недели, по неделям в пределах
    пяти недель и по месяцам — чем старше, тем крупнее группа."""
    if not events:
        return []
    def day_no(ts: float) -> int:
        return int((ts + MSK) // 86400)
    today, newest = day_no(now), day_no(events[0].get("t") or 0)
    this_week = blocks.group_key(now, "week")[0]
    # Границы без перекрытий: дни — только текущей недели (и последний день с
    # событиями), недели — в текущем и прошлом месяце, всё более раннее — месяцами.
    months_back = {blocks.group_key(now, "month")[0], blocks.group_key(month_start(now, 1), "month")[0]}
    out: list[dict] = []
    index: dict[tuple, dict] = {}
    for e in events:
        ts = e.get("t") or 0
        d = day_no(ts)
        wk, week_title = blocks.group_key(ts, "week")
        mk, month_title = blocks.group_key(ts, "month")
        if d == newest or wk == this_week:
            name = ("Сегодня" if d == today else "Вчера" if d == today - 1
                    else blocks.WEEKDAYS[time.gmtime(ts + MSK).tm_wday].capitalize())
            key, title, kind = ("day", d), f"{name}, {day(ts)}", "day"
        elif mk in months_back:
            key, title, kind = ("week", wk), week_title, "week"
        else:
            key, title, kind = ("month", mk), month_title, "month"
        if key not in index:
            index[key] = {"title": title, "kind": kind, "events": [], "open": not out}
            out.append(index[key])
        index[key]["events"].append(e)
    return out


def events_block(c: Ctx, events: list[dict]) -> str:
    """Лента событий: фильтр по виду и раскрывающиеся группы по времени."""
    kind = c.q.get("ev", "") if c.q.get("ev", "") in EVENT_GROUPS else ""
    chips = [("", "Все", len(events))] + [(k, title, len(event_filter(events, k, "")))
                                           for k, (title, _) in EVENT_GROUPS.items()]
    bar = '<div class="chips">' + "".join(
        f'<a href="{link("/health", ev=k)}#events" class="{"on" if k == kind else ""}">{esc(t)}<span>{n}</span></a>'
        for k, t, n in chips if n or not k) + "</div>"
    shown = event_filter(events, kind, "")
    if not shown:
        return bar + '<div class="empty">таких событий нет</div>'
    groups = []
    for g in event_buckets(shown, c.now):
        parts = [f"{title.split()[0].lower()} {n}" for k, (title, kinds) in EVENT_GROUPS.items()
                 for n in [sum(1 for e in g["events"] if e.get("kind") in kinds)] if n]
        groups.append(f'<details class="grp flat"{" open" if g["open"] else ""}><summary><b>{esc(g["title"])}</b>'
                      f'<span class="muted">{len(g["events"])} · {esc(", ".join(parts))}</span></summary>'
                      f'{feed(g["events"], by_day=g["kind"] != "day", time_only=True)}</details>')
    return bar + "".join(groups)


def feed(events: list[dict], by_day: bool = False, time_only: bool = False) -> str:
    if not events:
        return '<div class="empty">событий пока нет</div>'
    rows = []
    last_day = ""
    for e in events:
        if by_day and day(e.get("t") or 0) != last_day:
            last_day = day(e.get("t") or 0)
            rows.append(f'<div class="day-head">{last_day}</div>')
        kind = e.get("kind", "")
        if e.get("text"):
            text = esc(e["text"])
        else:
            text = f"Ключ <b>{esc(e.get('user'))}</b>: " + {
                "blocked": f"работал на двух устройствах — лишнее ({esc(', '.join(e.get('others') or []))}) "
                           f"отрезано на {e.get('minutes', 30)} мин",
                "shared": "работает на нескольких устройствах",
                "unblocked": "блокировка снята"}.get(kind, esc(kind))
        tone, ic = {"restarted": ("ok", "refresh"), "recovered": ("ok", "check"), "down": ("bad", "alert"),
                    "tight": ("warn", "alert"), "oom": ("warn", "alert"), "blocked": ("warn", "shield"),
                    "shared": ("warn", "shield"), "unblocked": ("ok", "unlock")}.get(kind, ("", "pulse"))
        rows.append(f'<div class="ev"><span class="ic {tone}">{icon(ic)}</span><p>{text}'
                    f'<br><span class="muted small">{esc(e.get("source", ""))}</span></p>'
                    f'<time>{clock(e.get("t") or 0) if by_day or time_only else when(e.get("t"))}</time></div>')
    return '<div class="feed">' + "".join(rows) + "</div>"


# --- Люди ---------------------------------------------------------------------

def people_page(c: Ctx) -> tuple[str, str, str]:
    f = c.q.get("f", "all")
    query = c.q.get("q", "").strip().lower()
    ppl = people(c)
    counts = {"all": len(ppl), "online": sum(p["live"] for p in ppl),
              "key": sum(p["kind"] == "key" for p in ppl), "awg": sum(p["kind"] == "awg" for p in ppl)}
    shown = [p for p in ppl if (f == "all" or (f == "online" and p["live"]) or p["kind"] == f)
             and (not query or query in p["name"].lower())]
    order = state_get(c.state, "people_order", [])
    if c.q.get("edit") == "1":
        return people_order_page(c, ppl, order)
    sort = c.q.get("s") or ("own" if order and state_get(c.state, "people_sort", "") == "custom" else "act")
    if sort == "own" and order:
        shown = in_own_order(shown, order)
    else:
        sort = "act"
        shown.sort(key=lambda p: (not p["live"], -p["month"], -(p["seen"] or 0)))
    top = max([p["month"] for p in shown] + [1])

    rows = ['<div class="row headrow"><span>Кто</span><span class="hide-m">Протокол</span>'
            '<span class="hide-m">Последний раз</span><span class="r">30 дней</span><span></span></div>']
    for p in shown:
        status = ('<span class="dot on"></span> онлайн' + (f" · {p['nets']} сети" if p["nets"] > 1 else "")
                  if p["live"] else f'<span class="dot"></span> {ago(p["seen"], c.now)}')
        extra = (" " + badge("отрезано лишнее", "warn") if p["blocked"] else "") + \
                (" " + badge("выключен") if not p["enabled"] else "") + \
                (" " + badge(f"{p['devices']} устр.") if p.get("devices", 0) >= 2 else "") + \
                (" " + badge(f"отказов {p['denied']}", "warn") if p.get("denied") else "")
        sub = ("ключ · " + " + ".join(PROTO_NAME[x] for x in p["protos"]) if p["kind"] == "key"
               else "AmneziaWG · " + ("роутер/файл" if p.get("server") == "awg31" else "приложение Amnezia"))
        plain = ("онлайн" if p["live"] else ago(p["seen"], c.now))
        rows.append(
            f'<a class="row" href="{p["href"]}"><div class="who">{avatar(p["name"], p["protos"][0])}<div>'
            f'<b>{esc(p["name"])}{extra}</b><span class="d-only">{esc(sub)}</span>'
            f'<span class="m-only"><i class="dot{" on" if p["live"] else ""}"></i> {esc(plain)} · '
            f'{"ключ" if p["kind"] == "key" else "AmneziaWG"}</span></div></div>'
            f'<div class="hide-m">{"".join(badge(PROTO_NAME[x], x) + " " for x in p["protos"])}</div>'
            f'<div class="hide-m small"><span class="inl">{status}</span></div>'
            f'<div class="r"><b class="num">{size(p["month"])}</b><div class="meter"><i style="width:'
            f'{p["month"] / top * 100:.1f}%"></i></div></div>'
            f'<span class="chev hide-m">›</span></a>')
    if len(rows) == 1:
        rows.append('<div class="empty">никого не нашлось</div>')

    s_arg = sort if c.q.get("s") else ""
    filters = seg([(k, link("/people", f=k, q=c.q.get("q", ""), s=s_arg), f"{label} {counts[k]}") for k, label in
                   (("all", "Все"), ("online", "Онлайн"), ("key", "Ключи"), ("awg", "AmneziaWG"))], f)
    sorting = seg([("act", link("/people", f=f, q=c.q.get("q", ""), s="act"), "По активности"),
                   ("own", link("/people", f=f, q=c.q.get("q", ""), s="own") if order else "/people?edit=1",
                    "Свой порядок")], sort)
    search = (f'<form class="search" method="get" action="/people"><input type="hidden" name="f" value="{esc(f)}">'
              f'<input type="hidden" name="s" value="{esc(s_arg)}">'
              f'<input name="q" value="{esc(c.q.get("q", ""))}" placeholder="Поиск по имени" type="search"></form>')
    out = [c.note, head("Люди", f"{counts['all']} всего · онлайн {counts['online']}",
                        f'<a class="btn" href="/people?edit=1">{icon("route")}Порядок</a>'
                        f'<a class="btn" href="/devices">{icon("shield")}Устройства</a>'
                        f'<a class="btn primary" href="/people/new">{icon("plus")}Выдать ключ</a>'),
           f'<div class="toolbar">{filters}{sorting}{search}</div>', '<div class="list">', "".join(rows), "</div>"]
    return "Люди", "/people", "".join(out)


def state_get(st, key: str, default):
    """Поле состояния бота; у старого state.json новых полей может не быть."""
    try:
        return st[key]
    except KeyError:
        return default


def person_id(p: dict) -> str:
    return f"key:{p['name']}" if p["kind"] == "key" else f"awg:{p.get('server')}:{p['name']}"


def in_own_order(ppl: list[dict], order: list[str]) -> list[dict]:
    """Свой порядок владельца. Кого в нём нет (выдали позже) — в конце, по активности."""
    rank = {pid: i for i, pid in enumerate(order)}
    return sorted(ppl, key=lambda p: (rank.get(person_id(p), len(rank)), not p["live"], -p["month"]))


def people_order_page(c: Ctx, ppl: list[dict], order: list[str]) -> tuple[str, str, str]:
    """Правка своего порядка: у каждого человека номер, сохранение одной кнопкой."""
    ppl = in_own_order(ppl, order) if order else sorted(ppl, key=lambda p: (not p["live"], -p["month"]))
    rows = []
    for i, p in enumerate(ppl):
        sub = "ключ" if p["kind"] == "key" else "AmneziaWG"
        rows.append(f'<div class="row ord"><button type="button" class="grip" aria-label="Перетащить: '
                    f'{esc(p["name"])}. Стрелки вверх и вниз — передвинуть">{icon("grip")}</button>'
                    f'<input type="hidden" name="id_{i}" value="{esc(person_id(p))}">'
                    f'<div class="who">{avatar(p["name"], p["protos"][0])}<div><b>{esc(p["name"])}</b>'
                    f'<span>{sub} · {size(p["month"])} за 30 дней</span></div></div>'
                    f'<div class="r"><input class="pos" type="number" name="pos_{i}" value="{i + 1}" min="1" '
                    f'max="999" inputmode="numeric" aria-label="Место в списке: {esc(p["name"])}"></div></div>')
    own = state_get(c.state, "people_sort", "") == "custom"
    default = (button("people.sort", "Открывать по активности", c.csrf, {"mode": "act"}, "btn sm") if own else
               button("people.sort", "Открывать в своём порядке", c.csrf, {"mode": "own"}, "btn sm") if order else "")
    out = [c.note, head("Порядок людей", "Расставьте людей так, как вам удобно",
                        '<button class="btn primary" form="order-form">Сохранить порядок</button>',
                        back=("/people", "Люди")),
           f'<form method="post" action="/do" id="order-form"><input type="hidden" name="csrf" value="{esc(c.csrf)}">'
           f'<input type="hidden" name="action" value="people.order">'
           f'<p class="muted small only-js">Перетащите строку за значок слева — мышью или пальцем. С клавиатуры: '
           f'выберите значок и нажимайте стрелки вверх и вниз. Номера справа пересчитаются сами. '
           f'Новые люди появляются в конце.</p>'
           f'<p class="muted small no-js">Поставьте каждому номер: чтобы поднять человека, дайте номер меньше. '
           f'При одинаковых номерах сохранится нынешний порядок. Новые люди появляются в конце.</p>'
           f'<p class="flash warn" id="order-note" hidden>Порядок изменён — нажмите «Сохранить порядок».</p>'
           f'<div class="list" id="order">{"".join(rows)}</div>'
           f'<div class="actions" style="margin-top:14px"><button class="btn primary">Сохранить порядок</button>'
           f'<a class="btn" href="/people">Отмена</a></div></form>',
           f'<div class="actions" style="margin-top:10px">{default}</div>' if default else "",
           f"<script>{ORDER_JS}</script>"]
    return "Порядок людей", "/people", "".join(out)


def person_page(c: Ctx) -> tuple[str, str, str]:
    kind, name, server = c.q.get("k", "key"), c.q.get("n", ""), c.q.get("s", "")
    p = next((x for x in people(c) if x["kind"] == kind and x["name"] == name
              and (kind != "awg" or x.get("server") == server)), None)
    if not p:
        gone = "Ключа больше нет — он удалён." if kind == "key" else "Такого клиента нет — конфиг отозван или удалён."
        return "Не найдено", "/people", c.note + head(name or "Не найдено", gone, back=("/people", "Люди"))

    protos = ["vless", "hy2"] if kind == "key" else ["awg"]
    who = [(pr, name) for pr in protos]
    totals = c.stats.client_total(who)
    status = ('<span class="dot on"></span> онлайн' if p["live"] else f'<span class="dot"></span> {ago(p["seen"], c.now)}')
    actions, cards = [], []

    if kind == "key":
        k = c.ops.key(name) or {}
        uuid = k.get("uuid", "")
        binding = (c.ops.bindings().get(uuid) or {}) if uuid else {}
        limit = binding.get("limit", "1 (по умолчанию)")
        devices = binding.get("devices") or []
        nets = ((c.snap.get("guard") or {}).get("online") or {}).get(name) or {}
        blocks = [b for b in (c.snap.get("guard") or {}).get("blocks") or [] if b.get("user") == name]
        actions.append(button("key.resend", "В Telegram", c.csrf, {"name": name}, "btn", "send"))
        sub, vlink = c.ops.sub_url(uuid), c.ops.vless_link(name) if uuid else ""
        cards.append(
            f'<div class="card"><h2>Ссылки</h2><p class="sub">отдайте человеку подписку — остальное приложение сделает само</p>'
            f'<p class="small muted" style="margin:0 0 6px">Подписка (sing-box, Hiddify)</p>'
            f'<div class="copy"><code>{esc(sub or "SUB_BASE_URL не задан")}</code></div>'
            f'<p class="small muted" style="margin:14px 0 6px">Ссылка vless:// — весь трафик через VPN, для любого приложения</p>'
            f'<div class="copy"><code>{esc(vlink or "—")}</code></div></div>')
        # Та же карточка, что в разделе «Устройства»: одни и те же действия везде.
        entry = next((l for l in device_links(c) if l["name"] == name), None)
        if entry:
            cards.append(link_card(c, entry, STUCK_TEXT if entry["stuck"] else "", title="Устройства"))
        cards.append(
            f'<div class="card danger-zone"><h2>Удалить ключ</h2><p class="sub">подписка и ссылка перестанут работать '
            f'сразу и на всех устройствах</p>{button("key.delete", "Удалить ключ", c.csrf, {"name": name}, "btn danger", "trash")}</div>')
    else:
        is_ours = server == "awg31"
        if is_ours:
            actions.append(f'<a class="btn" href="{link("/download/awg", n=name)}">{icon("download")}Скачать .conf</a>')
            actions.append(button("awg.send", "В Telegram", c.csrf, {"name": name}, "btn", "send"))
        cards.append(
            f'<div class="card"><h2>Подключение</h2><p class="sub">{"конфиг выпущен ботом (AmneziaWG 3.1)" if is_ours else "клиент приложения Amnezia — управляется в самом приложении Amnezia"}</p>'
            + kv([("Состояние", status), ("Где", esc(server)), ("Последнее рукопожатие", when(p["seen"]) if p["seen"] else "никогда")])
            + "</div>")
        if is_ours:
            cards.append(f'<div class="card danger-zone"><h2>Отозвать конфиг</h2><p class="sub">файл перестанет '
                         f'подключаться сразу</p>{button("awg.revoke", "Отозвать", c.csrf, {"name": name}, "btn danger", "trash")}</div>')

    sub_title = ("ключ · " + " + ".join(PROTO_NAME[x] for x in p["protos"]) if kind == "key"
                 else "AmneziaWG · " + server)
    out = [c.note, head(name, f"{esc(sub_title)}", "".join(actions), back=("/people", "Люди"))]
    out.append('<div class="grid g4">')
    out.append(kpi("Сейчас", status, f"последний раз {ago(p['seen'], c.now)}" if not p["live"] else ""))
    out.append(kpi("За сутки", size(p["day"])))
    everyone = sum(c.stats.by_proto(int(c.now) - 30 * 86400).values())
    part = f"{p['month'] / everyone * 100:.0f}% всего трафика через сервер" if everyone and p["month"] else ""
    out.append(kpi("За 30 дней", size(p["month"]), part))
    out.append(kpi("За всё время", size(p["all"]), f"↓ {size(totals['rx'])} · ↑ {size(totals['tx'])}"))
    out.append("</div>")
    out.append(f'<div class="card sec"><h2>Трафик по дням</h2><p class="sub">30 дней</p>'
               f'{legend(protos) if len(protos) > 1 else ""}'
               f'{stacked_bars(c.stats.daily(30, who, shift=MSK))}</div>')
    hours = c.stats.client_hours(who, 30, MSK)
    out.append(f'<div class="card sec"><h2>По часам суток</h2><p class="sub">когда идёт трафик · сумма за 30 дней, '
               f'время московское</p>'
               + bars([(f"{h:02d}", v, f"{h:02d}:00–{(h + 1) % 24:02d}:00") for h, v in enumerate(hours)],
                      fmt=axis, every=3, head_="Час") + "</div>")
    out.append('<div class="grid g2 sec">' + "".join(cards) + "</div>")
    return name, "/people", "".join(out)


def new_person(c: Ctx) -> tuple[str, str, str]:
    choices = "".join(
        f'<label class="choice"><input type="radio" name="kind" value="{k}" {"checked" if k == "sub" else ""}>'
        f'<div><b>{esc(t)}</b><span>{esc(d)}</span></div></label>' for k, (t, d) in ISSUE_KINDS.items())
    form = (f'<form method="post" action="/do" class="card" style="max-width:620px">'
            f'<input type="hidden" name="csrf" value="{esc(c.csrf)}"><input type="hidden" name="action" value="key.issue">'
            f'<div class="field"><label for="n">Имя</label><input type="text" id="n" name="name" required '
            f'pattern="[A-Za-z0-9_-]{{1,32}}" placeholder="например, oleg-iphone" autocomplete="off">'
            f'<span class="hint">Латиница, цифры, «-» и «_». Одно имя — на человека и устройство.</span></div>'
            f'<div class="field"><label>Что выдать</label><div class="choices">{choices}</div></div>'
            f'<label class="choice" style="margin-bottom:16px"><input type="checkbox" name="tg" value="1" checked>'
            f'<div><b>Прислать готовое сообщение в Telegram</b><span>Перешлёте его человеку целиком — там ссылка '
            f'и инструкция.</span></div></label>'
            f'<button class="btn primary">{icon("plus")}Выдать</button></form>')
    return "Новый ключ", "/people", c.note + head("Выдать ключ", "Ключ начнёт работать сразу, без перезапуска сервера.",
                                                  back=("/people", "Люди")) + form


# --- Устройства ---------------------------------------------------------------

APP_TITLES = {"sing-box": "sing-box", "hiddify": "Hiddify", "v2raytun": "v2RayTun", "v2rayng": "v2rayNG",
              "happ": "Happ", "mozilla": "браузер или превью ссылки", "неизвестное": "неизвестный клиент"}
# Платформу пишет зеркало подписок: исключать приложения из VPN умеет только Android.
PLATFORM_TITLES = {"android": "Android", "ios": "iPhone/iPad", "macos": "Mac", "windows": "Windows"}


def device_links(c: Ctx) -> list[dict]:
    """Ключи с их привязками: устройства, отказы, замены, живые сети."""
    from .admin_ops import is_weak
    bindings = c.ops.bindings()
    guard = c.snap.get("guard") or {}
    online, blocks = guard.get("online") or {}, guard.get("blocks") or []
    out = []
    for k in c.ops.keys():
        link = bindings.get(k["uuid"]) or {}
        devices = sorted(link.get("devices") or [], key=lambda d: d.get("first", 0))
        for d in devices:
            d["weak"] = is_weak(d)
        nets = online.get(k["name"]) or {}
        out.append({"name": k["name"], "uuid": k["uuid"], "devices": devices, "limit": link.get("limit"),
                    "denied": link.get("denied", 0), "last_denied": link.get("last_denied", 0),
                    "replaced": link.get("replaced", 0), "last_replaced": link.get("last_replaced"),
                    "nets": nets, "blocks": [b for b in blocks if b.get("user") == k["name"]],
                    # Место заняло не приложение, и приложение из-за этого получает отказ —
                    # ровно то, что было с farah-phone.
                    "stuck": bool(devices) and all(d["weak"] for d in devices) and link.get("denied", 0) > 0})
    return out


def device_row(c: Ctx, lk: dict, d: dict) -> str:
    app = APP_TITLES.get(d.get("ua"), d.get("ua") or "?")
    if d.get("platform"):
        app += f" · {PLATFORM_TITLES.get(d['platform'], d['platform'])}"
    how = "точно, по отпечатку" if d.get("kind") == "hwid" else "примерно, по приложению"
    warn = badge("не приложение", "warn") if d.get("weak") else ""
    return (f'<div class="ev"><span class="ic {"warn" if d.get("weak") else ""}">{icon("server")}</span>'
            f'<p><b>{esc(app)}</b> {warn}<br><span class="muted small">{esc(how)} · сетей за месяц '
            f'{len(d.get("nets") or {})} · обновлений сегодня {d.get("today", 0)} · всего {d.get("hits", 0)}<br>'
            f'появилось {when(d.get("first"))} · последний раз {ago(d.get("last"), c.now)}</span></p>'
            f'<time>{button("key.drop", "Убрать", c.csrf, {"name": lk["name"], "device": d.get("id")}, "btn sm")}</time></div>')


STUCK_TEXT = ("Ссылку открыли не в VPN-приложении (браузер или превью), и само приложение получает отказ. "
              "Нажмите «Убрать» у этого устройства — или подождите: приложение вытеснит его при следующем обновлении.")


def link_card(c: Ctx, lk: dict, why: str, title: str = "") -> str:
    limit = lk["limit"] or 1
    actions = [button("key.unbind", "Снять все привязки", c.csrf, {"name": lk["name"]}, "btn sm")]
    for n in (1, 2, 3):
        if n != limit:
            actions.append(button("key.limit", f"Разрешить {n}", c.csrf, {"name": lk["name"], "n": n}, "btn sm"))
    if lk["blocks"]:
        actions.insert(0, button("key.unblock", "Снять блокировку", c.csrf, {"name": lk["name"]}, "btn sm", "unlock"))
    facts = [f"разрешено {limit}", f"привязано {len(lk['devices'])}"]
    if lk["denied"]:
        facts.append(f"отказов {lk['denied']}, последний {ago(lk['last_denied'], c.now)}")
    if lk["replaced"]:
        lr = lk["last_replaced"] or {}
        facts.append(f"заменено «{APP_TITLES.get(lr.get('was'), lr.get('was'))}» → "
                     f"«{APP_TITLES.get(lr.get('now'), lr.get('now'))}»")
    if len(lk["nets"]) > 1:
        facts.append("сейчас из сетей: " + ", ".join(lk["nets"].values()))
    devices = "".join(device_row(c, lk, d) for d in lk["devices"]) or '<div class="empty">ссылку ещё не устанавливали</div>'
    blocks = "".join(flash("warn", f"Отрезано {esc(b.get('ip'))} до {when(b.get('until'))}") for b in lk["blocks"])
    heading = esc(title) if title else f'<a href="{link("/person", k="key", n=lk["name"])}">{esc(lk["name"])}</a>'
    return (f'<div class="card"><div class="card-head"><div><h2>{heading}</h2>'
            f'<p class="sub">{esc(" · ".join(facts))}</p></div></div>'
            f'{flash("warn", why) if why else ""}{blocks}<div class="feed">{devices}</div>'
            f'<div class="actions" style="margin-top:12px">{"".join(actions)}</div></div>')


def devices_page(c: Ctx) -> tuple[str, str, str]:
    links = device_links(c)
    stuck = [l for l in links if l["stuck"]]
    many = [l for l in links if len(l["devices"]) >= 2 and not l["stuck"]]
    denied = [l for l in links if l["denied"] and not l["stuck"] and len(l["devices"]) < 2]
    live = [l for l in links if (len(l["nets"]) > 1 or l["blocks"]) and l not in many and l not in denied and l not in stuck]

    out = [c.note, head("Устройства", "Сколько устройств стоит на каждой ссылке, кому отказали и почему",
                        back=("/people", "Люди"))]
    out.append('<div class="grid g4">')
    out.append(kpi("Ссылок на 2+ устройствах", str(sum(len(l["devices"]) >= 2 for l in links)), "", "people"))
    out.append(kpi("Отказы при установке", str(sum(l["denied"] for l in links)),
                   f"у {sum(bool(l['denied']) for l in links)} ключей", "shield"))
    out.append(kpi("Место занял не приложение", str(len(stuck)), "браузер или превью ссылки", "alert"))
    out.append(kpi("Сейчас из 2+ сетей", str(sum(len(l["nets"]) > 1 for l in links)),
                   f"отрезано: {sum(len(l['blocks']) for l in links)}", "globe"))
    out.append("</div>")

    out.append('<div class="card sec"><h2>Как это работает</h2><p class="sub" style="margin:0">'
               'Ссылка привязывается к первому устройству, которое её <b>установило</b>. Если по ней пришло второе, '
               'оно получает отказ, а здесь растёт счётчик «отказов». Браузер и превью в мессенджерах место не занимают; '
               'если всё-таки заняли (старые привязки), настоящее приложение теперь вытесняет их само при следующем '
               'обновлении подписки. Отдельно сторож следит за живыми подключениями: два устройства одновременно '
               'дольше полутора минут — лишнее отрезается на 30 минут.</p></div>')

    def section(title: str, items: list[dict], why: str, empty: str) -> None:
        body = "".join(link_card(c, l, why) for l in items) or f'<div class="empty card">{esc(empty)}</div>'
        out.append(f'<div class="sec"><h2>{esc(title)} <span class="count">{len(items)}</span></h2>'
                   f'<div class="grid g2">{body}</div></div>')

    section("Требует внимания: место занял не приложение", stuck, STUCK_TEXT, "таких нет")
    section("Два и более устройства", many, "", "ни одна ссылка не стоит больше чем на одном устройстве")
    section("Пытались поставить на второе устройство", denied,
            "Ссылку пробовали установить ещё где-то и получили отказ. Если это тот же человек с новым "
            "телефоном — снимите привязку; если второе устройство его — разрешите 2.", "отказов не было")
    if live:
        section("Сейчас из нескольких сетей", live, "", "")
    return "Устройства", "/devices", "".join(out)


# --- Адреса -------------------------------------------------------------------

def rotations_of(st) -> list[dict]:
    """Журнал смен адреса: бессрочный, если он есть; иначе — последние 50 из state."""
    fn = getattr(st, "rotations", None)
    return fn() if callable(fn) else list(st["history"] or [])


KIND_BADGE = {"blocked": ("заблокирован", "bad", "alert"), "manual": ("сменён вручную", "", "refresh"),
              "now": ("работает", "ok", "check")}


def kind_badge(kind: str) -> str:
    text, cls, ic = KIND_BADGE[kind]
    return f'<span class="badge {cls}">{icon(ic, "i xs")}{text}</span>'


def addresses(c: Ctx) -> tuple[str, str, str]:
    st, now = c.state, c.now
    rng = c.q.get("r", "30")
    days = {"30": 30, "90": 90, "all": 0}.get(rng, 30)
    by = "month" if c.q.get("g") == "month" else "week"
    hours = {"24": 24, "168": 168, "720": 720}.get(c.q.get("t", "24"), 24)
    keep = {"r": rng, "g": c.q.get("g", ""), "t": c.q.get("t", "")}

    started = c.stats.started()
    rows = blocks.enrich(blocks.periods(rotations_of(st), st["ipv4"], now), c.stats.address_stats(), started)
    since = now - days * 86400 if days else min([p["start"] or p["end"] or now for p in rows] + [now])
    shown = [p for p in rows if (p["end"] or now) >= since]
    blocked = [p for p in shown if p["kind"] == "blocked"]
    manual = [p for p in shown if p["kind"] == "manual"]
    lived = [p["lived"] for p in blocked if p["lived"]]
    traffic = sum(c.stats.by_proto(int(since)).values())
    covered = max(now - max(since, started), 1)
    mode = st["mode"] or c.bot.cfg.get("rotation.mode", "auto")
    period = "всё время" if not days else f"{days} дней"

    out = [c.note, head("Адреса", "Как часто меняется адрес сервера, сколько живёт и что через него прошло",
                        f'<a class="btn" href="#rotate">{icon("refresh")}Сменить адрес</a>')]
    out.append('<div class="toolbar">' + seg([("30", link("/addresses", **{**keep, "r": "30"}), "30 дней"),
                                               ("90", link("/addresses", **{**keep, "r": "90"}), "90 дней"),
                                               ("all", link("/addresses", **{**keep, "r": "all"}), "Всё время")], rng)
               + "</div>")
    out.append('<div class="grid g4">')
    cur = rows[0] if rows else None
    out.append(kpi("Текущий адрес", f"<span style='font-size:19px'>{esc(st['ipv4'] or '—')}</span>",
                   lives(cur["lived"] if cur else None, st["zone"]), "globe"))
    out.append(kpi(f"Блокировок за {period}", str(len(blocked)),
                   f"ещё {len(manual)} смен вручную · автоматика {'на паузе' if st['paused'] else 'работает'}", "alert"))
    out.append(kpi("Адрес живёт до блокировки", span(sum(lived) / len(lived)) if lived else "—",
                   (f"в среднем · от {span(min(lived))} до {span(max(lived))}" if lived else "блокировок не было"),
                   "pulse"))
    out.append(kpi(f"Трафик за {period}", size(traffic),
                   f"в среднем {mbps(traffic * 8 / covered / 1e6)}" if traffic else "учёта ещё не было", "pulse"))
    out.append("</div>")

    # Два отдельных блока: лента адресов и трафик по дням (с долями протоколов рядом).
    n_days = max(1, int((now - since) // 86400) + 1) if days == 0 else days
    n_days = min(n_days, 120)
    daily = c.stats.daily(n_days, shift=MSK)
    t0, t1 = daily[0][0], daily[-1][0] + 86400
    strip = []
    for p in reversed(shown):
        tip = [("начал работать", f"{day(p['start'])} {clock(p['start'])}" if p["start"] else "раньше начала журнала", ""),
               ("закончил", f"{day(p['end'])} {clock(p['end'])}" if p["end"] else "работает сейчас", ""),
               ("прожил", span(p["lived"]) if p["lived"] else "—", "")]
        if p.get("traffic") is not None:
            tip.append(("трафик", size(p["traffic"]), ""))
            tip += [(PROTO_NAME[k], size(p["by_proto"][k]), PROTO_COLOR[k]) for k in PROTO_ORDER if p["by_proto"].get(k)]
        else:
            tip.append(("трафик", "учёта ещё не было", ""))
        if p.get("speed"):
            tip.append(("средняя скорость", mbps(p["speed"]), ""))
        if p.get("peak_speed"):
            tip.append(("пик часа", mbps(p["peak_speed"]), ""))
        if p.get("clients"):
            tip.append(("людей", f"{p['clients']}" + (f", разом до {p['peak_online']}" if p.get("peak_online") else ""), ""))
        strip.append({"ip": p["ip"], "start": p["start"] or t0, "end": p["end"], "kind": p["kind"], "tip": tip})
    ended = [p for p in shown if p["kind"] != "now" and p["lived"]]
    facts = [("Адресов за период", str(len(shown)))]
    if ended:
        longest_one = max(ended, key=lambda p: p["lived"])
        facts.append(("Дольше всех прожил", f'{esc(longest_one["ip"])} · {span(longest_one["lived"])}'))
    if blocked and lived:
        fastest = min((p for p in blocked if p["lived"]), key=lambda p: p["lived"])
        facts.append(("Быстрее всех заблокирован", f'{esc(fastest["ip"])} · {span(fastest["lived"])}'))
    out.append(f'<div class="card sec"><h2>Адреса во времени</h2><p class="sub">каждый отрезок — один адрес · '
               f'наведите или нажмите на отрезок, чтобы увидеть всё про адрес</p>{stat_row(facts)}'
               f'{timeline(strip, t0, min(t1, max(now, t0 + 1)), t1)}</div>')
    out.append('<div class="grid g21 sec">')
    out.append(f'<div class="card"><h2>Трафик по дням</h2><p class="sub">по протоколам · время московское</p>'
               f'{legend()}{stacked_bars(daily)}</div>')
    out.append(f'<div class="card"><h2>По протоколам</h2><p class="sub">доля трафика за {period}</p>'
               f'{stat_row([("Всего", size(traffic))])}{share(c.stats.by_proto(int(since)))}</div>')
    out.append("</div>")

    t_seg = seg([("24", link("/addresses", **{**keep, "t": "24"}) + "#load", "Сутки"),
                 ("168", link("/addresses", **{**keep, "t": "168"}) + "#load", "7 дней"),
                 ("720", link("/addresses", **{**keep, "t": "720"}) + "#load", "30 дней")], str(hours))
    out.append(f'<div class="sec" id="load"><div class="toolbar"><h2 class="h2">Нагрузка на сервер</h2>{t_seg}</div>'
               f'<div class="grid g2">'
               f'<div class="card"><h2>Скорость</h2><p class="sub">весь трафик через сервер</p>'
               f'{speed_block(c, hours)}</div>'
               f'<div class="card"><h2>Подключения</h2><p class="sub">сколько устройств подключено одновременно</p>'
               f'{online_block(c, hours)}</div></div></div>')

    # История: по неделям или месяцам, у каждой группы — итог.
    g_seg = seg([("week", link("/addresses", **{**keep, "g": ""}) + "#history", "По неделям"),
                 ("month", link("/addresses", **{**keep, "g": "month"}) + "#history", "По месяцам")], by)
    longest = max([p["lived"] or 0 for p in shown] + [1])
    hist = []
    # Раскрыта только свежая группа: остальное — одной строкой с итогами, по нажатию.
    for i, g in enumerate(blocks.groups(shown, by, now)):
        total = f" · трафик {size(g['traffic'])}" if g["traffic"] else ""
        avg = f" · жил в среднем {span(g['avg_lived'])}" if g["avg_lived"] else ""
        hist.append(f'<details class="grp"{" open" if i == 0 else ""}><summary><b>{esc(g["title"])}</b>'
                    f'<span class="muted">адресов {len(g["rows"])} · блокировок {g["blocked"]}{total}{avg}</span>'
                    f'</summary><div class="list">' + "".join(address_row(c, p, longest) for p in g["rows"])
                    + "</div></details>")
    out.append(f'<div class="sec" id="history"><div class="toolbar"><h2 class="h2">История адресов</h2>{g_seg}</div>'
               f'{"".join(hist) or "<div class=empty>смен адреса ещё не было</div>"}'
               f'<p class="muted small" style="margin-top:10px">Трафик по адресам считается с {when(started)}; '
               f'подробности блокировок записываются с декабря 2026.</p></div>')

    out.append(f'<div class="sec"><h2 class="h2">Что общего у блокировок</h2>{block_insights(blocks.insights(shown))}</div>')

    zones = c.ops.zones()
    zone_opts = "".join(f'<option value="{esc(z["id"])}" {"selected" if z["id"] == st["zone"] else ""}>'
                        f'{esc(z["id"])} — {esc(z.get("description", ""))}</option>' for z in zones)
    # Бот на medbot работает на Python 3.10: внутри {…} f-строки нельзя ни
    # обратный слэш, ни ту же кавычку, поэтому запасной вариант — заранее.
    zone_opts = zone_opts or '<option value="">—</option>'
    rotate = (f'<div class="card"><h2>Сменить адрес сейчас</h2><p class="sub">VPN будет недоступен несколько минут, '
              f'DNS обновится сам</p><form method="post" action="/do"><input type="hidden" name="csrf" value="{esc(c.csrf)}">'
              f'<input type="hidden" name="action" value="rotate"><div class="choices" style="margin-bottom:12px">'
              + "".join(f'<label class="choice"><input type="radio" name="mode" value="{m}" {"checked" if m == modes.CLONE else ""}>'
                        f'<div><b>{esc(modes.MODE_TITLES[m].capitalize())}</b></div></label>' for m in modes.ALL_MODES)
              + f'</div><div class="field"><label>Локация для переезда</label><select name="zone">{zone_opts}'
              f'</select><span class="hint">Нужна только для «переезда в другую локацию»</span></div>'
              f'<button class="btn primary">{icon("refresh")}Сменить адрес</button></form></div>')
    auto = (f'<div class="card"><h2>Автоматика</h2><p class="sub">меняет адрес сама, когда его блокируют</p>'
            + kv([("Состояние", badge("на паузе", "warn") if st["paused"] else badge("работает", "ok")),
                  ("Проверка каждые", f"{c.bot.cfg.get('detector.interval_sec')} с"),
                  ("Порог", f"{c.bot.cfg.get('detector.fail_threshold')} неудач подряд"),
                  ("Не чаще", f"{c.bot.cfg.get('rotation.max_per_day')} раз в сутки")])
            + f'<form method="post" action="/do" style="margin-top:14px"><input type="hidden" name="csrf" value="{esc(c.csrf)}">'
            f'<input type="hidden" name="action" value="auto.mode"><div class="field"><label>Режим</label><select name="mode">'
            + "".join(f'<option value="{m}" {"selected" if m == mode else ""}>{esc(t)}</option>' for m, t in
                      [("auto", "auto — выбирать самому")] + [(m, modes.MODE_TITLES[m]) for m in modes.ALL_MODES])
            + f'</select></div><div class="actions"><button class="btn">Сохранить режим</button>'
            f'</div></form><div class="actions" style="margin-top:8px">'
            + (button("auto.pause", "Включить автоматику", c.csrf, {"on": 0}, "btn primary", "play") if st["paused"]
               else button("auto.pause", "Поставить на паузу", c.csrf, {"on": 1}, "btn", "pause"))
            + "</div></div>")
    out.append(f'<div class="sec" id="rotate"><h2 class="h2">Управление</h2>'
               f'<div class="grid g2">{rotate}{auto}</div></div>')
    return "Адреса", "/addresses", "".join(out)


def address_row(c: Ctx, p: dict, longest: float) -> str:
    """Строка истории: адрес, срок, трафик, скорость, люди, чем кончился."""
    lived = p["lived"] or 0
    traffic = size(p["traffic"]) if p.get("traffic") is not None else "учёта не было"
    speed = (f'{mbps(p["speed"])}<br><span class="muted small">пик часа {mbps(p["peak_speed"])}</span>'
             if p.get("speed") else '<span class="muted">—</span>')
    ppl = (f'{p["clients"]} чел.' + (f'<br><span class="muted small">разом до {p["peak_online"]}</span>'
                                    if p.get("peak_online") else "")) if p.get("clients") else '<span class="muted">—</span>'
    def short(ts: float) -> str:
        return f"{day(ts)} {clock(ts)}"
    dates = f'{short(p["start"]) if p["start"] else "?"} → {short(p["end"]) if p["end"] else "сейчас"}'
    more = block_details(p)
    return (f'<div class="row r6"><div class="who"><div><b class="mono">{esc(p["ip"])}</b>'
            f'<span>{esc(p.get("zone") or "—")} · {esc(dates)}</span>'
            f'<span class="m-only">{esc(traffic)}{" · " + mbps(p["speed"]) if p.get("speed") else ""}</span></div></div>'
            f'<div><b class="num">{span(p["lived"]) if p["lived"] else "—"}</b>'
            f'<div class="meter {p["kind"]}"><i style="width:{max(lived / longest * 100, 1):.1f}%"></i></div></div>'
            f'<div class="hide-m r"><b class="num">{esc(traffic)}</b></div>'
            f'<div class="hide-m r small">{speed}</div><div class="hide-m r small">{ppl}</div>'
            f'<div class="r hide-m">{kind_badge(p["kind"])}</div>'
            f'<div class="m-only-b">{kind_badge(p["kind"])}</div>{more}</div>')


def block_details(p: dict) -> str:
    """Что записано в момент блокировки: показания проб и портрет адреса."""
    e = p.get("entry") or {}
    probe, was = e.get("probe") or {}, e.get("was") or {}
    if p["kind"] != "blocked" or not (probe or was):
        return ""
    rows = [("Когда", f'{when(p["end"])} · {blocks.WEEKDAYS[time.gmtime(p["end"] + MSK).tm_wday]}')]
    if probe.get("text"):
        rows.append(("Что показали проверки", esc(probe["text"])))
    if probe.get("noticed_after") is not None:
        rows.append(("От первого сбоя до смены адреса", span(probe["noticed_after"]) + f' · {probe.get("streak", "?")} проверок подряд'))
    if was.get("last_day") is not None:
        rows.append(("Трафик за последние сутки", size(was["last_day"])))
    if was.get("by_proto"):
        rows.append(("По протоколам", " · ".join(f"{PROTO_NAME.get(k, k)} {size(v)}" for k, v in was["by_proto"].items())))
    if was.get("top"):
        rows.append(("Больше всех через этот адрес", ", ".join(f"{esc(n)} ({size(v)})" for n, _pr, v in was["top"][:5])))
    if was.get("peak_online") is not None:
        rows.append(("Подключений", f'до {was["peak_online"]} разом, в среднем {was.get("avg_online", "?")}'))
    return f'<details class="more"><summary>Что было при блокировке</summary>{kv(rows)}</details>'


def block_insights(info: dict) -> str:
    """Сводка по блокировкам: счёт по времени суток, дням недели и подсетям."""
    if not info.get("count"):
        return '<div class="card"><div class="empty">за этот период адрес не блокировали</div></div>'

    def meters(title: str, items: list[tuple[str, int, str]]) -> str:
        top = max([n for _, n, _ in items] + [1])
        body = "".join(
            f'<div class="bl"><span>{esc(name)}</span><b class="num">{esc(text)}</b>'
            f'<div class="meter"><i style="width:{n / top * 100:.1f}%"></i></div></div>' for name, n, text in items)
        return f'<div class="card"><h2>{esc(title)}</h2><div class="bars-list" style="margin-top:12px">{body}</div></div>'

    lived = info.get("lived") or {}
    facts = [("Блокировок", str(info["count"]))]
    if lived:
        facts += [("Адрес жил", f'от {span(lived["min"])} до {span(lived["max"])}'), ("Обычно (медиана)", span(lived["median"]))]
    if info.get("traffic_median"):
        facts.append(("Трафик до блокировки (медиана)", size(info["traffic_median"])))
    if info.get("per_day_median"):
        facts.append(("Трафик в сутки (медиана)", size(info["per_day_median"])))
    if info.get("noticed_median") is not None:
        facts.append(("От сбоя до смены адреса", span(info["noticed_median"])))
    facts.append(("С подробностями", f'{info["with_details"]} из {info["count"]}'))
    note = ('<p class="muted small" style="margin:12px 0 0">Блокировок мало, поэтому это счёт, а не закономерность: '
            'пара совпадений ещё ничего не доказывает. Чем дольше копится журнал, тем надёжнее картина.</p>')
    return ('<div class="grid g2">'
            + f'<div class="card"><h2>В цифрах</h2><div style="margin-top:12px">{kv(facts)}</div>{note}</div>'
            + meters("По подсетям", [(net, n, f"{n} · жил {span(avg)}") for net, n, avg in info["nets"][:6]])
            + meters("По времени суток (МСК)", [(t, n, str(n)) for t, n in info["dayparts"]])
            + meters("По дням недели", [(t, n, str(n)) for t, n in info["weekdays"]])
            + "</div>")


# --- Сервер -------------------------------------------------------------------

def server_page(c: Ctx) -> tuple[str, str, str]:
    info = c.ops.server_info(fresh=c.q.get("fresh") == "1")
    st = c.state
    out = [c.note, head("Сервер", "VPN-сервер в UpCloud: питание, контейнеры, резервные копии и образы",
                        f'<a class="btn" href="/server?fresh=1">{icon("refresh")}Обновить</a>')]
    if st["pending"]:
        out.append(flash("bad", "Смена адреса не завершилась. Если она точно не идёт — снимите отметку. "
                         + button("unstick", "Снять отметку", c.csrf, cls="btn sm")))
    if info.get("error"):
        out.append(flash("bad", "Сервер не читается из UpCloud: " + esc(info["error"])))
        info = {}
    running = info.get("state") == "started"
    power = (button("server.stop", "Остановить", c.csrf, cls="btn", ic="pause") if running
             else button("server.start", "Запустить", c.csrf, cls="btn primary", ic="play"))
    out.append('<div class="grid g2">')
    out.append(f'<div class="card"><div class="card-head"><div><h2>{esc(info.get("hostname") or "сервер")}</h2>'
               f'<p class="sub">{esc(info.get("zone", ""))} · {esc(info.get("plan", ""))}</p></div>'
               f'{badge("работает", "ok") if running else badge(info.get("state") or "неизвестно", "bad")}</div>'
               + kv([("Адрес IPv4", esc(info.get("ipv4") or st["ipv4"])), ("Диск",
                     f'{esc(info.get("storage_size", "?"))} ГБ · {esc(info.get("storage_tier") or "standard")}'),
                     ("Образов сервера", str(len(st["templates"]))), ("Резервных копий", str(len(st["backups"])))])
               + f'<div class="actions" style="margin-top:16px">{power}'
               + button("server.reboot", "Перезагрузить", c.csrf, cls="btn", ic="power")
               + button("probe", "Проверить снаружи", c.csrf, cls="btn", ic="pulse") + "</div></div>")
    out.append(f'<div class="card"><h2>Контейнеры и протоколы</h2><p class="sub">3x-ui (VLESS), AmneziaWG, DNS — по SSH</p>'
               '<div class="actions">'
               + button("server.containers", "Показать состояние", c.csrf, cls="btn")
               + button("server.protocols", "Проверить протоколы", c.csrf, cls="btn")
               + button("server.docker-up", "Поднять остановленные", c.csrf, cls="btn")
               + button("server.docker-restart", "Перезапустить все", c.csrf, cls="btn danger", ic="refresh")
               + '</div><p class="sub" style="margin-top:14px">Сломанные контейнеры сторож здоровья поднимает сам '
               'раз в минуту — руками это нужно редко.</p></div>')
    out.append("</div>")

    backups = sorted(st["backups"], key=lambda b: -b.get("created", 0))
    templates = sorted(st["templates"], key=lambda t: -t.get("created", 0))
    b_rows = "".join(
        f'<div class="ev"><span class="ic">{icon("disk")}</span><p>Копия {esc(b["uuid"][:8])}…'
        f'<br><span class="muted small">{esc(b.get("zone"))} · {esc(b.get("size", "?"))} ГБ</span></p>'
        f'<time>{when(b.get("created"))}<br>{button("server.restore", "Восстановить", c.csrf, {"arg": b["uuid"]}, "btn sm")}</time></div>'
        for b in backups) or '<div class="empty">резервных копий нет</div>'
    t_rows = "".join(
        f'<div class="ev"><span class="ic">{icon("disk")}</span><p>Образ {esc(t["uuid"][:8])}…'
        f'<br><span class="muted small">{esc(t.get("zone"))}</span></p>'
        f'<time>{when(t.get("created"))}<br>{button("server.create", "Поднять сервер", c.csrf, {"arg": t["uuid"]}, "btn sm")}</time></div>'
        for t in templates) or '<div class="empty">образов нет</div>'
    out.append('<div class="grid g2 sec">')
    out.append(f'<div class="card"><div class="card-head"><div><h2>Резервные копии</h2><p class="sub">снимок диска, чтобы вернуть сервер к прежнему состоянию · '
               f'в UpCloud это Backup, оплачивается как хранилище</p></div>'
               f'{button("server.backup-now", "Сделать", c.csrf, cls="btn sm", ic="plus")}</div>{b_rows}</div>')
    out.append(f'<div class="card"><div class="card-head"><div><h2>Образы сервера</h2><p class="sub">слепок сервера целиком: из него поднимается новый при смене '
               f'адреса · в UpCloud это Storage Template, оплачивается как хранилище</p></div>'
               f'{button("server.template", "Снять", c.csrf, cls="btn sm", ic="plus")}</div>{t_rows}</div>')
    out.append("</div>")
    out.append('<div class="grid g2 sec">')
    out.append(f'<div class="card"><h2>Отчёты в Telegram</h2><p class="sub">бот пришлёт подробный расчёт по ценам вашего аккаунта</p>'
               f'<div class="actions">{button("tg.costs", "Расходы", c.csrf, cls="btn", ic="send")}'
               f'{button("tg.servers", "Все серверы аккаунта", c.csrf, cls="btn", ic="send")}'
               f'{button("tg.status", "Статус", c.csrf, cls="btn", ic="send")}{button("key.sync", "Синхронизировать ключи с ядром", c.csrf, cls="btn")}</div></div>')
    out.append(f'<div class="card danger-zone"><h2>Опасная зона</h2><p class="sub">необратимые действия — каждое переспросит</p>'
               f'<div class="actions">{button("server.backup-del", "Удалить все резервные копии", c.csrf, cls="btn danger")}'
               f'{button("server.storage-del", "Удалить копии и образы", c.csrf, cls="btn danger")}'
               f'{button("server.delete", "Удалить сервер", c.csrf, cls="btn danger", ic="trash")}</div></div>')
    out.append("</div>")
    return "Сервер", "/server", "".join(out)


# --- Здоровье -----------------------------------------------------------------

# Как сторож называет проверки → как это назвать человеку.
CHECK_TITLES = {"xray": "Ядро VLESS (3x-ui)", "hysteria": "Hysteria2", "guard": "Сторож устройств",
                "mirror": "Зеркало подписок", "списки": "Списки маршрутизации", "бот": "Бот на medbot",
                "docker": "Docker", "hysteria-server": "Служба Hysteria2", "device-guard": "Служба сторожа устройств",
                "sub-mirror": "Служба зеркала подписок", "udp-probe": "Ответчик UDP-пробы", "3x-ui": "Контейнер 3x-ui",
                "awg31": "Контейнер AmneziaWG 3.1", "amnezia-dns": "Контейнер DNS", "память": "Память",
                "диск": "Диск", "нагрузка": "Нагрузка", "приоритеты": "Защита VPN при нехватке памяти"}


def health(c: Ctx) -> tuple[str, str, str]:
    snap = c.snap
    system = snap.get("system") or {}
    report = system.get("watchdog") or {}

    def gauge(label: str, value: float, top: float, text: str, warn: float) -> str:
        pct = max(0.0, min(value / top * 100 if top else 0, 100))
        color = "var(--bad)" if pct >= warn else "var(--accent)"
        return (f'<div class="card kpi"><div class="label">{esc(label)}</div><div class="value">{text}</div>'
                f'<div class="meter"><i style="width:{pct:.0f}%;background:{color}"></i></div></div>')

    mem_used = (system.get("mem_total") or 0) - (system.get("mem_avail") or 0)
    out = [c.note, head("Здоровье", f"VPN-сервер {esc(snap.get('host', ''))} · работает без перезагрузки "
                                    f"{span(system.get('uptime'))}")]
    out.append('<div class="grid g4">')
    out.append(gauge("Память", mem_used, system.get("mem_total") or 1,
                     f"{system.get('mem_avail', '?')} <span class='muted' style='font-size:14px'>МБ свободно</span>", 88))
    out.append(gauge("Своп", system.get("swap_used") or 0, 2048,
                     f"{system.get('swap_used', '?')} <span class='muted' style='font-size:14px'>МБ</span>", 70))
    out.append(gauge("Диск", system.get("disk_pct") or 0, 100, f"{system.get('disk_pct', '?')}%", 90))
    load = system.get("load") or [0, 0, 0]
    out.append(gauge("Нагрузка", load[0], 2, f"{load[0]}", 75))
    out.append("</div>")

    # Проверок у сторожа под два десятка. Когда всё в порядке, читать их по одной
    # незачем: сверху — итог (или то, что сломано), показатели — короткими
    # строками, полный список — по нажатию.
    def check_row(k: str, v: str) -> str:
        state = check_state(k, v)
        tone, ic = {"ok": ("ok", "check"), "fixed": ("ok", "refresh"), "bad": ("bad", "alert"),
                    "info": ("", "pulse")}[state]
        return (f'<div class="ev tight"><span class="ic {tone}">{icon(ic)}</span><p>{esc(CHECK_TITLES.get(k, k))}</p>'
                f'<time>{badge(v, tone) if tone else esc(v)}</time></div>')
    states = {k: check_state(k, str(v)) for k, v in report.items()}
    bad = [k for k, st_ in states.items() if st_ == "bad"]
    fixed = [k for k, st_ in states.items() if st_ == "fixed"]
    services = [k for k, st_ in states.items() if st_ != "info"]
    if not report:
        checks = '<div class="empty">нет данных</div>'
    else:
        if bad:
            verdict = flash("bad", f"Не в порядке: {len(bad)} из {len(services)}")
        elif fixed:
            verdict = flash("warn", f"Сторож только что чинил сам: {esc(', '.join(CHECK_TITLES.get(k, k) for k in fixed))}")
        else:
            verdict = flash("ok", f"Все {len(services)} проверок в порядке")
        # Память, диск и нагрузка уже показаны шкалами вверху страницы — здесь их не повторяем.
        measures = "".join(
            f'<div class="ev tight"><span class="ic">{icon("shield")}</span><p>{esc(CHECK_TITLES.get(k, k))}<br>'
            f'<span class="muted small">{esc(str(report[k]))}</span></p></div>'
            for k, st_ in states.items() if st_ == "info" and k not in CHECK_MEASURES)
        rest = [k for k in services if k not in bad]
        checks = (verdict + "".join(check_row(k, str(report[k])) for k in bad) + measures
                  + (f'<details class="more" style="margin-top:12px"><summary>Все проверки · {len(services)}</summary>'
                     + "".join(check_row(k, str(report[k])) for k in rest) + "</details>" if rest else ""))
    out.append(f'<div class="grid g21 sec"><div class="card"><h2>Подключено людей</h2>'
               f'<p class="sub">за сутки · ключи и AmneziaWG вместе</p>{online_block(c, 24)}</div>'
               f'<div class="card"><h2>Проверки сторожа</h2><p class="sub">раз в минуту · упавшее поднимается само</p>'
               f'{checks}</div></div>')
    out.append(f'<div class="card sec" id="events"><h2>События</h2><p class="sub">сторожа здоровья и устройств · '
               f'история хранится полгода</p>{events_block(c, stored_events(c))}</div>')
    return "Здоровье", "/health", "".join(out)


# --- Задачи и подтверждения ---------------------------------------------------

def jobs_page(c: Ctx) -> tuple[str, str, str]:
    jobs = sorted(c.ops.jobs.values(), key=lambda j: -j.started)
    rows = "".join(
        f'<a class="row" href="/jobs/{j.id}" style="grid-template-columns:minmax(0,1fr) auto auto">'
        f'<div class="who"><span class="ava">{icon("jobs")}</span><div><b>{esc(j.title)}</b>'
        f'<span>{when(j.started)}</span></div></div>'
        f'{badge({"running": "идёт", "done": "готово", "failed": "не вышло"}[j.status], {"running": "warn", "done": "ok", "failed": "bad"}[j.status])}'
        f'<span class="chev">›</span></a>' for j in jobs) or '<div class="empty">задач ещё не было</div>'
    return "Задачи", "/jobs", c.note + head("Задачи", "Долгие действия из админки и их ход") + f'<div class="list">{rows}</div>'


def job_page(c: Ctx, job) -> tuple[str, str, str]:
    st = {"running": ("warn", "идёт…"), "done": ("ok", "готово"), "failed": ("bad", "не вышло")}[job.status]
    out = [head(job.title, f"запущено {when(job.started)}" + (f" · заняло {span(job.finished - job.started)}"
                                                              if job.finished else ""), badge(st[1], st[0]),
                back=("/jobs", "Задачи"))]
    r = job.result
    if r.get("sub") or r.get("conf"):
        parts = []
        if r.get("sub"):
            parts.append(f'<p class="small muted" style="margin:0 0 6px">Подписка — отдайте человеку</p>'
                         f'<div class="copy"><code>{esc(r["sub"])}</code></div>')
        if r.get("link"):
            parts.append(f'<p class="small muted" style="margin:14px 0 6px">Ссылка vless://</p>'
                         f'<div class="copy"><code>{esc(r["link"])}</code></div>')
        if r.get("conf"):
            parts.append(f'<div class="actions" style="margin-top:14px"><a class="btn" href="'
                         f'{link("/download/awg", n=r["name"])}">{icon("download")}Скачать {esc(r["name"])}.conf</a></div>')
        out.append(f'<div class="card" style="margin-bottom:14px"><h2>Готово: {esc(r["name"])}</h2>'
                   f'<p class="sub">ключ уже работает</p>{"".join(parts)}'
                   f'<div class="actions" style="margin-top:14px"><a class="btn" href="'
                   f'{link("/person", k="key" if r.get("uuid") else "awg", n=r["name"], s="" if r.get("uuid") else "awg31")}">'
                   f'Открыть профиль →</a></div></div>')
    out.append(f'<div class="card"><h2>Журнал</h2><div class="log">{esc(chr(10).join(job.lines) or "начинаю…")}</div>'
               + ('<p class="muted small" style="margin:10px 0 0">Страница обновляется сама каждые 3 секунды.</p>'
                  if job.status == "running" else "") + "</div>")
    return job.title, "/jobs", "".join(out)


def confirm_page(c: Ctx, title: str, text: str, form: dict[str, str], danger: bool,
                 back: str = "/") -> tuple[str, str, str]:
    hidden = "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in form.items())
    body = (f'<div class="card" style="max-width:560px">{flash("warn" if not danger else "bad", text)}'
            f'<form method="post" action="/do">{hidden}<input type="hidden" name="confirm" value="1">'
            f'<div class="actions"><button class="btn {"danger solid" if danger else "primary"}">Да, выполнить</button>'
            f'<a class="btn" href="{esc(back)}">Отмена</a></div></form></div>')
    return title, "", head(title, "Подтвердите действие") + body


# --- Маршруты -------------------------------------------------------------------

def routing_page(c: Ctx) -> tuple[str, str, str]:
    """Списки маршрутизации: источники, записи, приложения мимо VPN."""
    tab = c.q.get("tab", "sources")
    if tab not in ("sources", "entries", "apps"):
        tab = "sources"
    out = [c.note]
    try:
        st = c.ops.routing_state()
    except Exception as exc:                                   # noqa: BLE001
        out += [head("Маршруты", "что идёт мимо VPN, а что — через него"),
                flash("bad", f"Генератор подписок не ответил: {esc(exc)}. Сам VPN это не затрагивает — "
                             "телефоны продолжают работать с последними списками.")]
        return "Маршруты", "/routing", "".join(out)

    sched = st.get("schedule") or {}
    last = st.get("last_sync") or {}
    comp = st.get("compiled") or {}
    sources = st.get("sources") or []
    out.append(head("Маршруты", f"что идёт мимо VPN, а что — через него · автообновление "
                                f"{esc(sched.get('text', '—'))}",
                    button("lists.sync", "Синхронизировать всё", c.csrf, cls="btn primary", ic="refresh")))
    if st.get("mode") != "kv":
        out.append(flash("warn", "Генератор работает без хранилища (откат <code>LISTS_MODE=builtin</code>): "
                                 "подписка качает источники сама, как раньше. Вернуть — <code>vpnctl worker</code>."))
    for s in sources:
        if s.get("state") in ("kept", "failed"):
            out.append(flash("bad", f"<b>{esc(s['title'])}</b>: {esc(s.get('error') or 'ошибка')}. "
                                    + ("Раздаётся последняя хорошая версия." if s["state"] == "kept" else
                                       "Хорошей версии ещё не было.")))
    if comp.get("fallback"):
        out.append(flash("warn", "Ни один источник не дал российских доменов — раздаётся встроенный запасной список."))

    out.append('<div class="grid g4">')
    out.append(kpi("Мимо VPN", f"{comp.get('domains', 0)}<span class='muted' style='font-size:16px'> доменов</span>",
                   f"и {comp.get('cidr', 0)} IP-сетей · плюс зоны .ru, .рф и др.", "globe"))
    out.append(kpi("Через VPN", f"{comp.get('blocked', 0)}<span class='muted' style='font-size:16px'> доменов</span>",
                   "заблокированные в России, которые иначе ушли бы напрямую", "shield"))
    out.append(kpi("Приложения мимо VPN", str(len(st.get("apps") or [])), "только на Android", "people"))
    out.append(kpi("Синхронизация", ago(last.get("at"), c.now) if last else "ещё не было",
                   f"{esc(routing.TRIGGER_TITLES.get(last.get('trigger'), ''))} · дальше "
                   f"{esc(sched.get('text', ''))}", "refresh"))
    out.append("</div>")
    out.append('<div class="toolbar sec">' + seg([("sources", link("/routing", tab="sources"), "Источники"),
                                                  ("entries", link("/routing", tab="entries"), "Записи"),
                                                  ("apps", link("/routing", tab="apps"), "Приложения")], tab) + "</div>")
    body = {"sources": _routing_sources, "entries": _routing_entries, "apps": _routing_apps}[tab]
    out.append(body(c, st))
    return "Маршруты", "/routing", "".join(out)


def _routing_sources(c: Ctx, st: dict) -> str:
    rows = ['<div class="row r4 headrow"><span>Источник</span><span class="hide-m">Список</span>'
            '<span class="hide-m">Состояние</span><span class="r">Записей</span></div>']
    for s in st.get("sources") or []:
        state, cls = routing.STATE_TITLES.get(s.get("state"), (s.get("state"), ""))
        when_ok = f" · обновлён {ago(s['ok_at'], c.now)}" if s.get("ok_at") else ""
        change_ = (f" · последняя синхронизация +{s.get('added', 0)} / −{s.get('removed', 0)}"
                   if s.get("state") == "live" and s.get("tried_at") else "")
        err = f'<br><span class="small" style="color:var(--bad)">{esc(s["error"])}</span>' if s.get("error") else ""
        rows.append(
            f'<div class="row r4"><div class="who"><div><b>{esc(s["title"])}</b>'
            f'<span class="mono small">{esc(s.get("url", ""))}</span>'
            f'<span class="m-only">{badge(routing.LIST_TITLES.get(s["list"], s["list"]))} {badge(state, cls)}</span>'
            f'{err}</div></div>'
            f'<div class="hide-m">{badge(routing.LIST_TITLES.get(s["list"], s["list"]))}<br>'
            f'<span class="muted small">{esc(routing.FORMAT_TITLES.get(s.get("format"), s.get("format")))}</span></div>'
            f'<div class="hide-m">{badge(state, cls)}<br><span class="muted small">{esc((when_ok + change_)[3:])}'
            f'</span></div>'
            f'<div class="r"><b class="num">{s.get("count", 0)}</b><br>'
            f'{button("lists.sync", "Обновить", c.csrf, {"source": s["id"]}, "btn sm", "refresh")}</div></div>')
    sched = st.get("schedule") or {}
    b = st.get("builtin") or {}
    info = kv([("Автообновление", f"{esc(sched.get('text', '—'))} <span class='muted'>(cron {esc(sched.get('cron', ''))}"
                                  ", UTC)</span>"),
               ("Если источник сбоит", "его список не затирается: остаётся последняя хорошая версия, "
                                        "а сторож присылает тревогу в Telegram"),
               ("Резкое сокращение", "список, ставший вдвое короче, считается сбоем источника"),
               ("Встроено в генератор", f"зоны {esc(' '.join(b.get('ru_tlds') or []))} — мимо VPN; "
                                        f"{len(b.get('ip_check') or [])} сервисов «какой у меня адрес» — мимо VPN"),
               ("Запасной список", f"{b.get('fallback_domains', 0)} доменов — только если все источники "
                                   "российских доменов молчат с самого начала"),
               ("До телефонов", "при следующем обновлении подписки; зеркало держит копию до часа")])
    return (f'<div class="list">{"".join(rows)}</div>'
            f'<div class="card sec"><h2>Как обновляются списки</h2>{info}</div>')


def _routing_entries(c: Ctx, st: dict) -> str:
    try:
        rows = c.ops.routing_rows()
    except Exception as exc:                                   # noqa: BLE001
        return flash("bad", f"Записи не получить: {esc(exc)}")
    lst, src, kind, q = (c.q.get(k, "") for k in ("list", "source", "kind", "q"))
    try:
        page = int(c.q.get("p", "1") or 1)
    except ValueError:
        page = 1
    found = routing.search(rows, q=q, lst=lst, source=src, kind=kind, page=page)
    n = routing.counts(rows)
    keep = {"tab": "entries", "q": q, "source": src, "kind": kind}
    filters = seg([("", link("/routing", **keep, list=""), f"Все {len(rows)}"),
                   ("direct", link("/routing", **keep, list="direct"), f"Мимо VPN {n['direct']}"),
                   ("proxy", link("/routing", **keep, list="proxy"), f"Через VPN {n['proxy']}")], lst)
    names = {s["id"]: s["title"] for s in st.get("sources") or []} | routing.BUILTIN

    def options(current: str, pairs: list[tuple[str, str]]) -> str:
        return "".join(f'<option value="{esc(k)}"{" selected" if k == current else ""}>{esc(v)}</option>'
                       for k, v in pairs)
    form = (f'<form class="filters" method="get" action="/routing"><input type="hidden" name="tab" value="entries">'
            f'<input type="hidden" name="list" value="{esc(lst)}">'
            f'<div class="search"><input name="q" value="{esc(q)}" placeholder="Домен, зона или IP" type="search"></div>'
            f'<select name="source">{options(src, [("", "Все источники")] + list(names.items()))}</select>'
            f'<select name="kind">{options(kind, [("", "Все типы")] + list(routing.KIND_TITLES.items()))}</select>'
            f'<button class="btn">Найти</button></form>')
    items = ['<div class="row r4 headrow"><span>Запись</span><span class="hide-m">Тип</span>'
             '<span class="hide-m">Откуда</span><span class="r">Что делает</span></div>']
    for r in found["rows"]:
        cls = "ok" if r["list"] == "direct" else ("warn" if r["effect"].endswith("действует") else "")
        items.append(
            f'<div class="row r4"><div class="who"><div><b class="mono">{esc(r["value"])}</b>'
            f'<span class="m-only">{esc(routing.KIND_TITLES[r["kind"]])} · {esc(", ".join(r["titles"]))}</span>'
            f'</div></div><div class="hide-m small">{esc(routing.KIND_TITLES[r["kind"]])}</div>'
            f'<div class="hide-m small">{esc(", ".join(r["titles"]))}</div>'
            f'<div class="r">{badge(r["effect"], cls)}</div></div>')
    if not found["rows"]:
        items.append('<div class="empty">ничего не нашлось</div>')
    pager = ""
    if found["pages"] > 1:
        prev = (f'<a class="btn sm" href="{link("/routing", **keep, list=lst, p=found["page"] - 1)}">← Назад</a>'
                if found["page"] > 1 else "")
        nxt = (f'<a class="btn sm" href="{link("/routing", **keep, list=lst, p=found["page"] + 1)}">Дальше →</a>'
               if found["page"] < found["pages"] else "")
        pager = f'<div class="pager">{prev}<span class="muted small">стр. {found["page"]} из {found["pages"]}</span>{nxt}</div>'
    return (f'<div class="toolbar">{filters}</div>{form}'
            f'<p class="muted small">Найдено {found["total"]}. «Через VPN и без правила» — заблокированное '
            f'вне российских зон: оно и так идёт через VPN, отдельное правило ему не нужно.</p>'
            f'<div class="list">{"".join(items)}</div>{pager}')


def _routing_apps(c: Ctx, st: dict) -> str:
    apps = st.get("apps") or []
    rows = ['<div class="row r2 headrow"><span>Приложение</span><span class="r">Имя пакета</span></div>']
    for name, title in apps:
        rows.append(f'<div class="row r2"><div class="who"><div><b>{esc(title)}</b>'
                    f'<span class="m-only mono">{esc(name)}</span></div></div>'
                    f'<div class="r hide-m mono small">{esc(name)}</div></div>')
    return (f'<p class="muted small">Эти Android-приложения идут мимо VPN целиком и не видят адрес сервера. '
            f'На iPhone так нельзя — там помогают только списки доменов. Браузеров здесь нет намеренно: '
            f'через них открывают заблокированное. Сейчас список меняется в коде '
            f'(<code>subs/worker.js</code>), правка из админки — следующий шаг.</p>'
            f'<div class="list">{"".join(rows)}</div>')
