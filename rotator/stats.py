"""Статистика: трафик по людям, протоколам и адресам сервера.

Раз в 5 минут бот берёт с VPN-сервера снимок накопительных счётчиков
(panel/stats-snapshot.py), считает разницу с прошлым снимком и складывает её
в почасовые корзины: час × адрес сервера × протокол × клиент. Корзины лежат
здесь, на medbot, а не на VPN-сервере: тот при ротации клонируется, и всё,
что легло на его диск после снятия копии, пропало бы.

Счётчики у источников сбрасываются: Hysteria2 — при перезапуске службы,
AmneziaWG — при перезапуске контейнера. Сброс видно по уменьшению: тогда
разница — это само новое значение.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from . import log

logger = log.get("stats")

PROTOS = ("vless", "hy2", "awg")
PROTO_TITLES = {"vless": "VLESS", "hy2": "Hysteria2", "awg": "AmneziaWG"}

SCHEMA = """
create table if not exists hourly (
    hour integer, server_ip text, proto text, client text, rx integer, tx integer,
    primary key (hour, server_ip, proto, client));
create table if not exists counters (
    proto text, id text, rx integer, tx integer, ts integer,
    primary key (proto, id));
create table if not exists load (
    ts integer primary key, server_ip text, keys_online integer, awg_online integer,
    mem_avail integer, swap_used integer, disk_pct integer, load1 real);
create table if not exists meta (k text primary key, v text);
create table if not exists events (
    t integer, source text, kind text, body text,
    primary key (t, source, kind, body));
"""

# Сколько хранить события сторожей. Их единицы-десятки в день, строка — сотня
# байт: полгода — это сотни килобайт, зато видно историю по неделям и месяцам.
EVENTS_KEEP = 180 * 86400


def delta(prev: int, cur: int) -> int:
    """Сколько прибавилось. Счётчик уменьшился — значит, его сбросили, и всё,
    что в нём сейчас, набежало после сброса."""
    return cur - prev if cur >= prev else cur


class Stats:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        self.latest: dict[str, Any] = {}
        self.latest_path = path.with_name("stats-latest.json")
        try:
            self.latest = json.loads(self.latest_path.read_text())
        except (OSError, ValueError):
            pass
        with self.db() as db:
            db.executescript(SCHEMA)
            fresh = db.execute("select count(*) from counters").fetchone()[0] == 0
            db.execute("insert or ignore into meta values ('started', ?)", (str(int(time.time())),))
            # Первые снимки читали rx/tx Hysteria2 со стороны сервера, а API
            # отдаёт их со стороны клиента. Разворачиваем накопленное один раз,
            # иначе следующая разница сравнила бы «скачано» с «отдано».
            if not db.execute("select 1 from meta where k='hy2_client_side'").fetchone():
                if not fresh:
                    for table in ("counters", "hourly"):
                        db.execute(f"update {table} set rx = tx, tx = rx where proto = 'hy2'")
                db.execute("insert into meta values ('hy2_client_side', '1')")
            # Скорость: сколько байт прошло за снимок и за сколько секунд. Два
            # числа на снимок — это вся цена графика скорости с шагом 5 минут.
            if "bytes" not in {row[1] for row in db.execute("pragma table_info(load)")}:
                db.execute("alter table load add column bytes integer")
                db.execute("alter table load add column span integer")

    def db(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    # --- запись -------------------------------------------------------------

    def ingest(self, snap: dict[str, Any], server_ip: str) -> int:
        """Разложить снимок. Возвращает, сколько байт прибавилось всего."""
        ts = int(snap.get("ts") or time.time())
        hour = ts // 3600 * 3600
        rows: list[tuple[str, str, str, int, int]] = []     # proto, id, client, rx, tx
        for name, c in (snap.get("vless") or {}).items():
            if isinstance(c, dict):
                rows.append(("vless", name, name, int(c.get("rx", 0)), int(c.get("tx", 0))))
        for name, c in (snap.get("hy2") or {}).items():
            if isinstance(c, dict):
                rows.append(("hy2", name, name, int(c.get("rx", 0)), int(c.get("tx", 0))))
        for p in snap.get("awg") or []:
            rows.append(("awg", f"{p.get('server')}:{p.get('id')}", str(p.get("name")),
                         int(p.get("rx", 0)), int(p.get("tx", 0))))

        added = 0
        with self.lock, self.db() as db:
            for proto, ident, client, rx, tx in rows:
                prev = db.execute("select rx, tx from counters where proto=? and id=?",
                                  (proto, ident)).fetchone()
                db.execute("insert or replace into counters values (?,?,?,?,?)",
                           (proto, ident, rx, tx, ts))
                if prev is None:
                    continue                      # первый снимок — только точка отсчёта
                drx, dtx = delta(prev[0], rx), delta(prev[1], tx)
                if drx or dtx:
                    added += drx + dtx
                    db.execute(
                        "insert into hourly values (?,?,?,?,?,?) on conflict(hour, server_ip, proto, client) "
                        "do update set rx = rx + excluded.rx, tx = tx + excluded.tx",
                        (hour, server_ip, proto, client, drx, dtx))
            system = snap.get("system") or {}
            online = (snap.get("guard") or {}).get("online") or {}
            awg_online = sum(1 for p in snap.get("awg") or [] if ts - int(p.get("handshake", 0)) < 180)
            before = db.execute("select max(ts) from load where ts < ?", (ts,)).fetchone()[0]
            # Разрыв больше получаса — бот или сервер молчали: скорость за такой
            # промежуток по одному снимку не посчитать, пропускаем.
            span = ts - before if before and 0 < ts - before <= 1800 else None
            db.execute("insert or replace into load (ts, server_ip, keys_online, awg_online, mem_avail, swap_used, "
                       "disk_pct, load1, bytes, span) values (?,?,?,?,?,?,?,?,?,?)",
                       (ts, server_ip, len(online), awg_online, system.get("mem_avail"),
                        system.get("swap_used"), system.get("disk_pct"),
                        (system.get("load") or [0])[0], added if span else None, span))
            # Нагрузку храним 90 дней — дальше она никому не интересна.
            db.execute("delete from load where ts < ?", (ts - 90 * 86400,))
            # События сторожей: в снимке только последние 40, а здесь копятся.
            # Один и тот же снимок приносит их снова и снова — первичный ключ
            # не даёт задвоить.
            for e in snap.get("events") or []:
                if isinstance(e, dict) and e.get("t"):
                    db.execute("insert or ignore into events values (?,?,?,?)",
                               (int(e["t"]), str(e.get("source", "")), str(e.get("kind", "")),
                                json.dumps(e, ensure_ascii=False, sort_keys=True)))
            db.execute("delete from events where t < ?", (ts - EVENTS_KEEP,))
        self.latest = {**snap, "server_ip": server_ip, "collected": ts}
        tmp = self.latest_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.latest, ensure_ascii=False))
        tmp.replace(self.latest_path)
        return added

    # --- чтение -------------------------------------------------------------

    def started(self) -> int:
        with self.db() as db:
            row = db.execute("select v from meta where k='started'").fetchone()
        return int(row[0]) if row else int(time.time())

    def by_proto(self, since: int, until: int | None = None) -> dict[str, int]:
        with self.db() as db:
            rows = db.execute("select proto, sum(rx + tx) from hourly where hour >= ? and hour < ? "
                              "group by proto", (since, until or 2 ** 40)).fetchall()
        return {p: int(v or 0) for p, v in rows}

    @staticmethod
    def _who(clients: list[tuple[str, str]] | None) -> tuple[str, list]:
        """Условие «только эти клиенты» для запросов по hourly."""
        if not clients:
            return "", []
        return (" and (" + " or ".join("(proto = ? and client = ?)" for _ in clients) + ")",
                [x for pair in clients for x in pair])

    def daily(self, days: int, clients: list[tuple[str, str]] | None = None,
              shift: int = 0) -> list[tuple[int, dict[str, int]]]:
        """[(начало суток, {протокол: байт})] за последние days суток.

        shift — сдвиг границы суток в секундах (MSK = +3 ч), чтобы «сегодня»
        на графике совпадало с сегодняшним днём владельца, а не с UTC."""
        today = (int(time.time()) + shift) // 86400 * 86400 - shift
        start = today - (days - 1) * 86400
        cond, args = self._who(clients)
        with self.db() as db:
            rows = db.execute(f"select (hour + ?) / 86400 * 86400 - ? as d, proto, sum(rx + tx) "
                              f"from hourly where hour >= ?{cond} group by d, proto",
                              [shift, shift, start, *args]).fetchall()
        out = {start + i * 86400: {} for i in range(days)}
        for d, proto, v in rows:
            out.setdefault(d, {})[proto] = int(v or 0)
        return sorted(out.items())

    def hourly_series(self, hours: int = 24) -> list[tuple[int, int]]:
        """[(час, байт)] за последние hours часов — для графика «сейчас»."""
        now_h = int(time.time()) // 3600 * 3600
        start = now_h - (hours - 1) * 3600
        with self.db() as db:
            rows = dict(db.execute("select hour, sum(rx + tx) from hourly where hour >= ? group by hour",
                                   (start,)).fetchall())
        return [(start + i * 3600, int(rows.get(start + i * 3600) or 0)) for i in range(hours)]

    def client_total(self, clients: list[tuple[str, str]], since: int = 0) -> dict[str, int]:
        cond, args = self._who(clients)
        with self.db() as db:
            rows = db.execute(f"select proto, sum(rx), sum(tx) from hourly where hour >= ?{cond} group by proto",
                              [since, *args]).fetchall()
        out = {"rx": 0, "tx": 0}
        for proto, rx, tx in rows:
            out[proto] = int((rx or 0) + (tx or 0))
            out["rx"] += int(rx or 0)
            out["tx"] += int(tx or 0)
        return out

    def client_hours(self, clients: list[tuple[str, str]], days: int = 30, shift: int = 0) -> list[int]:
        """Трафик по часам суток (24 числа, с 00 до 23) за последние days дней —
        в какое время человек пользуется VPN. shift — сдвиг от UTC в секундах."""
        cond, args = self._who(clients)
        with self.db() as db:
            rows = db.execute(f"select ((hour + ?) / 3600) % 24 as h, sum(rx + tx) from hourly "
                              f"where hour >= ?{cond} group by h",
                              [shift, int(time.time()) - days * 86400, *args]).fetchall()
        out = [0] * 24
        for h, v in rows:
            out[int(h)] = int(v or 0)
        return out

    def clients(self, mtd_since: int | None = None) -> list[dict[str, Any]]:
        """Каждый клиент: трафик за сутки, 7 и 30 дней и за всё время, по протоколам.
        mtd_since — начало текущего месяца: тогда добавляется и «с начала месяца» (mtd)."""
        now = int(time.time())
        windows = {"day": now - 86400, "week": now - 7 * 86400, "month": now - 30 * 86400, "all": 0}
        if mtd_since is not None:
            windows = {"mtd": mtd_since, **windows}
        out: dict[tuple[str, str], dict[str, Any]] = {}
        with self.db() as db:
            for key, since in windows.items():
                for proto, client, rx, tx in db.execute(
                        "select proto, client, sum(rx), sum(tx) from hourly where hour >= ? "
                        "group by proto, client", (since,)):
                    row = out.setdefault((proto, client), {"proto": proto, "client": client})
                    row[key] = int((rx or 0) + (tx or 0))
                    if key == "all":
                        row["rx"], row["tx"] = int(rx or 0), int(tx or 0)
            for proto, client, last in db.execute(
                    "select proto, client, max(hour) from hourly group by proto, client"):
                if (proto, client) in out:
                    out[(proto, client)]["last_hour"] = int(last)
        return sorted(out.values(), key=lambda r: -r.get("month", 0))

    def by_server(self) -> dict[str, dict[str, Any]]:
        with self.db() as db:
            rows = db.execute("select server_ip, proto, sum(rx + tx), min(hour), max(hour) "
                              "from hourly group by server_ip, proto").fetchall()
        out: dict[str, dict[str, Any]] = {}
        for ip, proto, total, first, last in rows:
            row = out.setdefault(ip, {"total": 0, "first": first, "last": last})
            row[proto] = int(total or 0)
            row["total"] += int(total or 0)
            row["first"], row["last"] = min(row["first"], first), max(row["last"], last)
        return out

    def load_series(self, hours: int = 24) -> list[tuple]:
        with self.db() as db:
            return db.execute("select ts, keys_online, awg_online, mem_avail from load where ts >= ? "
                              "order by ts", (int(time.time()) - hours * 3600,)).fetchall()


    def events(self, since: int = 0, limit: int = 2000) -> list[dict[str, Any]]:
        """События сторожей, от новых к старым."""
        with self.db() as db:
            rows = db.execute("select body from events where t >= ? order by t desc limit ?",
                              (since, limit)).fetchall()
        out = []
        for (body,) in rows:
            try:
                out.append(json.loads(body))
            except ValueError:
                continue
        return out

    # --- скорость, подключения, адреса -----------------------------------------

    def speed_series(self, hours: int = 24) -> list[tuple[int, float]]:
        """[(время, Мбит/с)] — средняя скорость всего трафика через сервер.

        За сутки-двое берём пятиминутные снимки, если их набралось хотя бы
        половина; иначе и для длинных периодов — почасовые корзины."""
        now = int(time.time())
        if hours <= 48:
            with self.db() as db:
                rows = db.execute("select ts, bytes, span from load where ts >= ? and bytes is not null "
                                  "and span > 0 order by ts", (now - hours * 3600,)).fetchall()
            if len(rows) >= hours * 6:
                return [(ts, b * 8 / span / 1e6) for ts, b, span in rows]
        out = []
        for hour, total in self.hourly_series(hours):
            seconds = min(3600, max(300, now - hour))        # текущий час ещё не закончился
            out.append((hour, total * 8 / seconds / 1e6))
        return out

    def online_series(self, hours: int = 24) -> list[tuple[int, int]]:
        """[(время, сколько подключено)] — ключи и AmneziaWG вместе."""
        return [(ts, (keys or 0) + (awg or 0)) for ts, keys, awg, _mem in self.load_series(hours)]

    def address_stats(self) -> dict[str, dict[str, Any]]:
        """По каждому адресу сервера: трафик, пиковый час, сколько людей им
        пользовалось, пик и среднее число подключений (подключения — за 90 дней)."""
        out = self.by_server()
        with self.db() as db:
            for ip, peak in db.execute("select server_ip, max(s) from (select server_ip, hour, sum(rx + tx) s "
                                       "from hourly group by server_ip, hour) group by server_ip"):
                out[ip]["peak_hour"] = int(peak or 0)
            for ip, n in db.execute("select server_ip, count(distinct proto || ':' || client) from hourly "
                                    "group by server_ip"):
                out[ip]["clients"] = int(n or 0)
            for ip, top, avg in db.execute("select server_ip, max(keys_online + awg_online), "
                                           "avg(keys_online + awg_online) from load group by server_ip"):
                if ip in out:
                    out[ip]["peak_online"], out[ip]["avg_online"] = int(top or 0), round(avg or 0, 1)
        return out

    def address_summary(self, ip: str, now: int | None = None) -> dict[str, Any]:
        """Короткий портрет адреса на момент блокировки — кладётся в журнал смен
        адреса целиком, чтобы запись не зависела от того, сколько хранится статистика."""
        now = int(now or time.time())
        row = self.address_stats().get(ip)
        if not row:
            return {}
        with self.db() as db:
            top = db.execute("select client, proto, sum(rx + tx) s from hourly where server_ip = ? "
                             "group by client, proto order by s desc limit 5", (ip,)).fetchall()
            day = db.execute("select sum(rx + tx) from hourly where server_ip = ? and hour >= ?",
                             (ip, now - 86400)).fetchone()[0]
        return {"traffic": row["total"], "by_proto": {p: row[p] for p in PROTOS if row.get(p)},
                "clients": row.get("clients", 0), "top": [[c, p, int(v)] for c, p, v in top],
                "last_day": int(day or 0), "peak_hour": row.get("peak_hour", 0),
                "peak_online": row.get("peak_online"), "avg_online": row.get("avg_online")}


def collect_loop(bot, stats: Stats, stop_event: threading.Event, every: int = 300) -> None:
    """Раз в every секунд — снимок с VPN-сервера в базу."""
    stop_event.wait(45)
    while not stop_event.is_set():
        try:
            answer = bot._awg("/opt/panel/stats-snapshot.py", timeout=90)
            if answer.ok and answer.out.strip().startswith("{"):
                added = stats.ingest(json.loads(answer.out), bot.engine.state["ipv4"] or "?")
                # Аргументы журнал превращает в строки (маскирует секреты),
                # поэтому число форматируем сами.
                logger.info("снимок статистики: +%s МБ", f"{added / 1048576:.1f}")
            elif answer.code != 255:
                logger.warning("снимок статистики не удался: %s", answer.text(200))
        except Exception as exc:                               # noqa: BLE001
            logger.warning("снимок статистики не удался: %s", exc)
        stop_event.wait(every)
