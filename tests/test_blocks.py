"""История адресов и разбор блокировок: журнал смен, статистика, графики, страницы."""
from __future__ import annotations

import base64
import calendar
import hashlib
import json
import re
import tempfile
import time
import unittest
from pathlib import Path

from rotator import admin, admin_pages as pages, admin_ui as ui, blocks
from rotator.admin_ops import Ops
from rotator.state import State
from rotator.stats import Stats
from tests import test_admin as ta
from tests.test_admin import snapshot
from tests.test_routing import ListsBot


def msk(text: str) -> int:
    """«01.12 16:34» по Москве → unix."""
    d, t = text.split()
    return calendar.timegm((2026, int(d[3:]), int(d[:2]), int(t[:2]), int(t[3:]), 0)) - blocks.MSK


NOW = msk("02.12 17:00")
# От новых к старым, как в журнале.
ROT = [
    {"ts": msk("01.12 16:34"), "from": "87.58.153.171", "to": "94.237.83.51", "zone": "de-fra1", "reason": "manual"},
    {"ts": msk("01.12 15:52"), "from": "87.58.155.197", "to": "87.58.153.171", "zone": "de-fra1",
     "reason": "auto:ip-blocked",
     "probe": {"text": "канал ✅ · рабочий UDP 39444 ❌", "streak": 5, "noticed_after": 290},
     "was": {"traffic": 300 * 2**30, "by_proto": {"awg": 250 * 2**30, "hy2": 50 * 2**30}, "clients": 9,
             "top": [["keenetic-office", "awg", 200 * 2**30]], "last_day": 30 * 2**30, "peak_hour": 4 * 2**30,
             "peak_online": 11, "avg_online": 6.5}},
    {"ts": msk("22.11 12:02"), "from": "80.47.228.52", "to": "87.58.155.197", "zone": "de-fra1",
     "reason": "auto:ip-blocked"},
    {"ts": msk("20.11 23:15"), "from": "94.237.29.66", "to": "80.47.228.52", "zone": "de-fra1",
     "reason": "auto:ip-blocked"},
    {"ts": msk("20.11 12:44"), "from": "80.47.231.164", "to": "94.237.29.66", "zone": "de-fra1", "reason": "manual"},
]


class PeriodsTest(unittest.TestCase):
    def setUp(self):
        self.rows = blocks.periods(ROT, "94.237.83.51", NOW)

    def test_каждый_адрес_с_началом_концом_и_исходом(self):
        self.assertEqual([p["ip"] for p in self.rows], ["94.237.83.51", "87.58.153.171", "87.58.155.197",
                                                         "80.47.228.52", "94.237.29.66", "80.47.231.164"])
        self.assertEqual([p["kind"] for p in self.rows], ["now", "manual", "blocked", "blocked", "blocked", "manual"])
        self.assertEqual(self.rows[2]["lived"], msk("01.12 15:52") - msk("22.11 12:02"))
        self.assertIsNone(self.rows[-1]["start"], "у самого старого адреса начало неизвестно")
        self.assertEqual(self.rows[2]["entry"]["probe"]["streak"], 5)

    def test_холостой_прогон_адресом_не_считается(self):
        dry = [{"ts": NOW - 60, "from": "94.237.83.51", "to": "(холостой прогон)", "zone": "de-fra1",
                "reason": "manual"}] + ROT
        self.assertEqual(len(blocks.periods(dry, "94.237.83.51", NOW)), len(self.rows))

    def test_трафик_и_скорость(self):
        started = msk("21.11 00:00")                   # учёт начался позже, чем появились старые адреса
        stats = {"87.58.155.197": {"total": 300 * 2**30, "peak_hour": 4 * 2**30, "clients": 9, "peak_online": 11},
                 "80.47.228.52": {"total": 10 * 2**30}}
        rows = blocks.enrich(self.rows, stats, started)
        by = {p["ip"]: p for p in rows}
        long_ = by["87.58.155.197"]
        self.assertAlmostEqual(long_["speed"], 300 * 2**30 * 8 / long_["lived"] / 1e6)
        self.assertAlmostEqual(long_["peak_speed"], 4 * 2**30 * 8 / 3600 / 1e6)
        # Адрес появился до начала учёта: трафик неполный — среднюю скорость не выдумываем.
        self.assertEqual(by["80.47.228.52"]["traffic"], 10 * 2**30)
        self.assertIsNone(by["80.47.228.52"]["speed"])
        # Жил и ушёл до начала учёта — чисел нет вовсе (не ноль).
        self.assertIsNone(by["94.237.29.66"]["traffic"])
        self.assertEqual(by["94.237.83.51"]["traffic"], 0)

    def test_портрет_из_журнала_заменяет_статистику(self):
        """Статистику могут почистить; запись о блокировке остаётся полной."""
        rows = blocks.enrich(self.rows, {}, msk("01.11 00:00"))
        self.assertEqual({p["ip"]: p for p in rows}["87.58.155.197"]["traffic"], 300 * 2**30)

    def test_группы_по_неделям_и_месяцам(self):
        rows = blocks.enrich(self.rows, {}, 0)
        weeks = blocks.groups(rows, "week", NOW)
        self.assertEqual([g["title"] for g in weeks], ["30 ноября–6 декабря", "16–22 ноября"])
        self.assertEqual([len(g["rows"]) for g in weeks], [2, 4])
        self.assertEqual(weeks[1]["blocked"], 3)
        months = blocks.groups(rows, "month", NOW)
        self.assertEqual([g["title"] for g in months], ["Декабрь 2026", "Ноябрь 2026"])
        self.assertEqual(months[1]["blocked"], 3)

    def test_сводка_по_блокировкам(self):
        info = blocks.insights(blocks.enrich(self.rows, {}, 0))
        self.assertEqual((info["count"], info["with_details"]), (3, 1))
        self.assertEqual(dict(info["dayparts"])["день, 12–18"], 2)        # 15:52 и 12:02
        self.assertEqual(dict(info["dayparts"])["вечер, 18–24"], 1)       # 23:15
        self.assertEqual(sum(n for _, n in info["weekdays"]), 3)
        self.assertEqual(info["nets"][0][:2], ("80.47.x.x", 1))
        self.assertEqual({n for n, _, _ in info["nets"]}, {"87.58.x.x", "80.47.x.x", "94.237.x.x"})
        self.assertEqual(info["noticed_median"], 290)
        self.assertEqual(blocks.insights([])["count"], 0)


class JournalTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = State(Path(self.tmp.name) / "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_старая_история_переносится_один_раз(self):
        self.state["history"] = [{"ts": 200, "from": "2.2.2.2", "to": "3.3.3.3", "zone": "de", "reason": "manual"},
                                 {"ts": 100, "from": "1.1.1.1", "to": "2.2.2.2", "zone": "fi", "reason": "auto:ip-blocked"}]
        self.assertEqual([r["ts"] for r in self.state.rotations()], [200, 100])
        self.state.record_rotation("clone", "3.3.3.3", "4.4.4.4", "de", "manual")
        rows = self.state.rotations()
        self.assertEqual([r["to"] for r in rows], ["4.4.4.4", "3.3.3.3", "2.2.2.2"])
        self.assertEqual(len(self.state.rotations_path.read_text().splitlines()), 3)

    def test_автоматическая_смена_пишется_с_подробностями(self):
        self.state.address_summary = lambda ip: {"traffic": 5, "clients": 2, "ip": ip}
        self.state.block_note = {"text": "рабочий ❌", "streak": 5, "noticed_after": 240}
        self.state.record_rotation("clone", "1.1.1.1", "2.2.2.2", "de", "auto:ip-blocked")
        entry = self.state.rotations()[0]
        self.assertEqual(entry["probe"]["noticed_after"], 240)
        self.assertEqual(entry["was"], {"traffic": 5, "clients": 2, "ip": "1.1.1.1"})
        self.assertEqual(self.state.block_note, {}, "показания проб не должны прилипнуть к следующей смене")
        # Ручная смена — без подробностей, и чужая записка к ней не попадает.
        self.state.block_note = {"text": "x"}
        self.state.record_rotation("clone", "2.2.2.2", "3.3.3.3", "de", "manual")
        self.assertNotIn("probe", self.state.rotations()[0])
        self.assertEqual(self.state.block_note, {}, "и к следующей автоматической она тоже не должна попасть")

    def test_журнал_не_обрезается_и_терпит_мусор(self):
        for i in range(60):
            self.state.record_rotation("clone", f"1.1.1.{i}", f"1.1.1.{i + 1}", "de", "manual")
        self.assertEqual(len(self.state["history"]), 50, "state.json по-прежнему хранит только последние 50")
        with self.state.rotations_path.open("a") as f:
            f.write('{"ts": 1, "from": "обор')                     # оборванная строка после сбоя питания
        self.assertEqual(len(self.state.rotations()), 60)

    def test_сбой_статистики_ротацию_не_останавливает(self):
        def boom(ip):
            raise RuntimeError("база занята")
        self.state.address_summary = boom
        self.state.record_rotation("clone", "1.1.1.1", "2.2.2.2", "de", "auto:ip-blocked")
        self.assertEqual(self.state.rotations()[0]["to"], "2.2.2.2")

    def test_запись_весит_килобайт_а_не_мегабайт(self):
        self.state.address_summary = lambda ip: ROT[1]["was"]
        self.state.block_note = {**ROT[1]["probe"], "ip": "1.1.1.1", "verdict": "ip-blocked"}
        self.state.record_rotation("clone", "1.1.1.1", "2.2.2.2", "de-fra1", "auto:ip-blocked")
        self.assertLess(len(self.state.rotations_path.read_bytes()), 1500)


class DetectorNoteTest(unittest.TestCase):
    """Детектор перед автоматической сменой оставляет записку: что показали
    проверки и сколько прошло от первого сбоя. Она и попадает в журнал."""

    def setUp(self):
        from rotator import probes
        from tests.test_rotation import Harness
        self.probes = probes
        self.h = Harness()
        self.h.state.rotations_path.unlink(missing_ok=True)
        self.calls: list[tuple] = []
        self.t = 1_800_000_000

        def probe():
            self.t += 60
            r = probes.ProbeResult(ts=self.t, sanity=True, ip="203.0.113.9", work_port=False, control_port=False,
                                   work_label="UDP 39444", server_state="started")
            r.verdict, r.confident = probes.Prober._verdict(r)
            return r
        self.h.engine.probe = probe
        self.h.engine.guard = lambda **kw: None
        self.h.engine.choose = lambda: ("clone", "")

        def rotate(mode, zone, reason=""):
            self.calls.append((mode, reason, dict(self.h.state.block_note)))
            self.h.state.record_rotation(mode, "203.0.113.9", "203.0.113.10", "de-fra1", reason)
        self.h.engine.rotate = rotate

    def test_записка_доходит_до_журнала(self):
        for _ in range(4):
            self.h.engine._tick(5)
        self.assertEqual(self.calls, [], "до порога ротации нет")
        self.h.engine._tick(5)
        [(mode, reason, note)] = self.calls
        self.assertEqual((mode, reason), ("clone", "auto:" + self.probes.IP_BLOCKED))
        self.assertEqual(note["streak"], 5)
        self.assertEqual(note["noticed_after"], 240, "пять проверок раз в минуту — четыре минуты от первого сбоя")
        self.assertIn("UDP 39444", note["text"])
        entry = self.h.state.rotations()[0]
        self.assertEqual(entry["probe"]["noticed_after"], 240)
        self.assertEqual(entry["probe"]["verdict"], self.probes.IP_BLOCKED)
        self.assertEqual(self.h.state.block_note, {})


class SpeedStatsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stats = Stats(Path(self.tmp.name) / "stats.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_скорость_по_пятиминутным_снимкам(self):
        now = int(time.time())
        rx = 0
        for i in range(24 * 12, -1, -1):                # сутки по 5 минут
            rx += 300 * 125_000                          # 1 Мбит/с ровно: 125 000 байт в секунду
            self.stats.ingest(snapshot(now - i * 300, rx, 0, 0), "1.1.1.1")
        series = self.stats.speed_series(24)
        self.assertGreater(len(series), 24 * 6)
        self.assertAlmostEqual(series[-1][1], 1.0, places=2)
        self.assertAlmostEqual(max(v for _, v in series), 1.0, places=2)

    def test_без_снимков_скорость_берётся_из_почасовых_корзин(self):
        now = int(time.time())
        hour = now // 3600 * 3600 - 3600
        with self.stats.db() as db:
            db.execute("insert into hourly values (?,?,?,?,?,?)", (hour, "1.1.1.1", "hy2", "anna", 450_000_000, 0))
        series = dict(self.stats.speed_series(24))
        self.assertEqual(len(series), 24)
        self.assertAlmostEqual(series[hour], 1.0, places=2)      # 450 МБ за час = 1 Мбит/с

    def test_разрыв_между_снимками_скоростью_не_считается(self):
        now = int(time.time())
        self.stats.ingest(snapshot(now - 7200, 0, 0, 0), "1.1.1.1")
        self.stats.ingest(snapshot(now, 10**9, 0, 0), "1.1.1.1")       # два часа тишины
        with self.stats.db() as db:
            self.assertEqual(db.execute("select bytes, span from load order by ts desc limit 1").fetchone(),
                             (None, None))

    def test_старая_база_получает_новые_столбцы(self):
        path = Path(self.tmp.name) / "old.db"
        import sqlite3
        with sqlite3.connect(path) as db:
            db.execute("create table load (ts integer primary key, server_ip text, keys_online integer, "
                       "awg_online integer, mem_avail integer, swap_used integer, disk_pct integer, load1 real)")
            db.execute("insert into load values (1, '1.1.1.1', 1, 1, 1, 1, 1, 0.1)")
        stats = Stats(path)
        stats.ingest(snapshot(int(time.time()), 0, 0, 0), "1.1.1.1")
        self.assertEqual(len(stats.online_series(24)), 1)

    def test_портрет_адреса(self):
        now = int(time.time())
        self.stats.ingest(snapshot(now - 600, 0, 0, 0), "1.1.1.1")
        self.stats.ingest(snapshot(now - 300, 3000, 500, 100), "1.1.1.1")
        self.stats.ingest(snapshot(now, 3000, 500, 100), "2.2.2.2")
        info = self.stats.address_summary("1.1.1.1")
        self.assertEqual(info["traffic"], 3000 + 500 + 100 * 2)
        self.assertEqual(info["top"][0][:2], ["anna", "vless"])
        self.assertEqual(info["clients"], 4)
        self.assertEqual(info["peak_online"], 2)
        self.assertEqual(self.stats.address_summary("9.9.9.9"), {})
        self.assertNotIn("2.2.2.2", [ip for ip, row in self.stats.address_stats().items() if row["total"]])


class ChartsTest(unittest.TestCase):
    DAYS = [(msk(f"{d:02d}.11 00:00"), {"hy2": d * 2**30, "awg": 3 * d * 2**30}) for d in range(1, 31)]

    def test_столбики_подсказка_легенда_и_таблица(self):
        html = ui.stacked_bars(self.DAYS)
        self.assertEqual(html.count('class="vc"'), 30)
        self.assertEqual(html.count('class="tip'), 30)
        self.assertIn("<details class=\"viz-table\">", html)
        self.assertIn("<th>Всего</th>", html)
        self.assertIn('tabindex="0"', html, "подсказка должна открываться и с клавиатуры, и по нажатию")
        self.assertNotIn("<svg", html, "столбики — не растянутая картинка: подписи не должны менять размер")
        self.assertNotIn("VLESS", html, "протокола без трафика нет ни в подсказке, ни в таблице")
        self.assertIn("трафика за этот период не было", ui.stacked_bars([(1, {})]))

    def test_линия_не_больше_сотни_отсчётов(self):
        pts = [(1_800_000_000 + i * 300, float(i % 50)) for i in range(2000)]
        html = ui.line_chart(pts, fmt=ui.mbps, label="Скорость")
        self.assertLessEqual(html.count('class="vp'), 96)
        self.assertIn('preserveAspectRatio="none"', html)
        self.assertIn("non-scaling-stroke", ui.CSS)
        self.assertIn("данных пока мало", ui.line_chart([(1, 1.0)]))

    def test_шкала_счёта_целыми_числами(self):
        """Подключений два — на оси 0, 1, 2, 3, 4, а не «0, 0, 1, 2, 2»."""
        html = ui.line_chart([(1_800_000_000, 2.0), (1_800_000_300, 2.0)], fmt=ui.plain, whole=True)
        self.assertEqual(re.findall(r'class="gl[^"]*" style="[^"]+"><span>(\d+)</span>', html), ["0", "1", "2", "3", "4"])

    def test_подписи_скорости(self):
        self.assertEqual([ui.mbps(v) for v in (0, 0.85, 3.14, 5.0, 31.4)],
                         ["0", "850 Кбит/с", "3,1 Мбит/с", "5 Мбит/с", "31 Мбит/с"])

    def test_доли_протоколов_полоской(self):
        html = ui.share({"hy2": 25, "awg": 75})
        self.assertIn("75%", html)
        self.assertIn("VLESS", html, "в списке — все три протокола, даже с нулём")
        self.assertEqual(html.count("flex:"), 2, "в полоске — только те, у кого есть трафик")

    def test_через_одну_подпись_можно_спрятать_на_телефоне(self):
        html = ui._x_axis(["a", "", "b", "", "c", "", "d"])
        self.assertEqual(re.findall(r"<b[^>]*>(\w)</b>", html), ["a", "b", "c", "d"])
        self.assertEqual(re.findall(r"<b class=alt>(\w)</b>", html), ["a", "c"], "последняя подпись остаётся всегда")

    def test_лента_адресов(self):
        periods = [{"ip": "1.1.1.1", "start": 0, "end": 500, "kind": "blocked",
                    "tip": [("прожил", "8 мин", ""), ("Hysteria2", "5 ГБ", "var(--p-hy2)")]},
                   {"ip": "2.2.2.2", "start": 500, "end": None, "kind": "now", "tip": []}]
        html = ui.timeline(periods, 0, 800, 1000)
        self.assertEqual(html.count('class="tseg '), 2)
        self.assertIn("flex:0.5000", html)
        self.assertIn("flex:0.3000", html)                      # нынешний адрес тянется до «сейчас»
        self.assertIn("flex:0.2000", html)                      # а остаток шкалы пуст
        self.assertIn("<strong>1.1.1.1</strong>", html)
        self.assertIn("background:var(--p-hy2)", html, "доля протокола в подсказке — с цветной меткой")
        scale = re.search(r'<div class="tl-x">(.*?)</div>', html).group(1)
        self.assertEqual(scale.count("<span>"), 6, "у ленты своя шкала дат — шесть отметок")
        for label in ui.END_TITLES.values():
            self.assertIn(label, html, "цвет состояния всегда с подписью")

    def test_имена_стилей_графиков_не_совпадают_с_чужими(self):
        """Отрезки ленты назывались .seg, как переключатель периодов, унаследовали
        от него обрезку содержимого — и подсказка у ленты не показывалась."""
        import re as _re
        css = ui.CSS
        clipping = set(_re.findall(r"\.([a-z][\w-]*)\{[^}]*overflow(?:-x|-y)?:(?:auto|hidden|scroll)", css))
        self.assertIn("seg", clipping, "переключатель периодов по-прежнему прокручивается внутри себя")
        for holder in ("tseg", "vc", "vp"):                  # те, внутри кого живёт подсказка
            self.assertNotIn(holder, clipping, f".{holder} обрежет подсказку")
        self.assertNotIn('class="seg ', ui.timeline([{"ip": "1.1.1.1", "start": 0, "end": None, "kind": "now",
                                                      "tip": []}], 0, 10, 20))

    def test_цвета_протоколов_есть_для_обеих_тем(self):
        light, dark = ui.CSS.split("@media (prefers-color-scheme:dark)")[0], ui.CSS.split("prefers-color-scheme:dark")[1]
        for var in ("--p-vless", "--p-hy2", "--p-awg", "--viz-grid"):
            self.assertIn(var + ":", light)
            self.assertIn(var + ":", dark[:600])


class AddressPageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stats = Stats(Path(self.tmp.name) / "stats.db")
        now = int(time.time())
        self.stats.ingest(snapshot(now - 600, 0, 0, 0), "3.3.3.3")
        self.stats.ingest(snapshot(now - 300, 5 * 2**20, 2**20, 2**20), "3.3.3.3")
        self.bot = ListsBot()
        hist = [{"ts": now - 86400, "from": "2.2.2.2", "to": "3.3.3.3", "zone": "de-fra1", "mode": "clone",
                 "reason": "auto:ip-blocked", "probe": {"text": "рабочий UDP 39444 ❌", "streak": 5, "noticed_after": 300},
                 "was": {"traffic": 7 * 2**30, "last_day": 2**30, "top": [["anna", "hy2", 2**30]], "clients": 3}},
                {"ts": now - 5 * 86400, "from": "1.1.1.1", "to": "2.2.2.2", "zone": "fi-hel1", "mode": "move",
                 "reason": "manual"}]
        self.bot.engine.state.rotations = lambda: hist
        self.ops = Ops(self.bot, self.stats)

    def tearDown(self):
        self.tmp.cleanup()

    def page(self, **q):
        return pages.addresses(pages.Ctx(bot=self.bot, stats=self.stats, ops=self.ops, csrf="tok", q=q))[2]

    def test_страница_целиком(self):
        body = self.page()
        for needle in ("Адреса во времени", "Блокировок за 30 дней", "Адрес живёт до блокировки", "Нагрузка на сервер",
                       "начал работать", "закончил", "работает сейчас", "Дольше всех прожил", "Трафик по дням",
                       "По протоколам",
                       "Скорость", "Подключения", "История адресов", "Что общего у блокировок", "По подсетям",
                       "Что было при блокировке", "рабочий UDP 39444 ❌", "anna", "2.2.x.x", "Сменить адрес",
                       "заблокирован", "сменён вручную", "Frankfurt", 'id="rotate"'):
            self.assertIn(needle, body, needle)
        self.assertNotIn("<script", body)

    def test_история_раскрывается_группами_и_открыта_только_свежая(self):
        body = self.page(r="all")
        groups = re.findall(r'<details class="grp"( open)?>', body)
        self.assertGreaterEqual(len(groups), 2)
        self.assertEqual(groups[0], " open")
        self.assertTrue(all(g == "" for g in groups[1:]), "старые недели свёрнуты, итог — в заголовке")
        self.assertRegex(body, r"<summary><b>[^<]+</b><span class=\"muted\">адресов \d+ · блокировок \d+")

    def test_лента_и_трафик_отдельными_блоками(self):
        body = self.page()
        strip, chart = body.index('class="tl-strip"'), body.index("<h2>Трафик по дням</h2>")
        self.assertIn("</div></div>", body[strip:chart], "лента и трафик по дням — в разных карточках")
        self.assertIn("Hysteria2", body[strip:chart], "в подсказке ленты — трафик адреса по протоколам")

    def test_периоды_и_группировка(self):
        self.assertIn("По месяцам", self.page(r="all", g="month", t="720"))
        self.assertIn("Блокировок за всё время", self.page(r="all"))
        self.assertIn("Блокировок за 90 дней", self.page(r="90", t="мусор", g="мусор"))

    def test_без_журнала_берётся_история_из_состояния(self):
        del self.bot.engine.state.rotations
        self.assertIn("2.2.2.2", self.page())


class PeopleOrderTest(unittest.TestCase):
    tearDown, req, login = ta.HttpTest.tearDown, ta.HttpTest.req, ta.HttpTest.login

    def setUp(self):
        ta.HttpTest.setUp(self)

    def names(self, page: str) -> list[str]:
        return re.findall(r'<a class="row" href="/person\?[^"]*n=([^&"]+)', page)

    def test_порядок_сохраняется_и_применяется(self):
        csrf = self.login()
        _, _, edit = self.req("GET", "/people?edit=1")
        ids = re.findall(r'name="id_(\d+)" value="([^"]+)"', edit)
        self.assertGreaterEqual(len(ids), 3)
        form = {"action": "people.order", "csrf": csrf}
        for i, pid in ids:                                # разворачиваем список задом наперёд
            form[f"id_{i}"] = pid.replace("&amp;", "&")
            form[f"pos_{i}"] = str(len(ids) - int(i))
        status, where, _ = self.req("POST", "/do", form)
        self.assertEqual((status, where), (303, "/people?s=own"))
        saved = self.bot.engine.state["people_order"]
        self.assertEqual(saved, [pid for _, pid in reversed(ids)])
        self.assertEqual(self.bot.engine.state["people_sort"], "custom")
        # Теперь список открывается в своём порядке и без параметра.
        own = self.names(self.req("GET", "/people")[2])
        act = self.names(self.req("GET", "/people?s=act")[2])
        self.assertEqual(sorted(own), sorted(act))
        self.assertNotEqual(own, act)
        self.assertTrue(any("порядок людей" in n for n in self.notes))

    def test_новый_человек_встаёт_в_конец(self):
        ppl = [{"kind": "key", "name": "b", "live": True, "month": 9}, {"kind": "key", "name": "новый", "live": True, "month": 99},
               {"kind": "awg", "name": "r (дом)", "server": "awg31", "live": False, "month": 1}]
        got = pages.in_own_order(ppl, ["awg:awg31:r (дом)", "key:b"])
        self.assertEqual([p["name"] for p in got], ["r (дом)", "b", "новый"])

    def test_мусор_в_порядке_не_сохраняется(self):
        csrf = self.login()
        self.req("POST", "/do", {"action": "people.order", "csrf": csrf, "id_0": "<script>", "pos_0": "1"})
        self.assertNotIn("people_order", self.bot.engine.state)
        self.req("POST", "/do", {"action": "people.sort", "csrf": csrf, "mode": "мусор"})
        self.assertNotIn("people_sort", self.bot.engine.state)


class LoginScriptTest(unittest.TestCase):
    """Единственный скрипт админки — автоотправка кода — разрешён только по хешу и только на входе."""
    tearDown, req, login = ta.HttpTest.tearDown, ta.HttpTest.req, ta.HttpTest.login

    def setUp(self):
        ta.HttpTest.setUp(self)

    def headers(self, path):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        conn.request("GET", path, headers={"Cookie": self.cookie})
        r = conn.getresponse()
        return r.getheader("Content-Security-Policy"), r.read().decode()

    def test_хеш_в_csp_совпадает_со_скриптом_на_странице(self):
        csp, page = self.headers("/login")
        script = re.search(r"<script>(.*?)</script>", page, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'", csp)
        self.assertIn("length===6", script)
        self.assertIn('autocomplete="one-time-code"', page)
        self.assertNotIn("unsafe-inline'; script", csp)

    def test_на_остальных_страницах_скриптов_нет(self):
        self.login()
        for path in ("/", "/people", "/addresses", "/routing", "/health"):
            csp, page = self.headers(path)
            self.assertNotIn("script-src", csp, path)
            self.assertNotIn("<script", page, path)


if __name__ == "__main__":
    unittest.main()
