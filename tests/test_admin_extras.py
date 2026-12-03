"""Админка: доля и часы суток в профиле, фильтр событий, раздел «Сервер» по-русски."""
from __future__ import annotations

import re
import tempfile
import time
import unittest
from pathlib import Path

from rotator import admin, admin_pages as pages, admin_ui as ui
from rotator.admin_ops import Ops
from rotator.stats import Stats
from tests import test_admin as ta
from tests.test_admin import FakeBot, snapshot

MSK = 3 * 3600


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stats = Stats(Path(self.tmp.name) / "stats.db")
        now = int(time.time())
        self.stats.ingest(snapshot(now - 600, 0, 0, 0), "3.3.3.3")
        self.stats.ingest(snapshot(now, 6 * 2**20, 2 * 2**20, 2**20), "3.3.3.3")
        self.bot = FakeBot()
        self.ops = Ops(self.bot, self.stats)

    def tearDown(self):
        self.tmp.cleanup()

    def ctx(self, **q):
        return pages.Ctx(bot=self.bot, stats=self.stats, ops=self.ops, csrf="tok", q=q)


class PersonProfileTest(Base):
    def test_трафик_по_часам_суток(self):
        hour = 1_800_000_000 // 86400 * 86400                    # 00:00 UTC = 03:00 МСК
        with self.stats.db() as db:
            db.execute("delete from hourly")
            for h, v in ((hour, 100), (hour + 3600, 50), (hour + 86400, 25)):
                db.execute("insert into hourly values (?,?,?,?,?,?)", (h, "1.1.1.1", "hy2", "anna", v, 0))
            db.execute("insert into hourly values (?,?,?,?,?,?)", (hour, "1.1.1.1", "hy2", "чужой", 999, 0))
        real_time = time.time
        try:
            time.time = lambda: hour + 2 * 86400
            hours = self.stats.client_hours([("hy2", "anna")], 30, MSK)
        finally:
            time.time = real_time
        self.assertEqual(len(hours), 24)
        self.assertEqual((hours[3], hours[4], sum(hours)), (125, 50, 175), "часы — московские, чужой трафик не в счёт")

    def test_в_профиле_доля_и_часы(self):
        _, _, body = pages.person_page(self.ctx(k="key", n="anna"))
        self.assertIn("По часам суток", body)
        self.assertRegex(body, r"\d+% всего трафика через сервер")
        self.assertEqual(body.count('class="vb one"'), 24)
        self.assertIn("<th>Час</th>", body)

    def test_столбики_одного_ряда(self):
        html = ui.bars([("00", 10, "00:00–01:00"), ("01", 30, "01:00–02:00")], fmt=ui.plain, head_="Час", base=1000)
        self.assertIn("<b>75%</b>", html)
        self.assertIn("01:00–02:00", html)
        self.assertIn("трафика за этот период не было", ui.bars([("00", 0, "x")]))


class EventsFilterTest(Base):
    def setUp(self):
        super().setUp()
        t = 1_800_000_000
        self.events = [{"t": t + 86400, "kind": "down", "text": "ядро не отвечает", "source": "здоровье"},
                       {"t": t + 86400 - 60, "kind": "blocked", "user": "anna", "others": ["1.2.3.4"], "source": "устройства"},
                       {"t": t, "kind": "cleaned", "text": "уборщик освободил 800 МБ", "source": "здоровье"},
                       {"t": t - 30, "kind": "tight", "text": "диск заполнен на 96%", "source": "здоровье"}]

    def test_по_виду_и_по_дню(self):
        self.assertEqual(len(pages.event_filter(self.events, "", "")), 4)
        self.assertEqual([e["kind"] for e in pages.event_filter(self.events, "fail", "")], ["down"])
        self.assertEqual([e["kind"] for e in pages.event_filter(self.events, "dev", "")], ["blocked"])
        first_day = ui.day(self.events[2]["t"])
        self.assertEqual([e["kind"] for e in pages.event_filter(self.events, "", first_day)], ["cleaned", "tight"])
        self.assertEqual(pages.event_filter(self.events, "fail", first_day), [])
        self.assertEqual(len(pages.event_filter(self.events, "мусор", "")), 4)

    def test_лента_с_заголовками_дней_и_счётчиками(self):
        html = pages.events_block(self.ctx(), self.events)
        self.assertEqual(html.count('class="day-head"'), 2)
        self.assertIn("Все события · 4", html)
        self.assertIn("Сбои и перезапуски · 1", html)
        html = pages.events_block(self.ctx(ev="clean"), self.events)
        self.assertIn("уборщик освободил", html)
        self.assertNotIn("ядро не отвечает", html)
        self.assertIn("таких событий нет", pages.events_block(self.ctx(ev="fail", day="01.01"), self.events))

    def test_на_странице_здоровья(self):
        _, _, body = pages.health(self.ctx())
        self.assertIn('action="/health#events"', body)
        self.assertIn('name="ev"', body)


class ServerWordsTest(Base):
    def test_страница_по_русски_с_названием_upcloud_в_пояснении(self):
        _, _, body = pages.server_page(self.ctx())
        for needle in ("Резервные копии", "Образы сервера", "в UpCloud это Backup", "в UpCloud это Storage Template",
                       "Удалить все резервные копии", "Удалить копии и образы", "Резервных копий"):
            self.assertIn(needle, body)
        plain_text = re.sub(r"<[^>]+>", " ", body)
        self.assertEqual(plain_text.count("Backup"), 1, "английское слово — только в пояснении")
        self.assertEqual(plain_text.count("Storage Template"), 1)

    def test_подтверждения_теми_же_словами(self):
        for action, word in (("server.template", "Снять образ сервера"), ("server.backup-del", "резервные копии"),
                             ("server.storage-del", "образы сервера"), ("server.backup-now", "резервную копию"),
                             ("server.restore", "резервной копии")):
            title, text, _danger = admin.confirmation(action, {}, self.bot)
            self.assertIn(word, title + " " + text, action)
        # Опасные остаются опасными, а обычные действия с сервером берут текст бота как раньше.
        self.assertTrue(admin.confirmation("server.delete", {}, self.bot)[2])
        self.assertEqual(admin.confirmation("server.reboot", {}, self.bot)[0], "Перезагрузить сервер")


class OverviewMonthTest(Base):
    def test_начало_месяца_по_москве(self):
        import calendar
        dec3 = calendar.timegm((2026, 12, 3, 10, 0, 0))
        self.assertEqual(pages.month_start(dec3), calendar.timegm((2026, 11, 30, 21, 0, 0)))
        self.assertEqual(pages.month_start(dec3, 1), calendar.timegm((2026, 10, 31, 21, 0, 0)))
        jan = calendar.timegm((2027, 1, 1, 0, 0, 0))                 # 03:00 МСК 1 января
        self.assertEqual(pages.month_start(jan, 1), calendar.timegm((2026, 11, 30, 21, 0, 0)))
        last_minutes = calendar.timegm((2026, 11, 30, 20, 59, 0))    # 23:59 МСК 30 ноября — ещё ноябрь
        self.assertEqual(pages.month_start(last_minutes), calendar.timegm((2026, 10, 31, 21, 0, 0)))

    def test_обзор_по_умолчанию_с_начала_месяца(self):
        _, _, body = pages.overview(self.ctx())
        for needle in ("Трафик с начала месяца", "доля трафика с начала месяца", "трафик с начала месяца",
                       '<a href="/" class="on">Месяц</a>', "сравнить пока не с чем"):
            self.assertIn(needle, body, needle)
        self.assertNotIn("Трафик за 30 дн.", body)
        import calendar
        t = time.gmtime(time.time() + MSK)
        self.assertEqual(body.count('class="vc"'), calendar.monthrange(t.tm_year, t.tm_mon)[1],
                         "месяц рисуется целиком, дни впереди пустые")
        _, _, body = pages.overview(self.ctx(d="30"))
        self.assertIn("доля трафика за 30 дн.", body)
        self.assertIn("Трафик с начала месяца", body, "показатель трафика — всегда с начала месяца")
        self.assertIn('class="on">30 дн</a>', body)
        self.assertIn("Месяц", pages.overview(self.ctx(d="мусор"))[2])

    def test_сравнение_с_прошлым_месяцем_когда_учёт_уже_шёл(self):
        with self.stats.db() as db:
            db.execute("update meta set v = '1000' where k = 'started'")
        self.assertIn("к тем же числам прошлого месяца", pages.overview(self.ctx())[2])

    def test_срок_жизни_адреса_выделен(self):
        _, _, body = pages.overview(self.ctx())
        self.assertRegex(body, r'<span class="badge hl">живёт [^<]+</span>')
        self.assertIn("badge hl", pages.addresses(self.ctx())[2])

    def test_трафик_людей_с_начала_месяца(self):
        anna = next(p for p in pages.people(self.ctx()) if p["name"] == "anna")
        self.assertEqual(anna["mtd"], anna["month"], "весь трафик в тесте — за последние минуты")
        self.assertGreater(anna["mtd"], 0)


class RankColorsTest(unittest.TestCase):
    def test_полоски_цветом_протокола_и_легенда(self):
        html = ui.bar_list([("a", "/x", 30, "awg"), ("b", "/y", 20, "hy2"), ("c", "/z", 10, "awg")])
        self.assertEqual(html.count("background:var(--p-awg)"), 3)        # две полоски и метка в легенде
        self.assertEqual(html.count("background:var(--p-hy2)"), 2)
        self.assertIn('class="legend"', html)
        self.assertNotIn("VLESS", html, "в легенде только те протоколы, что есть в рейтинге")
        one = ui.bar_list([("a", "/x", 30, "awg")])
        self.assertNotIn('class="legend"', one, "один протокол — легенда не нужна, он подписан у имени")
        self.assertIn("пока пусто", ui.bar_list([]))


class WatchdogStatesTest(Base):
    """Не всё, что не «ok», — сбой: по этому было ложное «Сторож видит проблему: приоритеты»."""

    def test_состояния(self):
        cases = {("приоритеты", "VPN защищён (+0)"): "info", ("приоритеты", "не вышло: нет /proc"): "bad",
                 ("память", "свободно 340 МБ, своп 325 МБ"): "info", ("диск", "занято 80%"): "info",
                 ("xray", "отвечает"): "ok", ("xray", "не отвечает (2)"): "bad", ("docker", "ok"): "ok",
                 ("3x-ui", "поднят"): "fixed", ("mirror", "перезапущен"): "fixed", ("amnezia-awg2", "нет"): "ok",
                 ("бот", "ЛЕЖИТ"): "bad", ("списки", "свежие"): "ok", ("списки", "ошибки: itdoginfo: HTTP 503"): "bad"}
        for (key, value), want in cases.items():
            self.assertEqual(pages.check_state(key, value), want, f"{key}: {value}")

    def alerts(self, report):
        self.stats.latest = {**self.stats.latest, "system": {**self.stats.latest["system"], "watchdog": report}}
        return " ".join(text for _, text in pages.alerts(self.ctx()))

    def test_ложной_тревоги_больше_нет(self):
        calm = {"приоритеты": "VPN защищён (+0)", "docker": "ok", "xray": "отвечает", "mirror": "перезапущен",
                "amnezia-awg2": "нет", "память": "свободно 340 МБ", "диск": "занято 80%", "списки": "свежие"}
        self.assertNotIn("Сторож здоровья видит проблему", self.alerts(calm))

    def test_настоящий_сбой_виден_и_назван_по_человечески(self):
        text = self.alerts({"приоритеты": "VPN защищён (+0)", "hysteria": "не отвечает (3)", "mirror": "отвечает"})
        self.assertIn("Сторож здоровья видит проблему: Hysteria2", text)
        self.assertNotIn("приоритеты", text)


class PageScriptsTest(unittest.TestCase):
    """Скриптов два, каждый — только на своей странице и только по хешу."""
    tearDown, req, login = ta.HttpTest.tearDown, ta.HttpTest.req, ta.HttpTest.login

    def setUp(self):
        ta.HttpTest.setUp(self)

    def fetch(self, path):
        import http.client
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        conn.request("GET", path, headers={"Cookie": self.cookie})
        r = conn.getresponse()
        return r.getheader("Content-Security-Policy"), r.read().decode()

    def digest(self, page):
        import base64
        import hashlib
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertEqual(len(scripts), 1)
        return base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode()

    def test_вход_шесть_ячеек_три_и_три(self):
        csp, page = self.fetch("/login")
        self.assertIn(f"script-src 'sha256-{self.digest(page)}'", csp)
        cells = re.search(r'<div class="cells"[^>]*>(.*?)</div>', page, re.S).group(1)
        self.assertEqual(re.sub(r"\s", "", cells), "<i></i><i></i><i></i><b>–</b><i></i><i></i><i></i>")
        self.assertIn('name="code"', page, "настоящее поле одно — работают вставка и автоподстановка кода")
        self.assertIn(">Войти</button>", page, "без скрипта вход по-прежнему кнопкой")

    def test_порядок_людей_скрипт_только_на_странице_правки(self):
        self.login()
        csp, page = self.fetch("/people?edit=1")
        self.assertIn(f"script-src 'sha256-{self.digest(page)}'", csp)
        self.assertIn('id="order"', page)
        self.assertGreaterEqual(page.count('class="grip"'), 3)
        self.assertIn('form="order-form"', page)
        self.assertIn('type="number"', page, "без скрипта порядок по-прежнему задаётся номерами")
        csp, page = self.fetch("/people")
        self.assertNotIn("script-src", csp)
        self.assertNotIn("<script", page)

    def test_чужой_скрипт_в_имени_не_выполнится(self):
        """Имя человека попадает на страницу со скриптом — оно экранируется, а CSP пропускает только наш текст."""
        self.login()
        self.bot.keys["<script>alert(1)</script>"] = "9c44f58c-f56d-47f4-9008-e7528e802af3"
        self.ops.forget("keys")
        csp, page = self.fetch("/people?edit=1")
        self.assertIn("&lt;script&gt;alert(1)", page, "имя должно дойти до страницы — иначе тест ничего не проверяет")
        self.assertEqual(page.count("<script>"), 1)
        self.assertIn(f"'sha256-{self.digest(page)}'", csp)


if __name__ == "__main__":
    unittest.main()
