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


if __name__ == "__main__":
    unittest.main()
