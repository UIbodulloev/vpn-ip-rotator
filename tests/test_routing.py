"""Админка: раздел «Маршруты» — списки маршрутизации.

Генератор подписок здесь не нужен: помощник на VPN-сервере подменён готовыми
ответами того же вида, что отдаёт настоящий (см. tests/test_lists_sync.py —
там тот же ответ получается из настоящего worker.js).
"""
from __future__ import annotations

import json
import re
import tempfile
import time
import unittest
from pathlib import Path

from rotator import admin, admin_pages as pages, remote, routing
from rotator.admin_ops import Ops
from rotator.stats import Stats
from tests import test_admin as ta
from tests.test_admin import FakeBot, snapshot

NOW = int(time.time())
SOURCES = [
    {"id": "opencck-domains", "title": "opencck — российские домены", "list": "direct", "format": "domains",
     "url": "https://russia.iplist.opencck.org/?format=text&data=domains", "enabled": True, "state": "live",
     "count": 3, "error": "", "ok_at": NOW - 3600, "tried_at": NOW - 3600, "added": 1, "removed": 0},
    {"id": "opencck-cidr", "title": "opencck — российские IP-сети", "list": "direct", "format": "cidr",
     "url": "https://russia.iplist.opencck.org/?format=text&data=cidr4", "enabled": True, "state": "live",
     "count": 2, "error": "", "ok_at": NOW - 3600, "tried_at": NOW - 3600, "added": 0, "removed": 0},
    {"id": "itdoginfo", "title": "itdoginfo — заблокированное в России", "list": "proxy", "format": "domains",
     "url": "https://cdn.jsdelivr.net/gh/itdoginfo/x.lst", "enabled": True, "state": "kept", "count": 3,
     "error": "источник ответил HTTP 503", "ok_at": NOW - 90000, "tried_at": NOW - 60, "added": 0, "removed": 0},
]
STATE = {"mode": "kv", "schedule": {"cron": "23 */6 * * *", "text": "каждые 6 часов"}, "sources": SOURCES,
         "compiled": {"at": NOW - 3600, "domains": 3, "cidr": 2, "blocked": 1, "blocked_cidr": 0, "fallback": False},
         "last_sync": {"at": NOW - 3600, "trigger": "cron", "results": []},
         "apps": [["ru.ozon.app.android", "Ozon"], ["com.vkontakte.android", "ВКонтакте"]],
         "builtin": {"ru_tlds": [".ru", ".рф"], "fallback_domains": 51, "ip_check": ["ipify.org"]}}
ENTRIES = {"sources": [{k: s[k] for k in ("id", "title", "list", "format")} for s in SOURCES],
           "items": {"opencck-domains": ["ozon.com", "vk.com", "yandex.net"],
                     "opencck-cidr": ["95.163.0.0/16", "87.250.224.0/19"],
                     "itdoginfo": ["blocked-news.ru", "youtube.com", "vk.com"]},
           "blocked_effective": ["blocked-news.ru"], "domains_effective": ["ozon.com", "vk.com", "yandex.net"],
           "builtin": {"ru_tlds": [".ru", ".рф"], "fallback_domains": ["2gis.com"], "ip_check": ["ipify.org"]},
           "apps": STATE["apps"]}
SYNC = {"at": NOW, "trigger": "admin", "results": [
    {"id": "opencck-domains", "title": "opencck — российские домены", "state": "live", "count": 4,
     "added": 2, "removed": 1, "error": ""},
    {"id": "itdoginfo", "title": "itdoginfo — заблокированное в России", "state": "kept", "count": 3,
     "added": 0, "removed": 0, "error": "источник ответил HTTP 503"}]}


class ListsBot(FakeBot):
    """Поддельный бот, у которого на «VPN-сервере» есть помощник списков."""

    def __init__(self):
        super().__init__()
        self.lists_down = False

    def _awg(self, command, timeout=90):
        if command.startswith(routing.SCRIPT):
            self.commands.append(command)
            if self.lists_down:
                return remote.Result(1, "", "генератор недоступен: timed out")
            args = command[len(routing.SCRIPT):].split()
            answer = {"state": STATE, "entries": ENTRIES, "sync": SYNC}[args[0]]
            return remote.Result(0, json.dumps(answer, ensure_ascii=False), "")
        return super()._awg(command, timeout)


class RoutingModelTest(unittest.TestCase):
    def setUp(self):
        self.rows = routing.build(ENTRIES)

    def test_одна_строка_на_значение_и_список(self):
        vk = [r for r in self.rows if r["value"] == "vk.com"]
        self.assertEqual(sorted(r["list"] for r in vk), ["direct", "proxy"],
                         "одно значение в двух списках — две строки: так видно пересечение")
        self.assertEqual(len([r for r in self.rows if r["value"] == "ozon.com"]), 1)

    def test_у_каждой_записи_видно_откуда_она(self):
        by = {(r["value"], r["list"]): r for r in self.rows}
        self.assertEqual(by[("ozon.com", "direct")]["titles"], ["opencck — российские домены"])
        self.assertEqual(by[(".ru", "direct")]["sources"], ["builtin:zones"])
        self.assertEqual(by[("ipify.org", "direct")]["sources"], ["builtin:ipcheck"])
        self.assertEqual(by[("95.163.0.0/16", "direct")]["kind"], "cidr")

    def test_что_запись_делает_на_деле(self):
        by = {(r["value"], r["list"]): r["effect"] for r in self.rows}
        self.assertEqual(by[("blocked-news.ru", "proxy")], "через VPN — правило действует")
        self.assertEqual(by[("youtube.com", "proxy")], "через VPN и без правила")
        self.assertEqual(by[("ozon.com", "direct")], "мимо VPN")

    def test_поиск_фильтры_страницы(self):
        self.assertEqual([r["value"] for r in routing.search(self.rows, q="VK")["rows"]], ["vk.com", "vk.com"])
        self.assertEqual(routing.search(self.rows, lst="proxy")["total"], 3)
        self.assertEqual(routing.search(self.rows, kind="cidr")["total"], 2)
        self.assertEqual(routing.search(self.rows, source="itdoginfo")["total"], 3)
        found = routing.search(self.rows, per=4, page=99)
        self.assertEqual((found["page"], found["pages"], len(found["rows"])), (3, 3, found["total"] - 8))
        self.assertEqual(routing.search(self.rows, page=-5)["page"], 1)

    def test_итог_синхронизации_строками(self):
        lines = routing.sync_lines(SYNC)
        self.assertEqual(lines[0], "opencck — российские домены: 4 записей (+2 / −1), обновлён")
        self.assertIn("ошибка — оставлен прежний: источник ответил HTTP 503", lines[1])
        self.assertIn("Нечего", routing.sync_lines({"results": []})[0])


class RoutingPageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stats = Stats(Path(self.tmp.name) / "stats.db")
        self.stats.ingest(snapshot(NOW, 0, 0, 0), "3.3.3.3")
        self.bot = ListsBot()
        self.ops = Ops(self.bot, self.stats)
        self.ops.audit = lambda text: None

    def tearDown(self):
        self.tmp.cleanup()

    def page(self, **q):
        return pages.routing_page(pages.Ctx(bot=self.bot, stats=self.stats, ops=self.ops, csrf="tok", q=q))[2]

    def test_источники(self):
        body = self.page()
        for needle in ("opencck — российские домены", "каждые 6 часов", "23 */6 * * *", "Синхронизировать всё",
                       "источник ответил HTTP 503", "Раздаётся последняя хорошая версия", "lists.sync",
                       'name="source" value="itdoginfo"', "вдвое короче"):
            self.assertIn(needle, body)
        self.assertNotIn("<script", body)

    def test_записи_с_поиском_и_фильтрами(self):
        body = self.page(tab="entries", q="vk")
        self.assertIn("Найдено 2", body)
        self.assertIn("vk.com", body)
        self.assertNotIn("ozon.com", body)
        body = self.page(tab="entries", list="proxy", source="itdoginfo")
        self.assertIn("через VPN — правило действует", body)
        self.assertIn("Найдено 3", body)
        body = self.page(tab="entries", p="мусор", kind="cidr")
        self.assertIn("95.163.0.0/16", body)

    def test_приложения(self):
        body = self.page(tab="apps")
        self.assertIn("ru.ozon.app.android", body)
        self.assertIn("ВКонтакте", body)
        self.assertIn("Браузеров здесь нет", body)

    def test_генератор_недоступен(self):
        self.bot.lists_down = True
        body = self.page()
        self.assertIn("Генератор подписок не ответил", body)
        self.assertIn("VPN это не затрагивает", body)

    def test_данные_кэшируются(self):
        self.page(tab="entries")
        self.page(tab="entries", q="ozon")
        calls = [c for c in self.bot.commands if c.startswith(routing.SCRIPT)]
        self.assertEqual(calls, [f"{routing.SCRIPT} state", f"{routing.SCRIPT} entries"])


class RoutingHttpTest(unittest.TestCase):
    """Сквозь настоящий HTTP: кнопка синхронизации — фоновая задача с журналом и аудитом."""

    # Вход и запросы — те же, что в тестах админки; сами её тесты здесь не нужны.
    tearDown, req, login = ta.HttpTest.tearDown, ta.HttpTest.req, ta.HttpTest.login

    def setUp(self):
        ta.HttpTest.setUp(self)
        self.bot = ListsBot()
        self.ops.bot = self.bot
        self.server.RequestHandlerClass = admin.make_handler(self.bot, self.stats, self.auth, self.ops)

    def wait_job(self, where):
        for _ in range(100):
            page = self.req("GET", where)[2]
            if "Журнал" in page and "running" not in page and ("Готово" in page or "Ошибки" in page):
                return page
            time.sleep(0.05)
        return page

    def test_страница_и_синхронизация_одного_источника(self):
        csrf = self.login()
        status, _, page = self.req("GET", "/routing")
        self.assertEqual(status, 200)
        self.assertIn("Маршруты", page)
        status, where, _ = self.req("POST", "/do", {"action": "lists.sync", "source": "itdoginfo", "csrf": csrf})
        self.assertEqual(status, 303)
        self.assertTrue(where.startswith("/jobs/"))
        page = self.wait_job(where)
        self.assertIn("+2 / −1", page)
        self.assertIn("оставлена последняя хорошая версия", page)
        self.assertIn(f"{routing.SCRIPT} sync itdoginfo", self.bot.commands)
        self.assertTrue(any("Синхронизировать список «itdoginfo» — запущено" in n for n in self.notes))

    def test_синхронизировать_всё(self):
        csrf = self.login()
        _, where, _ = self.req("POST", "/do", {"action": "lists.sync", "csrf": csrf})
        self.wait_job(where)
        self.assertIn(f"{routing.SCRIPT} sync", self.bot.commands)

    def test_мусор_вместо_источника_не_уходит_на_сервер(self):
        csrf = self.login()
        for bad in ("../etc", "a;reboot", "x" * 60, "A B"):
            status, where, _ = self.req("POST", "/do", {"action": "lists.sync", "source": bad, "csrf": csrf})
            self.assertEqual((status, where), (303, "/routing"), bad)
        self.assertFalse(any("sync" in c for c in self.bot.commands if c.startswith(routing.SCRIPT)))

    def test_без_csrf_ничего(self):
        self.login()
        self.req("POST", "/do", {"action": "lists.sync", "csrf": "bad"})
        self.assertFalse(any(c.startswith(routing.SCRIPT) for c in self.bot.commands))



if __name__ == "__main__":
    unittest.main()
