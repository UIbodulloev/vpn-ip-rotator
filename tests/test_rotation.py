"""Сквозные тесты ротации против фейкового UpCloud/Cloudflare."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TMP = Path(tempfile.mkdtemp(prefix="rotator-test-"))
os.environ["ROTATOR_CONFIG"] = str(TMP / "config.toml")
os.environ["ROTATOR_SECRETS"] = str(TMP / "secrets.env")
os.environ["ROTATOR_STATE"] = str(TMP / "state.json")

from rotator import log, modes, probes                        # noqa: E402
from rotator.clouddns import Cloudflare                       # noqa: E402
from rotator.config import Config, Secrets                    # noqa: E402
from rotator.engine import Engine                             # noqa: E402
from rotator.state import State                               # noqa: E402
from rotator.upcloud import UpCloud                           # noqa: E402
from tests.fake_api import FakeCloud                          # noqa: E402

log.setup("CRITICAL")

CONFIG = """
[vpn]
domain = "vpn.example.com"
probe_port = 443
control_port = 22
udp_probe_port = 0

[detector]
interval_sec = 1
fail_threshold = 2
tcp_timeout_sec = 0.2
sanity_targets = ["127.0.0.1:9"]

[rotation]
cooldown_hours = 0
max_per_day = 99
zone_rotation = ["fi-hel1", "de-fra1"]
wait_stop_sec = 5
wait_start_sec = 5
wait_storage_sec = 5
wait_service_sec = 1
"""


class Harness:
    """Собирает движок поверх фейкового облака."""

    def __init__(self, config_text: str = CONFIG):
        # Пути выставляем на каждом создании: тестовые модули импортируются
        # вместе и иначе делят один файл состояния.
        os.environ["ROTATOR_CONFIG"] = str(TMP / "config.toml")
        os.environ["ROTATOR_SECRETS"] = str(TMP / "secrets.env")
        os.environ["ROTATOR_STATE"] = str(TMP / "state.json")
        for name in ("config.toml", "secrets.env", "state.json", "rotations.jsonl"):
            Path(TMP / name).unlink(missing_ok=True)
        Path(TMP / "config.toml").write_text(config_text)

        self.cloud = FakeCloud()
        self.server_uuid, self.storage_uuid, self.ip = self.cloud.seed()

        self.cfg = Config()
        self.secrets = Secrets()
        for key, value in {
            "RELAY_URLS": "https://relay.test",
            "RELAY_KEY": "k",
            "TG_BOT_TOKEN": "1:x",
            "TG_ADMIN_ID": "1",
            "UPCLOUD_TOKEN": "ucat_test",
            "SERVER_UUID": self.server_uuid,
            "CF_TOKEN": "cftoken",
            "CF_ZONE_ID": "zone1",
            "CF_A_RECORD_ID": "rec-a",
            "CF_AAAA_RECORD_ID": "rec-aaaa",
        }.items():
            self.secrets.set(key, value)

        self.state = State()
        self.messages: list[str] = []
        self.engine = Engine(
            self.cfg, self.secrets, self.state,
            UpCloud(self.cloud, "ucat_test"),          # FakeCloud подменяет Relay
            Cloudflare(self.cloud, "cftoken"),
            self.messages.append,
        )

    def dns(self, record: str = "rec-a") -> str:
        return self.cloud.records[record]["content"]


def always_open(host, port, timeout):
    return True


def always_closed(host, port, timeout):
    return False


class RemovedModeTest(unittest.TestCase):
    """replace-ip убран: UpCloud не отдаёт свежий адрес на существующий интерфейс."""

    def setUp(self):
        self.h = Harness()
        self._orig = modes.tcp_open
        modes.tcp_open = always_open

    def tearDown(self):
        modes.tcp_open = self._orig

    def test_старый_режим_отвергается_с_объяснением(self):
        with self.assertRaises(modes.RotationError) as caught:
            self.h.engine.rotate("replace-ip", force=True)
        message = str(caught.exception)
        self.assertIn("убран", message)
        self.assertIn("копия сервера", message, "не предложена замена")

    def test_настоящий_upcloud_отвергает_mac_для_обычного_адреса(self):
        """Фейк повторяет боевой отказ — иначе такая ошибка снова проскочит в тестах."""
        from rotator.upcloud import UpCloudError
        with self.assertRaises(UpCloudError) as caught:
            self.h.engine.uc.assign_ip(server_uuid=self.h.server_uuid, mac="52:54:00:aa:00:01")
        self.assertIn("FLOATING_IP_NOT_AVAILABLE", str(caught.exception))

    def test_сбой_не_оставляет_сервер_выключенным(self):
        """Главное последствие того бага: сервер лежал, пока человек не заметил."""
        self.h.cloud.fail_on["POST /1.3/storage/%s/templatize" % self.h.storage_uuid] = 99
        with self.assertRaises(Exception):
            self.h.engine.rotate(modes.CLONE, force=True)
        self.assertEqual(self.h.cloud.servers[self.h.server_uuid]["state"], "started",
                         "сервер остался остановленным после сбоя")


class RecreateTest(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self._orig = modes.tcp_open
        modes.tcp_open = always_open

    def tearDown(self):
        modes.tcp_open = self._orig

    def test_пересоздание_в_той_же_зоне(self):
        old_uuid, old_ip = self.h.server_uuid, self.h.ip
        result = self.h.engine.rotate(modes.CLONE, force=True)

        self.assertNotEqual(result["new_ip"], old_ip)
        self.assertNotIn(old_uuid, self.h.cloud.servers, "старый сервер не удалён")
        new_uuid = self.h.secrets.get("SERVER_UUID")
        self.assertIn(new_uuid, self.h.cloud.servers)
        self.assertEqual(self.h.cloud.servers[new_uuid]["state"], "started")
        self.assertEqual(self.h.dns(), result["new_ip"])
        # По умолчанию образ не хранится: он тарифицируется, пока существует.
        self.assertEqual(self.h.state["templates"], [], "образ остался и будет тарифицироваться")
        leftovers = [s for s in self.h.cloud.storages.values() if s.get("type") == "template"]
        self.assertEqual(leftovers, [], f"в аккаунте остались образы: {leftovers}")

    def test_переезд_в_другую_зону(self):
        result = self.h.engine.rotate(modes.MOVE, zone="fi-hel1", force=True)
        new_uuid = self.h.secrets.get("SERVER_UUID")
        self.assertEqual(self.h.cloud.servers[new_uuid]["zone"], "fi-hel1")
        self.assertEqual(result["zone"], "fi-hel1")
        # Промежуточный клон подчищен, остаются только шаблоны.
        for storage in self.h.cloud.storages.values():
            self.assertNotIn("rotator-clone", storage["title"])

    def test_переезд_копирует_диск_а_не_шаблон(self):
        """Шаблон виден только в своей зоне — клонировать надо исходный диск."""
        self.h.engine.rotate(modes.MOVE, zone="fi-hel1", force=True)
        clones = [p for m, p in self.h.cloud.calls if p.endswith("/clone")]
        self.assertEqual(len(clones), 1, "клонирование прошло не один раз")
        self.assertIn(self.h.storage_uuid, clones[0],
                      "клонировали не исходный диск, а что-то другое")
        new_uuid = self.h.secrets.get("SERVER_UUID")
        self.assertEqual(self.h.cloud.servers[new_uuid]["zone"], "fi-hel1")

    def test_переезд_не_снимает_лишний_шаблон_в_своей_зоне(self):
        self.h.engine.rotate(modes.MOVE, zone="fi-hel1", force=True)
        templatized = [p for m, p in self.h.cloud.calls if p.endswith("/templatize")]
        self.assertEqual(len(templatized), 1,
                         "при переезде хватает одного шаблона — на той стороне")

    def test_запуск_идемпотентен_если_upcloud_поднял_сервер_сам(self):
        """Боевой случай: после templatize сервер уже started, и start падал 409."""
        self.h.cloud.autostart_after_templatize = True
        self.h.cloud.fail_on["POST /1.3/server"] = 99
        with self.assertRaises(Exception):
            self.h.engine.rotate(modes.CLONE, force=True)
        # Главное: восстановление не свалилось на SERVER_STATE_ILLEGAL.
        self.assertEqual(self.h.cloud.servers[self.h.server_uuid]["state"], "started")

    def test_сбой_создания_возвращает_старый_сервер_в_работу(self):
        old_uuid, old_ip = self.h.server_uuid, self.h.ip
        self.h.cloud.fail_on["POST /1.3/server"] = 99
        with self.assertRaises(Exception):
            self.h.engine.rotate(modes.CLONE, force=True)
        # Ничего не потеряно: сервер жив, работает, DNS не менялся.
        self.assertIn(old_uuid, self.h.cloud.servers)
        self.assertEqual(self.h.cloud.servers[old_uuid]["state"], "started")
        self.assertEqual(self.h.dns(), old_ip)

    def test_прерванная_ротация_доигрывается(self):
        """Обрыв после снятия шаблона: перезапуск должен закончить дело, а не начать заново."""
        self.h.cloud.fail_on["POST /1.3/server"] = 1
        with self.assertRaises(Exception):
            self.h.engine.rotate(modes.CLONE, force=True)
        pending = self.h.state["pending"]
        self.assertIsNotNone(pending, "незавершённая ротация не сохранена")
        self.assertTrue(pending["data"].get("template_uuid"), "шаблон не запомнен")

        result = self.h.engine.resume_pending()
        self.assertIsNotNone(result)
        self.assertIsNone(self.h.state["pending"])
        # Шаблон переиспользован, второй раз не снимался.
        templatize_calls = [p for m, p in self.h.cloud.calls if p.endswith("/templatize")]
        self.assertEqual(len(templatize_calls), 1, "шаблон снят повторно вместо переиспользования")


class DryRunTest(unittest.TestCase):
    """Репетиция должна вести себя как настоящая ротация во всём, кроме действий."""

    def setUp(self):
        self.h = Harness(CONFIG.replace("[vpn]", "dry_run = true\n\n[vpn]")
                               .replace("cooldown_hours = 0", "cooldown_hours = 6"))

    def test_ничего_не_трогает_но_включает_предохранители(self):
        old_ip = self.h.ip
        result = self.h.engine.rotate(modes.CLONE, force=True)

        self.assertTrue(result["dry_run"])
        # Сервер и адрес не тронуты.
        self.assertEqual(self.h.cloud.servers[self.h.server_uuid]["state"], "started")
        self.assertIn(old_ip, self.h.cloud.ips)
        self.assertEqual(self.h.dns(), old_ip, "DNS не должен меняться вхолостую")
        # Но cooldown теперь держит — иначе автоматика слала бы алерт каждую минуту.
        self.assertIn("cooldown", self.h.engine.guard() or "")
        self.assertEqual(self.h.state["fail_streak"], 0, "серия неудач не сброшена")

    def test_попадает_в_историю_с_пометкой(self):
        self.h.engine.rotate(modes.CLONE, force=True)
        self.assertEqual(self.h.state["history"][0]["to"], "(холостой прогон)")


class StuckPendingTest(unittest.TestCase):
    """Зависшая отметка о ротации не должна запирать бота насмерть."""

    def setUp(self):
        self.h = Harness()
        self._orig = modes.tcp_open
        modes.tcp_open = always_open

    def tearDown(self):
        modes.tcp_open = self._orig

    def test_ручной_запуск_сильнее_зависшей_отметки(self):
        self.h.state.set_pending(modes.CLONE, "cloning", old_ip="1.2.3.4")
        self.assertIn("незавершённая", self.h.engine.guard() or "")
        self.assertIsNone(self.h.engine.guard(force=True),
                          "ручной запуск заперт отметкой о прошлом сбое")
        result = self.h.engine.rotate(modes.CLONE, force=True)
        self.assertTrue(result["new_ip"])

    def test_неудачное_доигрывание_снимает_отметку(self):
        self.h.cloud.fail_on["POST /1.3/server"] = 99
        with self.assertRaises(Exception):
            self.h.engine.rotate(modes.CLONE, force=True)
        self.assertIsNotNone(self.h.state["pending"], "отметка не сохранена для доигрывания")

        said = []
        self.h.engine.notify = said.append
        self.h.engine.resume_pending()
        self.assertIsNone(self.h.state["pending"], "после неудачного доигрывания отметка осталась")
        self.assertTrue(any("снята" in s for s in said), "о снятии отметки не сообщили")


class TemplateCostTest(unittest.TestCase):
    """Образ диска тарифицируется, пока существует, — он не должен переживать ротацию."""

    def setUp(self):
        self.h = Harness()
        self._orig = modes.tcp_open
        modes.tcp_open = always_open

    def tearDown(self):
        modes.tcp_open = self._orig

    def test_точку_отката_можно_оставить_осознанно(self):
        h = Harness(CONFIG.replace("[rotation]", "[rotation]\nkeep_templates = 1"))
        h.engine.rotate(modes.CLONE, force=True)
        self.assertEqual(len(h.state["templates"]), 1, "осознанно оставленный образ исчез")

    def test_после_сбоя_образ_не_остаётся_навсегда(self):
        """Раньше неудачная ротация оставляла образ, и он тарифицировался молча."""
        self.h.cloud.fail_on["POST /1.3/server"] = 99
        with self.assertRaises(Exception):
            self.h.engine.rotate(modes.CLONE, force=True)
        # Образ сохранён для доигрывания, пока отметка висит.
        self.assertTrue(self.h.state["templates"], "образ потерян, доигрывать будет нечем")

        said = []
        self.h.engine.notify = said.append
        self.h.engine.resume_pending()                 # доиграть не выйдет — тот же сбой
        self.assertEqual(self.h.state["templates"], [], "образ остался после снятия отметки")

    def test_пока_висит_отметка_образ_не_трогаем(self):
        self.h.state.add_template("tpl-1", "nl-ams1")
        self.h.cloud.storages["tpl-1"] = {"uuid": "tpl-1", "state": "online", "size": 10,
                                          "tier": "standard", "title": "rotator-x",
                                          "type": "template", "zone": "nl-ams1"}
        self.h.state.set_pending(modes.CLONE, "creating", template_uuid="tpl-1")
        modes.cleanup_templates(self.h.engine.ctx(lambda _t: None))
        self.assertIn("tpl-1", self.h.cloud.storages, "образ удалён, хотя нужен для доигрывания")

    def test_осиротевшие_образы_находятся(self):
        self.h.cloud.storages["lost"] = {"uuid": "lost", "state": "online", "size": 10,
                                         "tier": "standard", "title": "rotator-amnezia-old",
                                         "type": "template", "zone": "nl-ams1"}
        found = modes.orphan_templates(self.h.engine.ctx(lambda _t: None))
        self.assertEqual([s["uuid"] for s in found], ["lost"])

    def test_чужие_образы_не_трогаются(self):
        self.h.cloud.storages["mine"] = {"uuid": "mine", "state": "online", "size": 10,
                                         "tier": "standard", "title": "my-own-golden-image",
                                         "type": "template", "zone": "nl-ams1"}
        found = modes.orphan_templates(self.h.engine.ctx(lambda _t: None))
        self.assertEqual(found, [], "ротатор полез в чужой образ")


class BackupTest(unittest.TestCase):
    """Эталонный снимок: страховка, которая переживает удаление старого сервера."""

    def setUp(self):
        self.h = Harness()
        self._orig = modes.tcp_open
        modes.tcp_open = always_open

    def tearDown(self):
        modes.tcp_open = self._orig

    def test_снимок_делается_до_остановки_сервера(self):
        self.h.engine.rotate(modes.CLONE, force=True)
        order = [f"{m} {p}" for m, p in self.h.cloud.calls]
        backup_at = next(i for i, c in enumerate(order) if c.endswith("/backup"))
        stop_at = next(i for i, c in enumerate(order) if c.endswith("/stop"))
        self.assertLess(backup_at, stop_at, "снимок снят после остановки, а не на лету")

    def test_эталон_переживает_удаление_старого_сервера(self):
        """Главная ловушка: backups=delete уничтожил бы снимок вместе с диском."""
        self.h.engine.rotate(modes.CLONE, force=True)
        kept = self.h.state["backups"]
        self.assertEqual(len(kept), 1, "эталон не сохранён")
        self.assertIn(kept[0]["uuid"], self.h.cloud.storages,
                      "снимок удалён вместе со старым сервером")
        self.assertEqual(self.h.cloud.storages[kept[0]["uuid"]]["type"], "backup")

    def test_образ_удаляется_а_снимок_остаётся(self):
        self.h.engine.rotate(modes.CLONE, force=True)
        kinds = [s.get("type") for s in self.h.cloud.storages.values()]
        self.assertNotIn("template", kinds, "образ остался и тарифицируется")
        self.assertIn("backup", kinds, "снимок не сохранился")

    def test_хранится_только_заданное_число_снимков(self):
        self.h.engine.rotate(modes.CLONE, force=True)
        first = self.h.state["backups"][0]["uuid"]
        self.h.state.update(last_rotation_ts=0)
        self.h.engine.rotate(modes.CLONE, force=True)
        self.assertEqual(len(self.h.state["backups"]), 1, "снимки копятся")
        self.assertNotIn(first, self.h.cloud.storages, "старый снимок не удалён")

    def test_без_снимков_ничего_не_тарифицируется(self):
        h = Harness(CONFIG.replace("[rotation]", "[rotation]\nkeep_backups = 0"))
        modes.tcp_open = always_open
        h.engine.rotate(modes.CLONE, force=True)
        self.assertEqual(h.state["backups"], [])
        leftovers = [s for s in h.cloud.storages.values() if s.get("type") in ("backup", "template")]
        self.assertEqual(leftovers, [], f"что-то осталось: {leftovers}")

    def test_снимок_можно_отключить(self):
        h = Harness(CONFIG.replace("[rotation]", "[rotation]\nbackup_before_rotation = false"))
        modes.tcp_open = always_open
        h.engine.rotate(modes.CLONE, force=True)
        self.assertEqual([c for m, c in h.cloud.calls if c.endswith("/backup")], [])

    def test_сбой_снимка_не_останавливает_ротацию(self):
        """Страховка полезна, но её отсутствие не повод оставлять адрес заблокированным."""
        self.h.cloud.fail_on[f"POST /1.3/storage/{self.h.storage_uuid}/backup"] = 99
        said = []
        self.h.engine.notify = said.append
        result = self.h.engine.rotate(modes.CLONE, force=True)
        self.assertTrue(result["new_ip"], "ротация не прошла из-за неудачного снимка")
        self.assertTrue(any("Backup не удался" in s for s in said))

    def test_осиротевшие_снимки_находятся(self):
        self.h.cloud.storages["lost"] = {"uuid": "lost", "state": "online", "size": 10,
                                         "title": "rotator-backup-old", "type": "backup",
                                         "zone": "nl-ams1", "origin": "gone"}
        found = modes.orphan_backups(self.h.engine.ctx(lambda _t: None))
        self.assertEqual([s["uuid"] for s in found], ["lost"])


class SshKeyTest(unittest.TestCase):
    """В UpCloud нет хранилища ключей — ключ передаётся строкой при создании."""

    def setUp(self):
        self.h = Harness()
        self._orig = modes.tcp_open
        modes.tcp_open = always_open

    def tearDown(self):
        modes.tcp_open = self._orig

    def test_явно_заданный_ключ_уходит_в_новый_сервер(self):
        self.h.secrets.set("SSH_PUBKEY", "ssh-ed25519 AAAAC3NzaTEST user@host")
        self.h.engine.rotate(modes.CLONE, force=True)
        created = [c for c in self.h.cloud.calls if c == ("POST", "/1.3/server")]
        self.assertTrue(created, "сервер не создавался")
        self.assertEqual(self.h.cloud.last_server_spec["login_user"]["ssh_keys"]["ssh_key"],
                         ["ssh-ed25519 AAAAC3NzaTEST user@host"])

    def test_ключ_подбирается_рядом_с_приватным(self):
        private = Path(TMP / "id_test")
        private.write_text("private")
        Path(str(private) + ".pub").write_text("ssh-ed25519 AAAAC3NzaCOMPANION user@host\n")
        self.h.secrets.set("SSH_KEY_PATH", str(private))
        self.assertEqual(modes.resolve_pubkey(self.h.secrets),
                         "ssh-ed25519 AAAAC3NzaCOMPANION user@host")

    def test_без_ключа_сервер_всё_равно_создаётся_но_с_предупреждением(self):
        said = []
        self.h.engine.notify = said.append
        self.h.engine.rotate(modes.CLONE, force=True)
        self.assertNotIn("login_user", self.h.cloud.last_server_spec,
                         "передан пустой login_user")
        self.assertTrue(any("SSH-ключ не задан" in s for s in said),
                        "о рисках доступа не предупредили")


class CostsTest(unittest.TestCase):
    """Цены UpCloud приходят в сотых долях валюты за час."""

    def test_пересчёт_в_месяц(self):
        from rotator.costs import monthly
        # Сверено с публичным прайсом UpCloud по трём позициям.
        self.assertAlmostEqual(monthly(2.2321), 16.29, places=1)   # план 1xCPU-2GB
        self.assertAlmostEqual(monthly(0.3), 2.19, places=2)       # IPv4
        self.assertAlmostEqual(monthly(0.028, 10), 2.04, places=1) # 10 ГБ maxiops

    def test_разбивка_по_реальному_аккаунту(self):
        from rotator import costs
        h = Harness()
        server = h.cloud.servers[h.server_uuid]
        server["plan"] = "STARTER-1xCPU-1GB"
        # Шаблон, оставшийся от прошлой ротации, — он и тарифицируется.
        h.cloud.storages["tpl"] = {"uuid": "tpl", "state": "online", "size": 10,
                                   "tier": "standard", "title": "rotator-…",
                                   "type": "template", "zone": "nl-ams1"}
        result = costs.estimate(
            prices=h.engine.uc.prices(), currency="EUR", server=server,
            storages=list(h.cloud.storages.values()),
            ip_addresses=h.engine.uc.ip_addresses(), template_uuids={"tpl"},
        )
        names = [line.what for line in result.lines]
        self.assertIn("Сервер", names)
        self.assertIn("Шаблон диска", names, "шаблон не попал в расходы")
        self.assertEqual(result.unknown, [], f"что-то не посчиталось: {result.unknown}")
        # Диск самого сервера входит в план и отдельной строкой идти не должен.
        self.assertEqual(names.count("Отдельный диск"), 0)
        self.assertGreater(result.standing, 0)
        self.assertGreater(result.transient, 0, "второй сервер при ротации не учтён")

    def test_плавающий_адрес_считается_платным(self):
        from rotator import costs
        h = Harness()
        h.cloud.ips["203.0.113.99"] = h.server_uuid
        h.cloud.floating.add("203.0.113.99")
        result = costs.estimate(
            prices=h.engine.uc.prices(), currency="EUR",
            server=h.cloud.servers[h.server_uuid],
            storages=[], ip_addresses=h.engine.uc.ip_addresses(), template_uuids=set(),
        )
        self.assertTrue(any("203.0.113.99" in line.detail for line in result.lines),
                        "плавающий адрес не попал в расходы")


class UdpProbeTest(unittest.TestCase):
    """Бот и ответчик на сервере (panel/udp-probe.py) говорят на одном языке."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        import socket
        import threading
        spec = importlib.util.spec_from_file_location(
            "udp_probe", Path(__file__).resolve().parent.parent / "panel" / "udp-probe.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        mod.PORT = cls.port
        threading.Thread(target=mod.serve, daemon=True).start()
        time.sleep(0.3)

    def test_ответчик_отвечает_боту(self):
        self.assertTrue(probes.udp_answers("127.0.0.1", self.port, 1.0))

    def test_молчащий_порт_это_закрыто(self):
        self.assertFalse(probes.udp_answers("127.0.0.1", self.port + 1 if self.port < 65535 else 1, 0.6))

    def test_проба_по_udp_вместо_443(self):
        cfg = {"detector": {"tcp_timeout_sec": 1.0, "sanity_targets": ["127.0.0.1:9"], "deep_probe": False},
               "vpn": {"probe_port": 443, "control_port": 0, "udp_probe_port": self.port}}
        prober = probes.Prober(cfg, lambda: "started")
        with mock.patch.object(probes, "tcp_open", return_value=True):
            result = prober.run("127.0.0.1")
        self.assertTrue(result.work_port)
        self.assertEqual(result.work_label, f"UDP {self.port}")
        self.assertEqual(result.verdict, probes.OK)


class VerdictTest(unittest.TestCase):
    """Отличать блок адреса от блока порта — то, ради чего детектор вообще нужен."""

    def setUp(self):
        self.h = Harness()

    def probe_with(self, work, control, state="started", reality=None):
        result = probes.ProbeResult(
            sanity=True, ip="203.0.113.9", work_port=work, control_port=control,
            server_state=state, reality=reality
        )
        result.verdict, result.confident = probes.Prober._verdict(result)
        return result

    def test_оба_порта_закрыты_это_блок_адреса(self):
        result = self.probe_with(False, False)
        self.assertEqual(result.verdict, probes.IP_BLOCKED)
        self.assertIn(result.verdict, probes.ROTATABLE)

    def test_рабочий_закрыт_контрольный_открыт_это_блок_порта(self):
        result = self.probe_with(False, True)
        self.assertEqual(result.verdict, probes.PORT_BLOCKED)
        self.assertNotIn(result.verdict, probes.ROTATABLE, "ротация не должна запускаться")

    def test_порт_открыт_но_сессия_рвётся_это_фингерпринт(self):
        result = self.probe_with(True, True, reality=False)
        self.assertEqual(result.verdict, probes.FINGERPRINT_BLOCKED)
        self.assertNotIn(result.verdict, probes.ROTATABLE)

    def test_сервер_не_запущен_это_не_блокировка(self):
        result = self.probe_with(False, False, state="stopped")
        self.assertEqual(result.verdict, probes.SERVER_DOWN)
        self.assertNotIn(result.verdict, probes.ROTATABLE)

    def test_пустой_адрес_это_не_блокировка(self):
        result = probes.ProbeResult(sanity=True, ip="", work_port=False, control_port=False)
        result.verdict, result.confident = probes.Prober._verdict(result)
        self.assertEqual(result.verdict, probes.UNKNOWN)
        self.assertNotIn(result.verdict, probes.ROTATABLE)

    def test_без_контрольного_порта_уверенности_нет(self):
        result = self.probe_with(False, None)
        self.assertEqual(result.verdict, probes.IP_BLOCKED)
        self.assertFalse(result.confident)


class GuardTest(unittest.TestCase):
    def test_cooldown_и_дневной_лимит_держат_ротацию(self):
        h = Harness(CONFIG.replace("cooldown_hours = 0", "cooldown_hours = 6")
                          .replace("max_per_day = 99", "max_per_day = 1"))
        modes.tcp_open = always_open
        try:
            h.engine.rotate(modes.CLONE, force=True)
            self.assertIn("cooldown", h.engine.guard() or "")
            with self.assertRaises(modes.RotationError):
                h.engine.rotate(modes.CLONE)
            # force снимает мягкий предохранитель.
            self.assertIsNone(h.engine.guard(force=True))
        finally:
            modes.tcp_open = probes.tcp_open

    def test_пауза_блокирует_автоматику_но_не_ручной_запуск(self):
        h = Harness()
        h.state["paused"] = True
        self.assertIn("на паузе", h.engine.guard() or "")
        self.assertIsNone(h.engine.guard(force=True))


class EscalationTest(unittest.TestCase):
    """Лестница: сначала адрес, потом зона, потом руки."""

    def setUp(self):
        self.h = Harness()

    def test_первая_блокировка_меняет_адрес(self):
        mode, zone = self.h.engine.choose()
        self.assertEqual(mode, modes.CLONE)
        self.assertEqual(zone, "")

    def test_быстрый_повтор_переезжает_в_другую_зону(self):
        self.h.state.record_rotation(modes.CLONE, "1.1.1.1", "2.2.2.2", "nl-ams1", "auto")
        mode, zone = self.h.engine.choose()
        self.assertEqual(mode, modes.MOVE)
        self.assertEqual(zone, "fi-hel1")

    def test_сохранённый_устаревший_режим_не_ломает_автоматику(self):
        self.h.state["mode"] = "replace-ip"
        mode, _ = self.h.engine.choose()
        self.assertIn(mode, modes.ALL_MODES, "устаревший режим вернулся из choose()")

    def test_переезду_подставляется_локация(self):
        self.h.state["mode"] = modes.MOVE
        mode, zone = self.h.engine.choose()
        self.assertEqual(mode, modes.MOVE)
        self.assertTrue(zone, "переезд без локации не стартует")

    def test_после_переезда_эскалировать_некуда(self):
        self.h.state.record_rotation(modes.MOVE, "1.1.1.1", "2.2.2.2", "fi-hel1", "auto")
        mode, _ = self.h.engine.choose()
        self.assertEqual(mode, "", "должен требовать человека, а не жечь адреса дальше")


if __name__ == "__main__":
    unittest.main(verbosity=2)
