"""Подписка sing-box из генератора: куда что идёт.

Запускается настоящий subs/worker.js под node с подставными списками, и по
готовому конфигу проверяется, куда пойдёт адрес, домен или приложение — тем же
порядком правил, что у sing-box: первое подходящее правило решает. Нужен node
(переменная NODE или node в PATH); на medbot его нет, там тест пропускается.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = os.environ.get("NODE") or shutil.which("node")
UUID = "11111111-2222-3333-4444-555555555555"

# Списки, которые «отдают» источники. Домены и сети — как у opencck, по 20+
# строк, иначе генератор сочтёт список подозрительно коротким и возьмёт запасной.
RU_DOMAINS = ["ozon.com", "vk.com", "userapi.com", "yandex.net", "wildberries.kz"] + \
             [f"svc{i}.example-ru.com" for i in range(20)]
RU_CIDR = ["95.163.0.0/16", "87.250.224.0/19"] + [f"10.{i}.0.0/16" for i in range(1, 21)]
BLOCKED = ["blocked-news.ru", "torrents.su", "rutracker.org", "youtube.com", "x.com", "linkedin.com"]

HARNESS = """
import worker from "./worker.mjs";
const lists = JSON.parse(process.argv[2]);
globalThis.fetch = async (url) => {
  for (const [part, text] of Object.entries(lists)) {
    if (String(url).includes(part)) return new Response(text);
  }
  return new Response("", { status: 500 });
};
const env = { VPN_HOST: "vpn.example.net", VPN_HY2_PORT: "39443", VPN_HY2_OBFS: "obfs" };
const answer = await worker.fetch(new Request("https://sub.example/sub/%s"), env);
process.stdout.write(await answer.text());
""" % UUID

# Браузеры в обход VPN нельзя: через них открывают заблокированное.
BROWSERS = {"com.android.chrome", "org.mozilla.firefox", "com.yandex.browser", "ru.yandex.searchplugin",
            "com.opera.browser", "com.opera.mini.native", "com.brave.browser", "com.microsoft.emmx",
            "com.sec.android.app.sbrowser", "com.duckduckgo.mobile.android", "com.vivaldi.browser",
            "com.kiwibrowser.browser", "org.torproject.torbrowser", "ru.mail.browser", "com.UCMobile.intl"}


def build_config() -> dict:
    with tempfile.TemporaryDirectory(prefix="worker-") as tmp:
        shutil.copy(ROOT / "subs/worker.js", Path(tmp) / "worker.mjs")
        (Path(tmp) / "harness.mjs").write_text(HARNESS)
        lists = {"data=domains": "\n".join(RU_DOMAINS), "data=cidr4": "\n".join(RU_CIDR),
                 "itdoginfo": "\n".join(BLOCKED), "antifilter": "\n".join(BLOCKED)}
        done = subprocess.run([NODE, "harness.mjs", json.dumps(lists)], cwd=tmp,
                              capture_output=True, text=True, timeout=60, check=True)
    return json.loads(done.stdout)


def matches(rule: dict, domain: str | None, ip: str | None, package: str | None) -> bool:
    """Одно правило sing-box: домены и сети — через «или», остальное — через «и»."""
    if "package_name" in rule and package not in rule["package_name"]:
        return False
    target = [k for k in ("domain", "domain_suffix", "ip_cidr", "ip_is_private") if k in rule]
    if not target:
        return "package_name" in rule
    if domain and (domain in rule.get("domain", []) or any(domain.endswith(s) for s in rule.get("domain_suffix", []))):
        return True
    if ip:
        addr = ipaddress.ip_address(ip)
        if rule.get("ip_is_private") and addr.is_private:
            return True
        if any(addr in ipaddress.ip_network(n) for n in rule.get("ip_cidr", [])):
            return True
    return False


def route(cfg: dict, domain: str | None = None, ip: str | None = None, package: str | None = None) -> str:
    for rule in cfg["route"]["rules"]:
        if rule.get("action") == "route" and matches(rule, domain, ip, package):
            return rule["outbound"]
    return cfg["route"]["final"]


def dns(cfg: dict, domain: str, package: str | None = None) -> str:
    for rule in cfg["dns"]["rules"]:
        if "query_type" in rule and set(rule) <= {"query_type", "action", "server"}:
            return rule["server"]                       # всё остальное — fake-IP
        if matches(rule, domain, None, package):
            return rule["server"]
    return cfg["dns"]["final"]


@unittest.skipUnless(NODE, "нет node — генератор подписок проверить нечем")
class SubscriptionRoutingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = build_config()
        cls.apps = cls.cfg["inbounds"][0]["exclude_package"]

    def test_российские_приложения_вне_туннеля_и_вторым_рубежом(self):
        rules = self.cfg["route"]["rules"]
        package_rules = [r for r in rules if "package_name" in r]
        self.assertEqual(len(package_rules), 1)
        self.assertEqual(package_rules[0]["package_name"], self.apps,
                         "списки exclude_package и правила маршрута разошлись")
        # Второй рубеж — раньше всего, что может отправить в туннель или отказать.
        quic = next(i for i, r in enumerate(rules) if r.get("protocol") == "quic")
        self.assertLess(rules.index(package_rules[0]), quic)
        for app in ("ru.ozon.app.android", "com.wildberries.ru", "com.avito.android", "ru.oneme.app",
                    "com.vkontakte.android", "ru.rostel", "ru.sberbankmobile"):
            self.assertIn(app, self.apps)
            # Даже заграничный адрес из такого приложения — напрямую.
            self.assertEqual(route(self.cfg, domain="www.google.com", package=app), "direct", app)
            self.assertEqual(dns(self.cfg, "www.google.com", package=app), "dns-direct", app)

    def test_имена_пакетов_правильные_без_дублей_и_без_браузеров(self):
        self.assertEqual(len(self.apps), len(set(self.apps)), "дубли в BYPASS_APPS")
        for app in self.apps:
            self.assertRegex(app, r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
        self.assertFalse(BROWSERS & set(self.apps), "браузер в обходе VPN")

    def test_сервисы_мой_ip_напрямую(self):
        for host in ("api.ipify.org", "ipinfo.io", "ifconfig.me", "checkip.amazonaws.com", "whoer.net"):
            self.assertEqual(route(self.cfg, domain=host), "direct", host)
            self.assertEqual(dns(self.cfg, host), "dns-direct", host)
        # Точный хост, а не вся зона: остальной Amazon — как и был, через VPN.
        self.assertEqual(route(self.cfg, domain="s3.amazonaws.com"), "proxy")

    def test_остальное_как_раньше(self):
        cases = [("youtube.com", None, "proxy"), ("chatgpt.com", None, "proxy"),
                 ("ozon.ru", None, "direct"), ("www.ozon.com", None, "direct"),
                 ("blocked-news.ru", None, "proxy"),          # заблокированное в .ru — через VPN
                 ("rutracker.org", None, "proxy"),
                 (None, "95.163.10.10", "direct"), (None, "8.8.8.8", "proxy"),
                 (None, "192.168.1.1", "direct")]
        for domain, ip, want in cases:
            self.assertEqual(route(self.cfg, domain=domain, ip=ip), want, domain or ip)
        self.assertEqual(dns(self.cfg, "youtube.com"), "dns-fake")
        self.assertEqual(dns(self.cfg, "ozon.ru"), "dns-direct")
        self.assertEqual(self.cfg["route"]["final"], "proxy")

    def test_ни_одного_пустого_правила(self):
        """Пустое поле правила sing-box считает ошибкой и не запускается."""
        for section in (self.cfg["route"]["rules"], self.cfg["dns"]["rules"]):
            for rule in section:
                for key, value in rule.items():
                    if isinstance(value, list):
                        self.assertTrue(value, f"пустое {key} в {rule}")


class IpCheckListTest(unittest.TestCase):
    """Без node: список «мой IP» не должен уводить напрямую целые зоны."""

    def test_только_точные_хосты(self):
        src = (ROOT / "subs/worker.js").read_text()
        body = re.search(r"const IP_CHECK_DOMAINS = \[(.*?)\];", src, re.S).group(1)
        hosts = re.findall(r'"([^"]+)"', body)
        self.assertGreater(len(hosts), 10)
        wide = {"amazonaws.com", "cloudflare.com", "google.com", "yandex.ru", "com", "net", "org", "io"}
        for host in hosts:
            self.assertNotIn(host, wide)
            self.assertIn(".", host)
            self.assertEqual(host, host.lower())


if __name__ == "__main__":
    unittest.main()
