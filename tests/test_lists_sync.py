"""Списки маршрутизации в генераторе: синхронизация, хранилище, админка.

Настоящий subs/worker.js под node; хранилище KV — словарь в памяти, источники
отвечают тем, что задал тест. Проверяется то, на чём это сломалось бы в жизни:
подписка из хранилища та же, что и без него; плохой ответ источника не
затирает рабочий список; чужая подпись не проходит; подпись помощника
panel/lists-admin.py воркер принимает. Нужен node (NODE или node в PATH).
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = os.environ.get("NODE") or shutil.which("node")
KEY = "test-admin-key"
UUID = "11111111-2222-3333-4444-555555555555"

HARNESS = r"""
import worker from "./worker.mjs";
const { steps, kv: kvInit } = JSON.parse(process.argv[2]);
const store = new Map(Object.entries(kvInit || {}));
const LISTS = {
  async get(key, opts) {
    if (!store.has(key)) return null;
    const v = store.get(key);
    return opts && opts.type === "json" ? JSON.parse(v) : v;
  },
  async put(key, value) { store.set(key, value); },
};
let texts = {};
globalThis.fetch = async (url) => {
  for (const [part, answer] of Object.entries(texts)) {
    if (String(url).includes(part)) {
      if (answer === null) throw new Error("connection refused");
      if (typeof answer === "object") return new Response(answer.body || "", { status: answer.status });
      return new Response(answer);
    }
  }
  return new Response("", { status: 500 });
};
const enc = (s) => new TextEncoder().encode(s);
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
async function signed(method, path, body, key) {
  const t = String(Math.floor(Date.now() / 1000));
  const msg = `${t}\n${method}\n${path}\n${hex(await crypto.subtle.digest("SHA-256", enc(body)))}`;
  const k = await crypto.subtle.importKey("raw", enc(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return { "x-admin-time": t, "x-admin-sign": hex(await crypto.subtle.sign("HMAC", k, enc(msg))) };
}
const out = [];
for (const step of steps) {
  const env = { VPN_HOST: "vpn.example.net", VPN_HY2_PORT: "39443", VPN_HY2_OBFS: "obfs",
                ADMIN_KEY: "%KEY%", ...(step.env || {}) };
  if (!step.nokv) env.LISTS = LISTS;
  if (step.op === "texts") { texts = step.texts; out.push(null); continue; }
  if (step.op === "cron") {
    const waits = [];
    await worker.scheduled({}, env, { waitUntil: (p) => waits.push(p) });
    await Promise.all(waits);
    out.push(null); continue;
  }
  const body = step.raw !== undefined ? step.raw : (step.body ? JSON.stringify(step.body) : "");
  let headers = step.headers || {};
  if (step.sign) headers = { ...headers, ...(await signed(step.method || "GET", step.path, body, step.sign)) };
  const req = new Request("https://origin.example" + step.path,
                          { method: step.method || "GET", headers, body: step.method === "POST" ? body : undefined });
  const res = await worker.fetch(req, env);
  const text = await res.text();
  let data = text;
  try { data = JSON.parse(text); } catch (e) {}
  out.push({ status: res.status, data, headers: Object.fromEntries(res.headers) });
}
process.stdout.write(JSON.stringify({ out, kv: Object.fromEntries(store) }));
""".replace("%KEY%", KEY)

RU = "\n".join(["ozon.com", "vk.com", "wildberries.kz"] + [f"svc{i}.example-ru.com" for i in range(25)])
CIDR = "\n".join(["95.163.0.0/16"] + [f"10.{i}.0.0/16" for i in range(1, 25)])
BLOCKED = "\n".join(["blocked-news.ru", "torrents.su", "rutracker.org", "youtube.com", "x.com", "linkedin.com"])
GOOD = {"data=domains": RU, "data=cidr4": CIDR, "itdoginfo": BLOCKED, "antifilter": BLOCKED}


def run(steps: list[dict], kv: dict | None = None) -> dict:
    with tempfile.TemporaryDirectory(prefix="lists-") as tmp:
        shutil.copy(ROOT / "subs/worker.js", Path(tmp) / "worker.mjs")
        (Path(tmp) / "harness.mjs").write_text(HARNESS)
        done = subprocess.run([NODE, "harness.mjs", json.dumps({"steps": steps, "kv": kv or {}})], cwd=tmp,
                              capture_output=True, text=True, timeout=60)
    if done.returncode:
        raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout)


def load_lists_admin():
    spec = importlib.util.spec_from_file_location("lists_admin", ROOT / "panel/lists-admin.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SUB = {"path": f"/sub/{UUID}"}


@unittest.skipUnless(NODE, "нет node — генератор подписок проверить нечем")
class ListsSyncTest(unittest.TestCase):
    def test_подписка_из_хранилища_та_же_что_без_него(self):
        """Переход на хранилище не должен менять ни одного правила у людей."""
        got = run([{"op": "texts", "texts": GOOD}, {**SUB, "nokv": True}, {"op": "cron"}, SUB])
        live, stored = got["out"][1], got["out"][3]
        self.assertIn("mode=live", live["headers"]["x-lists"])
        self.assertIn("mode=kv", stored["headers"]["x-lists"])
        self.assertEqual(live["data"], stored["data"])

    def test_синхронизация_пишет_источники_и_итог(self):
        got = run([{"op": "texts", "texts": GOOD}, {"op": "cron"}, {"path": "/health"}])
        kv = got["kv"]
        for sid in ("opencck-domains", "opencck-cidr", "itdoginfo", "antifilter"):
            rec = json.loads(kv["src:" + sid])
            self.assertEqual(rec["state"], "live", sid)
            self.assertTrue(rec["items"], sid)
        compiled = json.loads(kv["compiled"])
        self.assertEqual(compiled["blocked"], ["blocked-news.ru", "torrents.su"])
        health = got["out"][2]["data"]
        self.assertTrue(health["ok"])
        self.assertEqual(health["mode"], "kv")
        self.assertEqual(health["problems"], [])
        self.assertEqual(health["domains"]["count"], 28)      # старые поля для vpnctl и сторожа на месте
        self.assertEqual(json.loads(kv["sync:last"])["trigger"], "cron")

    def test_сбой_источника_не_затирает_рабочий_список(self):
        for bad, why in ((None, "недоступен"), ({"status": 503}, "HTTP 503"), ("", "короткий"),
                         ("<html>garbage</html>\n" * 50, "короткий")):
            broken = {**GOOD, "data=domains": bad}
            got = run([{"op": "texts", "texts": GOOD}, {"op": "cron"},
                       {"op": "texts", "texts": broken}, {"op": "cron"}, SUB, {"path": "/health"}])
            rec = json.loads(got["kv"]["src:opencck-domains"])
            self.assertEqual(rec["state"], "kept", why)
            self.assertEqual(rec["count"], 28, why)
            self.assertTrue(rec["error"], why)
            sub = got["out"][4]["data"]
            ru_rule = sub["route"]["rules"][-1]
            self.assertIn("ozon.com", ru_rule["domain"], f"{why}: рабочий список затёрт")
            health = got["out"][5]["data"]
            self.assertFalse(health["ok"], why)
            self.assertEqual([p["id"] for p in health["problems"]], ["opencck-domains"], why)

    def test_резкое_сокращение_принимается_за_сбой(self):
        short = "\n".join([f"svc{i}.example-ru.com" for i in range(21)])     # 21 < 28 * 0.5? нет — 21 ≥ 14
        shorter = {**GOOD, "data=cidr4": "\n".join(f"10.{i}.0.0/16" for i in range(1, 22))}
        got = run([{"op": "texts", "texts": GOOD}, {"op": "cron"},
                   {"op": "texts", "texts": {**GOOD, "data=domains": short}}, {"op": "cron"}])
        self.assertEqual(json.loads(got["kv"]["src:opencck-domains"])["state"], "live")
        # 25 сетей → 21: меньше половины не стало — принимается; а 25 → 10 — нет.
        many = {**GOOD, "data=cidr4": "\n".join(f"10.{i}.0.0/16" for i in range(1, 51))}
        got = run([{"op": "texts", "texts": many}, {"op": "cron"}, {"op": "texts", "texts": shorter}, {"op": "cron"}])
        rec = json.loads(got["kv"]["src:opencck-cidr"])
        self.assertEqual(rec["state"], "kept")
        self.assertEqual(rec["count"], 50)
        self.assertIn("сократился", rec["error"])

    def test_итог_синхронизации_считает_добавленное_и_убранное(self):
        more = RU.replace("vk.com", "vk.ru.example.com") + "\nnew-one.example.com"
        got = run([{"op": "texts", "texts": GOOD}, {"op": "cron"},
                   {"op": "texts", "texts": {**GOOD, "data=domains": more}},
                   {"method": "POST", "path": "/admin/sync", "body": {"ids": ["opencck-domains"]}, "sign": KEY}])
        res = got["out"][3]
        self.assertEqual(res["status"], 200)
        [r] = res["data"]["results"]
        self.assertEqual((r["id"], r["added"], r["removed"]), ("opencck-domains", 2, 1))
        self.assertEqual(res["data"]["trigger"], "admin")

    def test_откат_одной_переменной(self):
        got = run([{"op": "texts", "texts": GOOD}, {"op": "cron"}, {**SUB, "env": {"LISTS_MODE": "builtin"}}])
        self.assertIn("mode=live", got["out"][2]["headers"]["x-lists"])

    def test_чужая_подпись_не_проходит(self):
        steps = [{"path": "/admin/state"}, {"path": "/admin/state", "sign": "wrong-key"},
                 {"path": "/admin/state", "headers": {"x-admin-time": "1000000000", "x-admin-sign": "00"}},
                 {"path": "/admin/state", "sign": KEY, "env": {"ADMIN_KEY": ""}},
                 {"path": "/admin/state", "sign": KEY}]
        got = run(steps)
        self.assertEqual([o["status"] for o in got["out"]], [404, 404, 404, 404, 200])

    def test_подпись_помощника_принимает_воркер(self):
        """Формула подписи в panel/lists-admin.py и в worker.js — одна и та же."""
        helper = load_lists_admin()
        body = json.dumps({"ids": ["itdoginfo"]}).encode()
        headers = helper.sign(KEY, "POST", "/admin/sync", body, int(time.time()))
        got = run([{"op": "texts", "texts": GOOD},
                   {"method": "POST", "path": "/admin/sync", "raw": body.decode(), "headers": headers},
                   {"path": "/admin/state", "headers": helper.sign(KEY, "GET", "/admin/state", b"")}])
        self.assertEqual(got["out"][1]["status"], 200, got["out"][1]["data"])
        state = got["out"][2]["data"]
        self.assertEqual(state["schedule"]["cron"], "23 */6 * * *")
        self.assertEqual(len(state["apps"]), 80)
        self.assertEqual({s["id"]: s["state"] for s in state["sources"]}["itdoginfo"], "live")
        self.assertEqual({s["id"]: s["state"] for s in state["sources"]}["opencck-domains"], "never")

    def test_записи_для_админки(self):
        got = run([{"op": "texts", "texts": GOOD}, {"op": "cron"}, {"path": "/admin/entries", "sign": KEY}])
        data = got["out"][2]["data"]
        self.assertIn("ozon.com", data["items"]["opencck-domains"])
        self.assertEqual(data["blocked_effective"], ["blocked-news.ru", "torrents.su"])
        self.assertIn(".ru", data["builtin"]["ru_tlds"])
        self.assertIn(["ru.ozon.app.android", "Ozon"], data["apps"])

    def test_ip_через_vpn_попадают_только_в_маршруты(self):
        compiled = {"domains": ["ozon.com"], "cidr": ["95.163.0.0/16"], "blocked": [],
                    "blocked_cidr": ["95.163.10.0/24"], "fallback": False, "at": 1}
        got = run([SUB], kv={"compiled": json.dumps(compiled)})
        cfg = got["out"][0]["data"]
        proxy = [r for r in cfg["route"]["rules"] if r.get("outbound") == "proxy"]
        self.assertEqual(proxy, [{"ip_cidr": ["95.163.10.0/24"], "action": "route", "outbound": "proxy"}])
        self.assertFalse(any("ip_cidr" in r for r in cfg["dns"]["rules"]))
        self.assertTrue(all(v for r in cfg["route"]["rules"] for v in r.values() if isinstance(v, list)))

    def test_метка_версии(self):
        got = run([{"path": "/health", "env": {"WORKER_VERSION": "abc123"}}, {"op": "texts", "texts": GOOD},
                   {**SUB, "env": {"WORKER_VERSION": "abc123"}}])
        self.assertEqual(got["out"][0]["headers"]["x-worker-version"], "abc123")
        self.assertEqual(got["out"][2]["headers"]["x-worker-version"], "abc123")


class ListsAdminHelperTest(unittest.TestCase):
    """panel/lists-admin.py — без сети и без node."""

    def setUp(self):
        self.m = load_lists_admin()

    def test_подпись_зависит_от_всего_запроса(self):
        base = self.m.sign("k", "GET", "/admin/state", b"", 1_800_000_000)
        self.assertEqual(base["x-admin-time"], "1800000000")
        for other in (self.m.sign("k2", "GET", "/admin/state", b"", 1_800_000_000),
                      self.m.sign("k", "POST", "/admin/state", b"", 1_800_000_000),
                      self.m.sign("k", "GET", "/admin/entries", b"", 1_800_000_000),
                      self.m.sign("k", "GET", "/admin/state", b"{}", 1_800_000_000),
                      self.m.sign("k", "GET", "/admin/state", b"", 1_800_000_001)):
            self.assertNotEqual(base["x-admin-sign"], other["x-admin-sign"])

    def test_мусор_в_аргументах_отбивается(self):
        for argv in (["x", "sync", "../etc"], ["x", "sync", "a;rm"], ["x", "drop"], ["x", "state", "extra"]):
            with self.assertRaises(SystemExit):
                self.m.main(argv)


class WatchdogListsVerdictTest(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("watchdog", ROOT / "panel/watchdog.py")
        self.w = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.w)

    def test_новый_ответ(self):
        self.assertEqual(self.w.lists_verdict({"problems": [], "domains": {"source": "live"}}), ("свежие", ""))
        line, alarm = self.w.lists_verdict({"problems": [{"id": "itdoginfo", "title": "itdoginfo",
                                                          "error": "HTTP 503"}], "domains": {"source": "live"}})
        self.assertIn("itdoginfo: HTTP 503", line)
        self.assertIn("последняя хорошая версия", alarm)

    def test_старый_ответ(self):
        line, alarm = self.w.lists_verdict({"domains": {"source": "fallback"}, "cidr": {"source": "live"},
                                            "blocked": []})
        self.assertEqual(line, "запасные: domains")
        self.assertIn("раздаёт запасные", alarm)


if __name__ == "__main__":
    unittest.main()
