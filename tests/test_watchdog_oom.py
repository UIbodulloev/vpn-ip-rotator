"""Сторож здоровья (panel/watchdog.py): кому умирать первым при нехватке памяти.

Ошибка здесь — ядро убивает Hysteria2 вместо Claude CLI, или потолок памяти
ложится на чужую группу. Проверяем на поддельных /proc и /sys/fs/cgroup.
"""
from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("watchdog", ROOT / "panel" / "watchdog.py")
watchdog = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(watchdog)

HY = "/system.slice/hysteria-server.service"
XUI = "/system.slice/docker-abc.scope"
TMUX = "/user.slice/user-0.slice/user@0.service/tmux-spawn-1.scope"
OTHER = "/system.slice/cron.service"


class OomPriorities(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.proc = Path(tmp.name) / "proc"
        self.cg = Path(tmp.name) / "cg"
        for patch in (mock.patch.object(watchdog, "PROC", self.proc),
                      mock.patch.object(watchdog, "CGROUP_ROOT", self.cg),
                      mock.patch.object(watchdog, "sh", side_effect=self.fake_sh)):
            patch.start()
            self.addCleanup(patch.stop)
        self.groups: dict[str, list[int]] = {}

    def fake_sh(self, cmd, **_):
        if cmd[0] == "systemctl" and cmd[-1] == "hysteria-server":
            return 0, HY
        if cmd[0] == "docker" and cmd[-1] == "3x-ui":
            return 0, "20"
        return 1, ""

    def add(self, pid, cgroup, comm="x", exe="/usr/bin/x", adj=0):
        d = self.proc / str(pid)
        d.mkdir(parents=True)
        (d / "cgroup").write_text(f"0::{cgroup}\n")
        (d / "comm").write_text(comm + "\n")
        (d / "oom_score_adj").write_text(f"{adj}\n")
        os.symlink(exe, d / "exe")
        self.groups.setdefault(cgroup, []).append(pid)
        g = self.cg / cgroup.lstrip("/")
        g.mkdir(parents=True, exist_ok=True)
        (g / "cgroup.procs").write_text("\n".join(map(str, self.groups[cgroup])) + "\n")
        for name in watchdog.CLAUDE_LIMITS:
            (g / name).write_text("max\n")

    def adj(self, pid):
        return int((self.proc / str(pid) / "oom_score_adj").read_text())

    def limit(self, cgroup, name):
        return (self.cg / cgroup.lstrip("/") / name).read_text().strip()

    def test_vpn_protected_claude_first(self):
        self.add(10, HY)
        self.add(20, XUI)
        self.add(21, XUI, adj=-1000)           # уже сильнее защищён — не трогать
        self.add(30, TMUX, comm="claude", exe="/root/.local/share/claude/versions/2.1.330")
        self.add(31, TMUX, comm="2.1.330", exe="/root/.local/share/claude/versions/2.1.330")
        self.add(32, TMUX, comm="bash", exe="/usr/bin/bash")   # команда Claude — тоже первой
        self.add(40, OTHER)
        watchdog.oom_priorities()
        self.assertEqual(self.adj(10), watchdog.PROTECT_ADJ)
        self.assertEqual(self.adj(20), watchdog.PROTECT_ADJ)
        self.assertEqual(self.adj(21), -1000)
        for pid in (30, 31, 32):
            self.assertEqual(self.adj(pid), watchdog.CLAUDE_ADJ)
        self.assertEqual(self.adj(40), 0)
        self.assertEqual(self.limit(TMUX, "memory.max"), str(350 * watchdog.MB))
        self.assertEqual(self.limit(OTHER, "memory.max"), "max")

    def test_claude_outside_user_scope_not_limited(self):
        svc = "/system.slice/something.service"
        self.add(50, svc, comm="claude", exe="/root/.local/share/claude/versions/2.1.330")
        watchdog.oom_priorities()
        self.assertEqual(self.adj(50), 0)
        self.assertEqual(self.limit(svc, "memory.max"), "max")

    def test_repeat_is_noop(self):
        self.add(10, HY)
        self.add(30, TMUX, comm="claude")
        first = watchdog.oom_priorities()
        second = watchdog.oom_priorities()
        self.assertIn("+1", first)
        self.assertIn("VPN защищён (+0)", second)
        self.assertIn("(+0)", second.split("Claude")[1])

    def test_vanished_process_ignored(self):
        self.add(10, HY)
        (self.cg / HY.lstrip("/") / "cgroup.procs").write_text("10\n99\n")
        watchdog.oom_priorities()
        self.assertEqual(self.adj(10), watchdog.PROTECT_ADJ)


if __name__ == "__main__":
    unittest.main()
