"""Уборщик диска (panel/janitor.py): какие ядра и версии Claude удалять.

Ошибка в выборе ядра — сервер, который не загрузится после ротации. Поэтому
проверяем развилки без apt и dpkg: их ответы подменяются.
"""
from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("janitor", ROOT / "panel" / "janitor.py")
janitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(janitor)


def dpkg(*rows: str):
    out = "\n".join(rows)
    return mock.patch.object(janitor, "sh", return_value=(0, out))


def running(release: str):
    real = os.uname()
    fake = os.uname_result((real.sysname, real.nodename, release, real.version, real.machine))
    return mock.patch.object(janitor.os, "uname", return_value=fake)


KERNEL_43 = ["linux-image-7.0.0-43-generic ii", "linux-modules-7.0.0-43-generic ii",
             "linux-headers-7.0.0-43 ii", "linux-headers-7.0.0-43-generic ii"]
KERNEL_42 = ["linux-image-7.0.0-42-generic ii", "linux-modules-7.0.0-42-generic ii",
             "linux-main-modules-zfs-7.0.0-42-generic ii", "linux-tools-7.0.0-42 ii"]
META = ["linux-image-generic ii", "linux-headers-generic ii", "linux-firmware ii",
        "linux-tools-common ii", "linux-base ii"]


class KernelTest(unittest.TestCase):
    def test_old_kernel_goes_meta_stays(self) -> None:
        with dpkg(*KERNEL_42, *KERNEL_43, *META), running("7.0.0-43-generic"):
            pkgs, versions = janitor.old_kernels()
        self.assertEqual(versions, ["7.0.0-42"])
        self.assertEqual(sorted(pkgs), sorted(p.split()[0] for p in KERNEL_42))

    def test_new_kernel_waiting_for_reboot_is_kept(self) -> None:
        # Обновление поставило 43, а работает ещё 42: оба нужны.
        with dpkg(*KERNEL_42, *KERNEL_43), running("7.0.0-42-generic"):
            self.assertEqual(janitor.old_kernels(), ([], []))

    def test_version_order_is_numeric(self) -> None:
        k9 = ["linux-image-7.0.0-9-generic ii"]
        with dpkg(*k9, *KERNEL_43), running("7.0.0-9-generic"):
            self.assertEqual(janitor.old_kernels(), ([], []))
        with dpkg(*k9, *KERNEL_43), running("7.0.0-43-generic"):
            self.assertEqual(janitor.old_kernels()[1], ["7.0.0-9"])

    def test_unknown_running_kernel_touches_nothing(self) -> None:
        with dpkg(*KERNEL_42, *KERNEL_43), running("7.1.0-1-generic"):
            self.assertEqual(janitor.old_kernels(), ([], []))

    def test_leftover_configs_are_purged(self) -> None:
        with dpkg("linux-image-7.0.0-31-generic rc", "linux-modules-7.0.0-31-generic rc", *KERNEL_43), \
                running("7.0.0-43-generic"):
            self.assertEqual(janitor.old_kernels()[1], ["7.0.0-31"])


class ClaudeTest(unittest.TestCase):
    def test_keeps_newest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for name in ("2.1.319", "2.1.330", "2.1.99"):
                (base / name).write_bytes(b"x")
            with mock.patch.object(janitor, "CLAUDE_VERSIONS", base):
                old = janitor.old_claude_versions()
        self.assertEqual(sorted(p.name for p in old), ["2.1.319", "2.1.99"])

    def test_single_version_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "2.1.330").write_bytes(b"x")
            with mock.patch.object(janitor, "CLAUDE_VERSIONS", Path(tmp)):
                self.assertEqual(janitor.old_claude_versions(), [])


if __name__ == "__main__":
    unittest.main()
