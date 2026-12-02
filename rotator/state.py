"""Состояние на диске. Пишется после каждого шага, чтобы ротацию можно было доиграть."""

from __future__ import annotations

import json
import os
import threading
import time
from datetime import date
from pathlib import Path
from typing import Any

from .config import state_path

EMPTY: dict[str, Any] = {
    "server_uuid": "",
    "storage_uuid": "",
    "hostname": "",
    "plan": "",
    "zone": "",
    "ipv4": "",
    "ipv6": "",
    "eth0_mac": "",
    "floating_ip": "",
    "templates": [],          # [{"uuid", "zone", "created"}] — свежий первым
    "backups": [],            # [{"uuid", "zone", "created", "size"}] — эталоны
    "history": [],            # [{"ts", "mode", "from", "to", "zone", "reason"}]
    "last_rotation_ts": 0,
    "rotations_today": {"date": "", "count": 0},
    "fail_streak": 0,
    "paused": False,
    "mode": "",               # переопределяет rotation.mode из конфига
    "pending": None,          # {"mode", "step", "data"} — незавершённая ротация
    "last_verdict": "",
    "last_probe": {},
    "last_probe_ts": 0,
    "awaiting": "",           # поле, значение которого мастер ждёт от пользователя
    "tuning": {},             # настройки, выставленные кнопками: важнее config.toml
    "guard_seen_ts": 0,       # до какого момента события сторожа устройств уже показаны
    "watch_seen_ts": 0,       # то же для сторожа здоровья VPN-сервера (panel/watchdog.py)
    "people_order": [],       # свой порядок людей в админке: ["key:имя", "awg:сервер:имя", …]
    "people_sort": "",        # "custom" — показывать в своём порядке; пусто — по активности
}


class State:
    def __init__(self, path: Path | None = None):
        self.path = path or state_path()
        self._lock = threading.RLock()
        # Журнал смен адреса — бессрочный, по строке JSON на смену. В state.json
        # остаются только последние 50 (ими пользуется выбор режима ротации).
        self.rotations_path = self.path.with_name("rotations.jsonl")
        # Что показали пробы перед автоматической сменой — кладёт детектор.
        self.block_note: dict[str, Any] = {}
        # Портрет уходящего адреса из статистики: (ip) -> dict. Ставит __main__.
        self.address_summary: Any = None
        self.data = dict(EMPTY)
        if self.path.exists():
            try:
                stored = json.loads(self.path.read_text(encoding="utf-8"))
                self.data = {**EMPTY, **stored}
            except (json.JSONDecodeError, OSError):
                # Битый state лучше пересоздать, чем упасть в рестарт-луп.
                self.path.rename(self.path.with_suffix(".corrupt"))

    def save(self) -> None:
        with self._lock:
            payload = json.dumps(self.data, indent=2, ensure_ascii=False)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, self.path)

    def __getitem__(self, key: str) -> Any:
        with self._lock:
            return self.data[key]

    def __setitem__(self, key: str, value: Any) -> None:
        with self._lock:
            self.data[key] = value
        self.save()

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            self.data.update(kwargs)
        self.save()

    # --- ротации ------------------------------------------------------------

    def set_pending(self, mode: str, step: str, **data: Any) -> None:
        with self._lock:
            pending = self.data.get("pending") or {"mode": mode, "data": {}}
            pending["mode"] = mode
            pending["step"] = step
            pending["data"] = {**pending.get("data", {}), **data}
            pending["ts"] = int(time.time())
            self.data["pending"] = pending
        self.save()

    def clear_pending(self) -> None:
        self["pending"] = None

    def record_rotation(self, mode: str, old_ip: str, new_ip: str, zone: str, reason: str) -> None:
        today = date.today().isoformat()
        self._journal(mode, old_ip, new_ip, zone, reason)
        with self._lock:
            counter = self.data.get("rotations_today") or {}
            count = counter.get("count", 0) if counter.get("date") == today else 0
            self.data["rotations_today"] = {"date": today, "count": count + 1}
            self.data["last_rotation_ts"] = int(time.time())
            self.data["history"] = (
                [{
                    "ts": int(time.time()),
                    "mode": mode,
                    "from": old_ip,
                    "to": new_ip,
                    "zone": zone,
                    "reason": reason,
                }] + self.data.get("history", [])
            )[:50]
        self.save()

    def _journal(self, mode: str, old_ip: str, new_ip: str, zone: str, reason: str) -> None:
        """Строка в бессрочный журнал. У автоматической смены — с подробностями:
        что показали пробы и чем жил адрес. Сбой журнала ротацию не останавливает."""
        try:
            self.rotations()                                  # первый раз — перенести старую историю
            entry: dict[str, Any] = {"ts": int(time.time()), "mode": mode, "from": old_ip, "to": new_ip,
                                     "zone": zone, "reason": reason}
            # Показания проб забираем при любой смене: к следующей они уже не относятся.
            with self._lock:
                note, self.block_note = self.block_note, {}
            if reason.startswith("auto"):
                if note:
                    entry["probe"] = note
                if self.address_summary and old_ip:
                    try:
                        entry["was"] = self.address_summary(old_ip) or {}
                    except Exception:                         # noqa: BLE001 — статистика не должна мешать ротации
                        pass
            with self._lock, self.rotations_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def rotations(self) -> list[dict[str, Any]]:
        """Все смены адреса, от новых к старым. Журнала ещё нет — заводим его из
        того, что помнит state.json (без подробностей: тогда их никто не записывал)."""
        with self._lock:
            if not self.rotations_path.exists():
                old = list(reversed(self.data.get("history") or []))
                self.rotations_path.parent.mkdir(parents=True, exist_ok=True)
                self.rotations_path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in old),
                                               encoding="utf-8")
            rows = []
            for line in self.rotations_path.read_text(encoding="utf-8").splitlines():
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue                                  # оборванная строка после сбоя питания
        rows.reverse()                                        # при равном времени — поздняя запись первой
        return sorted(rows, key=lambda r: -r.get("ts", 0))

    def rotations_today(self) -> int:
        counter = self["rotations_today"] or {}
        return counter.get("count", 0) if counter.get("date") == date.today().isoformat() else 0

    def hours_since_last_rotation(self) -> float:
        last = self["last_rotation_ts"]
        return float("inf") if not last else (time.time() - last) / 3600.0

    def add_template(self, uuid: str, zone: str) -> None:
        with self._lock:
            self.data["templates"] = [{"uuid": uuid, "zone": zone, "created": int(time.time())}] + [
                t for t in self.data.get("templates", []) if t.get("uuid") != uuid
            ]
        self.save()

    def drop_template(self, uuid: str) -> None:
        with self._lock:
            self.data["templates"] = [t for t in self.data.get("templates", []) if t.get("uuid") != uuid]
        self.save()

    def add_backup(self, uuid: str, zone: str, size: int = 0) -> None:
        with self._lock:
            self.data["backups"] = [{"uuid": uuid, "zone": zone, "size": size,
                                     "created": int(time.time())}] + [
                b for b in self.data.get("backups", []) if b.get("uuid") != uuid
            ]
        self.save()

    def drop_backup(self, uuid: str) -> None:
        with self._lock:
            self.data["backups"] = [b for b in self.data.get("backups", []) if b.get("uuid") != uuid]
        self.save()
