#!/usr/bin/env python3
"""Уборщик диска VPN-сервера: раз в сутки убирает то, что копится само.

    janitor.py run [--dry-run]       уборка (по таймеру раз в сутки); --dry-run — только показать
    janitor.py status                что убрано в последний раз и сколько свободно
    janitor.py install               таймер + настройки журнала (один раз, повтор безопасен)

Что убирает:
  * старые ядра: оставляет работающее и самое новое (новое ждёт перезагрузки
    или ротации), остальные удаляет через apt со всеми их пакетами;
  * старые версии Claude CLI: оставляет самую новую и те, что сейчас запущены;
  * кэш пакетов apt;
  * ротированные логи в /var/log старше 14 дней, отчёты о падениях старше 7;
  * слои Docker без имени (остаются после обновления образов).
Работающие контейнеры, остановленные контейнеры и их образы не трогает:
остановленный бывает выключен намеренно (amnezia-awg2).

Журнал systemd ограничен 500 МБ, хранит info и важнее; шум от входов по SSH
(бот заходит раз в минуту) отсекается на уровне служб — см. cmd_install.

Сообщения: освободил много — событие в журнал сторожа здоровья, бот пришлёт.
Диск и после уборки занят больше чем на 85% — событие «тесно» с самыми
крупными каталогами, чтобы было видно, что съело место.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

STATE_DIR = Path("/var/lib/vpn-janitor")
STATE_FILE = STATE_DIR / "last.json"
EVENTS_FILE = Path("/var/lib/vpn-watchdog/events.jsonl")   # их забирает бот
CLAUDE_VERSIONS = Path("/root/.local/share/claude/versions")
LOG_MAX_AGE_DAYS = 14
CRASH_MAX_AGE_DAYS = 7
JOURNAL_MAX = "500M"
NOTIFY_FREED_MB = 200
DISK_TIGHT_PCT = 85

KERNEL_PKG = re.compile(r"^linux-(?:image|modules|main-modules-[a-z0-9]+|modules-extra|headers|tools|cloud-tools)-(\d+\.\d+\.\d+-\d+)(?:-generic)?$")


def sh(cmd: list[str], timeout: float = 60) -> tuple[int, str]:
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env)
        return done.returncode, (done.stdout + done.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "таймаут"
    except OSError as exc:
        return 127, str(exc)


def free_mb() -> int:
    st = os.statvfs("/")
    return st.f_bavail * st.f_frsize // 2**20


def used_pct() -> int:
    st = os.statvfs("/")
    return round(100 * (1 - st.f_bavail / st.f_blocks))


def version_key(ver: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", ver))


def event(kind: str, text: str) -> None:
    EVENTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with EVENTS_FILE.open("a") as fh:
        fh.write(json.dumps({"t": round(time.time()), "kind": kind, "text": text,
                             "check": "janitor"}, ensure_ascii=False) + "\n")


# --- Что убирать -------------------------------------------------------------

def old_kernels() -> tuple[list[str], list[str]]:
    """(пакеты к удалению, версии ядер). Пусто — если что-то выглядит странно."""
    rc, out = sh(["dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\n", "linux-*"])
    if rc != 0:
        return [], []
    installed: dict[str, list[str]] = {}
    images: list[str] = []          # версии с установленным (а не остатками) образом ядра
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1][:2] not in ("ii", "rc", "iU", "iF"):
            continue
        m = KERNEL_PKG.match(parts[0])
        if m:
            installed.setdefault(m.group(1), []).append(parts[0])
            if parts[0].startswith("linux-image-") and parts[1].startswith("ii"):
                images.append(m.group(1))
    running = re.sub(r"-generic$", "", os.uname().release)
    if running not in images:
        # Работающее ядро не нашлось среди пакетов — не понимаю систему, не трогаю.
        return [], []
    keep = {running}
    if images:
        keep.add(max(images, key=version_key))
    drop = sorted((v for v in installed if v not in keep), key=version_key)
    return [p for v in drop for p in installed[v]], drop


def old_claude_versions() -> list[Path]:
    if not CLAUDE_VERSIONS.is_dir():
        return []
    files = [p for p in CLAUDE_VERSIONS.iterdir() if p.is_file() and re.fullmatch(r"\d+(\.\d+)+", p.name)]
    if len(files) < 2:
        return []
    keep = {max(files, key=lambda p: version_key(p.name))}
    for exe in Path("/proc").glob("[0-9]*/exe"):
        try:
            target = Path(os.readlink(exe).removesuffix(" (deleted)"))
        except OSError:
            continue
        if target.parent == CLAUDE_VERSIONS:
            keep.add(CLAUDE_VERSIONS / target.name)
    return sorted(p for p in files if p not in keep)


def old_files(root: Path, pattern: re.Pattern, days: int) -> list[Path]:
    cutoff = time.time() - days * 86400
    found = []
    if not root.is_dir():
        return found
    for path in root.rglob("*"):
        try:
            if path.is_file() and not path.is_symlink() and pattern.search(path.name) \
                    and path.stat().st_mtime < cutoff:
                found.append(path)
        except OSError:
            continue
    return found


def size_mb(paths: list[Path]) -> int:
    total = 0
    for p in paths:
        try:
            total += p.stat().st_size
        except OSError:
            pass
    return total // 2**20


# --- Уборка ------------------------------------------------------------------

def cmd_run(dry: bool) -> None:
    before = free_mb()
    done: list[str] = []
    problems: list[str] = []

    pkgs, versions = old_kernels()
    if pkgs:
        if dry:
            done.append(f"ядра {', '.join(versions)}: {len(pkgs)} пакетов")
        else:
            rc, out = sh(["apt-get", "purge", "-y", *pkgs], timeout=1200)
            if rc == 0:
                done.append(f"ядра {', '.join(versions)}")
            else:
                problems.append(f"ядра не удалились: {out.splitlines()[-1] if out else rc}")

    claude = old_claude_versions()
    if claude:
        mb = size_mb(claude)
        if not dry:
            for p in claude:
                p.unlink(missing_ok=True)
        done.append(f"Claude {', '.join(p.name for p in claude)} ({mb} МБ)")

    apt_cache = Path("/var/cache/apt/archives")
    debs = list(apt_cache.glob("*.deb"))
    if debs:
        mb = size_mb(debs)
        if not dry:
            sh(["apt-get", "clean"])
        if mb:
            done.append(f"кэш apt ({mb} МБ)")

    logs = old_files(Path("/var/log"), re.compile(r"(\.gz|\.\d+|\.old)$"), LOG_MAX_AGE_DAYS)
    logs = [p for p in logs if "journal" not in p.parts]
    crashes = old_files(Path("/var/crash"), re.compile(r"."), CRASH_MAX_AGE_DAYS) \
        + old_files(Path("/var/lib/systemd/coredump"), re.compile(r"."), CRASH_MAX_AGE_DAYS)
    for group, title in ((logs, "старые логи"), (crashes, "отчёты о падениях")):
        if group:
            mb = size_mb(group)
            if not dry:
                for p in group:
                    p.unlink(missing_ok=True)
            done.append(f"{title}: {len(group)} файлов ({mb} МБ)")

    rc, out = sh(["docker", "images", "-q", "--filter", "dangling=true"])
    if rc == 0 and out:
        n = len(out.split())
        if not dry:
            sh(["docker", "image", "prune", "-f"], timeout=300)
        done.append(f"безымянные слои Docker: {n}")

    # journald держит предел сам; это страховка на случай, если настройку снесут.
    rc, out = sh(["journalctl", "--disk-usage"])
    m = re.search(r"take up ([\d.]+)([KMGT])", out)
    if m and float(m.group(1)) * {"K": 1 / 1024, "M": 1, "G": 1024, "T": 2**20}[m.group(2)] > 550:
        if not dry:
            sh(["journalctl", f"--vacuum-size={JOURNAL_MAX}"], timeout=300)
        done.append(f"журнал сжат до {JOURNAL_MAX}")

    after = free_mb()
    freed = max(after - before, 0)
    pct = used_pct()
    head = "показываю, что убрал бы" if dry else f"освобождено {freed} МБ"
    print(f"{head}; свободно {after} МБ, диск занят на {pct}%")
    for line in done or ["убирать нечего"]:
        print(f"  {line}")
    for line in problems:
        print(f"  ! {line}")
    if dry:
        return

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps({"t": round(time.time()), "freed_mb": freed, "free_mb": after,
                                      "used_pct": pct, "done": done, "problems": problems},
                                     ensure_ascii=False, indent=1))
    if freed >= NOTIFY_FREED_MB:
        event("cleaned", f"уборщик освободил {freed} МБ: {'; '.join(done)}. Диск занят на {pct}%")
    if problems:
        event("tight", "уборщик не справился: " + "; ".join(problems))
    if pct >= DISK_TIGHT_PCT:
        rc, out = sh(["du", "-xm", "--max-depth=2", "/"], timeout=300)
        rows = sorted((l.split("\t") for l in out.splitlines() if "\t" in l),
                      key=lambda r: -int(r[0]))[1:6]
        top = ", ".join(f"{p} {mb} МБ" for mb, p in rows)
        event("tight", f"диск занят на {pct}% и после уборки. Крупнее всего: {top}")


def cmd_status() -> None:
    try:
        last = json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        print("уборщик ещё не запускался")
        last = None
    if last:
        print(f"последняя уборка: {time.strftime('%d.%m %H:%M', time.localtime(last['t']))}, "
              f"освобождено {last['freed_mb']} МБ")
        for line in last["done"] + [f"! {p}" for p in last["problems"]]:
            print(f"  {line}")
    print(f"сейчас свободно {free_mb()} МБ, диск занят на {used_pct()}%")


# --- Установка ---------------------------------------------------------------

# Пишем info и важнее, но не болтовню о каждом входе по SSH: бот заходит раз
# в минуту, и на каждый вход systemd поднимает и гасит менеджер пользователя —
# это было 110 тыс. строк в сутки, 80 МБ журнала. Сбои служб, рестарты,
# OOM, вход по SSH (sshd), Hysteria2 и наши службы остаются в журнале.
CONFIGS = {
    "/etc/systemd/journald.conf.d/50-vpn.conf": f"""# Ставит /opt/panel/janitor.py install. Правки — в репозитории.
[Journal]
Storage=persistent
SystemMaxUse={JOURNAL_MAX}
SystemKeepFree=1G
MaxLevelStore=info
""",
    # PID 1: «Started session-N.scope», «Consumed N ms CPU» и т.п. — info;
    # сбои служб («Failed with result», «Main process exited») — notice и выше.
    "/etc/systemd/system.conf.d/50-vpn-quiet.conf": """# Ставит /opt/panel/janitor.py install.
[Manager]
LogLevel=notice
""",
    "/etc/systemd/system/user@.service.d/50-vpn-quiet.conf": """# Ставит /opt/panel/janitor.py install.
[Service]
LogLevelMax=notice
""",
    "/etc/systemd/system/systemd-logind.service.d/50-vpn-quiet.conf": """# Ставит /opt/panel/janitor.py install.
[Service]
LogLevelMax=notice
""",
}


def cmd_install() -> None:
    me = os.path.realpath(__file__)
    for path, text in CONFIGS.items():
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)
    Path("/etc/systemd/system/vpn-janitor.service").write_text(f"""[Unit]
Description=Уборщик диска VPN-сервера (один проход)
After=network-online.target docker.service

[Service]
Type=oneshot
ExecStart={me} run
Nice=15
IOSchedulingClass=idle
TimeoutStartSec=1800
""")
    Path("/etc/systemd/system/vpn-janitor.timer").write_text("""[Unit]
Description=Уборщик диска VPN-сервера раз в сутки

[Timer]
OnCalendar=*-*-* 01:30:00 UTC
RandomizedDelaySec=20min
Persistent=true

[Install]
WantedBy=timers.target
""")
    sh(["systemctl", "daemon-reload"])
    sh(["systemctl", "log-level", "notice"])          # PID 1 — сразу, без перезапуска
    sh(["systemctl", "restart", "systemd-journald"])
    sh(["systemctl", "try-restart", "systemd-logind"])
    # rsyslog дублировал журнал в /var/log/syslog, auth.log, kern.log —
    # второй экземпляр тех же строк. Всё есть в journalctl.
    if sh(["systemctl", "is-enabled", "rsyslog"])[0] == 0:
        sh(["systemctl", "disable", "--now", "rsyslog"])
        print("rsyslog выключен: всё в journalctl")
    rc, out = sh(["systemctl", "enable", "--now", "vpn-janitor.timer"])
    print("таймер включён, журнал до " + JOURNAL_MAX if rc == 0 else f"не вышло: {out}")


if __name__ == "__main__":
    args = sys.argv[1:] or ["status"]
    if args[0] == "run":
        cmd_run("--dry-run" in args)
    elif args[0] == "status":
        cmd_status()
    elif args[0] == "install":
        cmd_install()
    else:
        raise SystemExit(__doc__)
