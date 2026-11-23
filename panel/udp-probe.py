#!/usr/bin/env python3
"""Ответчик UDP-пробы: по нему бот из РФ видит, доходит ли UDP до сервера.

    udp-probe.py serve        служба (так её запускает systemd)
    udp-probe.py check [IP]   спросить самого себя или другой адрес
    udp-probe.py install      поставить службу (один раз, повтор безопасен)

Зачем. VLESS на TCP 443 выключен, все на Hysteria2 (UDP) и AmneziaWG (UDP).
Настоящую сессию Hysteria2 с обфускацией бот поднять не может, а голый TCP
к серверу ничего не говорит о UDP: РКН уже резал TCP к адресу, пока Hysteria2
работал. Ответчик отвечает на один-единственный вид пакета — метка + 16 байт
случайности — эхом той же длины (усиления нет). На всё прочее молчит, как
закрытый порт, так что сканер его не отличит.
"""
from __future__ import annotations

import os
import socket
import sys
import time
from pathlib import Path

PORT = 39444
ASK = b"MOS8?"
ANSWER = b"MOS8!"
NONCE = 16
MAX_PER_SEC = 50     # выше — молчим: ответчик не должен стать чьим-то инструментом


def serve() -> None:
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::", PORT))
    except OSError:                  # IPv6 выключен в системе — хватит и IPv4
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", PORT))
    print(f"слушаю UDP {PORT}", flush=True)
    window, count = int(time.time()), 0
    while True:
        data, addr = sock.recvfrom(64)
        if len(data) != len(ASK) + NONCE or not data.startswith(ASK):
            continue
        now = int(time.time())
        if now != window:
            window, count = now, 0
        count += 1
        if count > MAX_PER_SEC:
            continue
        sock.sendto(ANSWER + data[len(ASK):], addr)


def check(host: str, timeout: float = 3.0) -> bool:
    nonce = os.urandom(NONCE)
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(3):
            sock.sendto(ASK + nonce, (host, PORT))
            try:
                data, _ = sock.recvfrom(64)
            except OSError:
                continue
            if data == ANSWER + nonce:
                return True
    return False


def install() -> None:
    me = os.path.realpath(__file__)
    Path("/etc/systemd/system/udp-probe.service").write_text(f"""[Unit]
Description=Ответчик UDP-пробы для бота (UDP {PORT})
After=network-online.target

[Service]
ExecStart={me} serve
Restart=always
RestartSec=5
DynamicUser=yes
MemoryMax=32M

[Install]
WantedBy=multi-user.target
""")
    os.system("systemctl daemon-reload && systemctl enable --now udp-probe && systemctl restart udp-probe")
    time.sleep(1)
    print("ответчик работает" if check("127.0.0.1") else "ответчик не ответил — смотрите journalctl -u udp-probe")


if __name__ == "__main__":
    args = sys.argv[1:] or ["check"]
    if args[0] == "serve":
        serve()
    elif args[0] == "check":
        ok = check(args[1] if len(args) > 1 else "127.0.0.1")
        print("отвечает" if ok else "молчит")
        sys.exit(0 if ok else 1)
    elif args[0] == "install":
        install()
    else:
        raise SystemExit(__doc__)
