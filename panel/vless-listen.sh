#!/bin/bash
# Где слушает VLESS (ядро xray в 3x-ui): только локально или для всех.
#
#   /opt/panel/vless-listen.sh status     что стоит сейчас и слушается ли 443 снаружи
#   /opt/panel/vless-listen.sh local      443 только на 127.0.0.1 — VLESS снаружи выключен
#   /opt/panel/vless-listen.sh public     вернуть 443 для всех
#
# Почему не удалить inbound. VLESS выключен 23.11.2026, но панель 3x-ui —
# по-прежнему база ключей: пароль Hysteria2 у человека равен его UUID в этом
# inbound, список ключей сторож устройств читает из конфига ядра, а бот выдаёт
# ключи через client.py. Без inbound ключей нет ни у кого. Поэтому inbound
# остаётся включённым, а порт 443 слушается только изнутри сервера.
#
# Перезапуск 3x-ui рвёт текущие сессии VLESS (Hysteria2 и AmneziaWG не задевает).
set -euo pipefail

DB=/opt/panel/db/x-ui.db
CONTAINER=3x-ui

say()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m!!!\033[0m %s\n' "$*" >&2; exit 1; }

[ -f "$DB" ] || die "нет базы панели: $DB"

listen_now() {
    python3 -I -c 'import sqlite3,sys
db=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True)
print(db.execute("select listen from inbounds where protocol=\"vless\" and port=443").fetchone()[0] or "все адреса")' "$DB"
}

status() {
    echo "в панели: $(listen_now)"
    if ss -ltn | awk '{print $4}' | grep -qE '^(\*|0\.0\.0\.0|\[::\]):443$'; then
        echo "снаружи: 443 открыт"
    elif ss -ltn | awk '{print $4}' | grep -q '^127\.0\.0\.1:443$'; then
        echo "снаружи: 443 закрыт, ядро слушает 127.0.0.1"
    else
        echo "443 не слушается вовсе"
    fi
}

set_listen() {
    cp -a "$DB" "$DB.before-listen" && say "база сохранена: $DB.before-listen"
    python3 -I -c 'import sqlite3,sys
db=sqlite3.connect(sys.argv[1])
n=db.execute("update inbounds set listen=? where protocol=\"vless\" and port=443",(sys.argv[2],)).rowcount
db.commit(); print(f"inbound: {n}")' "$DB" "$1"
    say "перезапускаю 3x-ui, чтобы ядро перечитало настройки"
    docker restart "$CONTAINER" >/dev/null
    for _ in $(seq 1 30); do
        sleep 2
        ss -ltn | grep -q ':443 ' && break
    done
    status
}

case "${1:-status}" in
    status) status ;;
    local)  set_listen 127.0.0.1 ;;
    public) set_listen "" ;;
    *) sed -n '2,6p' "$0"; exit 1 ;;
esac
