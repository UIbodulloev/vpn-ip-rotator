#!/usr/bin/env bash
# Развёртывание генератора подписок. Без node и wrangler — только curl и python3.
#
#   export CF_DEPLOY_TOKEN=$(cat ~/.cf-deploy-token)
#   ./deploy.sh sub.example.net
#
# Параметры Reality берутся с VPN-сервера из /opt/panel/reality-params.env либо
# из переменных окружения VPN_HOST, VPN_PORT, VPN_PUBLIC_KEY, VPN_SHORT_ID, VPN_SNI.
#
# Токен нужен с правами: Account → Workers Scripts → Edit, Zone → Workers Routes
# → Edit, Zone → DNS → Edit, Zone → Zone → Read. После развёртывания отзовите его.
set -euo pipefail

HOSTNAME_ARG="${1:?укажите хост подписок: ./deploy.sh sub.example.net}"
SCRIPT_NAME="${WORKER_NAME:-vpn-subscriptions}"
COMPAT_DATE="${COMPAT_DATE:-2026-01-01}"
API="https://api.cloudflare.com/client/v4"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARAMS_FILE="${PARAMS_FILE:-/opt/panel/reality-params.env}"

say()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m /!\\\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m!!!\033[0m %s\n' "$*" >&2; exit 1; }

[[ -n "${CF_DEPLOY_TOKEN:-}" ]] || die "нет CF_DEPLOY_TOKEN"
command -v python3 >/dev/null || die "нужен python3"

# Параметры Reality: из файла на сервере, если он есть, иначе из окружения.
if [[ -f "$PARAMS_FILE" ]]; then
    say "беру параметры Reality из $PARAMS_FILE"
    # shellcheck disable=SC1090
    source <(grep -E '^[A-Z_]+=' "$PARAMS_FILE")
    VPN_HOST="${VPN_HOST:-${HOST:-}}"
    VPN_PORT="${VPN_PORT:-${PORT:-443}}"
    VPN_PUBLIC_KEY="${VPN_PUBLIC_KEY:-${PUBLIC_KEY:-}}"
    VPN_SHORT_ID="${VPN_SHORT_ID:-${SHORT_ID:-}}"
    VPN_SNI="${VPN_SNI:-${SNI:-}}"
    VPN_FINGERPRINT="${VPN_FINGERPRINT:-${FINGERPRINT:-chrome}}"
fi
for v in VPN_HOST VPN_PUBLIC_KEY VPN_SHORT_ID VPN_SNI; do
    [[ -n "${!v:-}" ]] || die "не задан $v — укажите в окружении или в $PARAMS_FILE"
done
VPN_PORT="${VPN_PORT:-443}"
VPN_FINGERPRINT="${VPN_FINGERPRINT:-chrome}"

# Hysteria2 — необязателен: нет его на сервере, подписка просто останется
# с одним VLESS. Параметры пишет panel/hysteria2-install.sh.
HY2_FILE="${HY2_FILE:-/opt/panel/hysteria2.env}"
if [[ -z "${VPN_HY2_PORT:-}" && -f "$HY2_FILE" ]]; then
    # shellcheck disable=SC1090
    source <(grep -E '^[A-Z_]+=' "$HY2_FILE")
    VPN_HY2_PORT="${PORT:-}"
    VPN_HY2_OBFS="${OBFS_PASSWORD:-}"
    VPN_HY2_PORTS="${PORTS:-}"
    VPN_HY2_UP="${UP_MBPS:-}"
    VPN_HY2_DOWN="${DOWN_MBPS:-}"
    [[ -n "$VPN_HY2_PORT" ]] && say "беру Hysteria2 из $HY2_FILE (UDP $VPN_HY2_PORT)"
fi
VPN_HY2_PORT="${VPN_HY2_PORT:-}"
VPN_HY2_OBFS="${VPN_HY2_OBFS:-}"
VPN_HY2_PORTS="${VPN_HY2_PORTS:-}"
VPN_HY2_UP="${VPN_HY2_UP:-}"
VPN_HY2_DOWN="${VPN_HY2_DOWN:-}"

ZONE_NAME="${CF_ZONE_NAME:-${HOSTNAME_ARG#*.}}"

jq_get() { python3 -c '
import json,sys
d=json.loads(sys.stdin.read() or "{}")
try: print(eval(sys.argv[1]))
except Exception: print("")
' "$1"; }

api() { local m="$1" p="$2"; shift 2; curl -sS -X "$m" "$API$p" -H "Authorization: Bearer $CF_DEPLOY_TOKEN" "$@"; }
check_ok() { local b="$1" w="$2"; [[ "$(printf '%s' "$b" | jq_get 'd.get("success")')" == "True" ]] \
    || { printf '%s' "$b" | python3 -m json.tool 2>/dev/null | head -20 >&2; die "$w — не удалось"; }; }

say "проверяю токен"; check_ok "$(api GET /user/tokens/verify)" "проверка токена"

ACCOUNT_ID="${CF_ACCOUNT_ID:-$(api GET /accounts | jq_get 'd["result"][0]["id"]')}"
[[ -n "$ACCOUNT_ID" ]] || die "не определился account_id — задайте CF_ACCOUNT_ID"
ZONE_ID="${CF_ZONE_ID:-$(api GET "/zones?name=$ZONE_NAME" | jq_get 'd["result"][0]["id"]')}"
[[ -n "$ZONE_ID" ]] || die "зона $ZONE_NAME не найдена — задайте CF_ZONE_ID"
say "account $ACCOUNT_ID, зона $ZONE_NAME"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT


# Хранилище списков (KV). Нет права «Workers KV Storage: Edit» у токена —
# выкатываемся без него: подписка работает по-старому, админке списков нет.
KV_TITLE="${KV_TITLE:-$SCRIPT_NAME-lists}"
KV_ID=$(api GET "/accounts/$ACCOUNT_ID/storage/kv/namespaces?per_page=100" | KV_TITLE="$KV_TITLE" python3 -c '
import json,os,sys
d=json.loads(sys.stdin.read() or "{}")
print(next((n["id"] for n in d.get("result") or [] if n.get("title")==os.environ["KV_TITLE"]), ""))')
if [[ -z "$KV_ID" ]]; then
    KV_ID=$(api POST "/accounts/$ACCOUNT_ID/storage/kv/namespaces" -H 'Content-Type: application/json' \
        --data "{\"title\":\"$KV_TITLE\"}" | jq_get 'd["result"]["id"]')
    [[ -n "$KV_ID" ]] && say "создал хранилище списков $KV_TITLE"
fi
[[ -n "$KV_ID" ]] || warn "хранилища списков нет (у токена нет права Workers KV Storage: Edit?) — списки по-старому"

# Ключ админки списков: общий у воркера и panel/lists-admin.py на этом сервере.
# Создаётся один раз и дальше не меняется; на medbot его нет.
ADMIN_KEY_FILE="${ADMIN_KEY_FILE:-/opt/panel/lists-admin.key}"
ADMIN_KEY=""
if [[ -d "$(dirname "$ADMIN_KEY_FILE")" ]]; then
    if [[ ! -s "$ADMIN_KEY_FILE" ]]; then
        (umask 077; python3 -c 'import secrets;print(secrets.token_hex(32))' > "$ADMIN_KEY_FILE")
        say "создал ключ админки списков $ADMIN_KEY_FILE"
    fi
    ADMIN_KEY=$(cat "$ADMIN_KEY_FILE")
fi
# Откат на прежнюю работу без хранилища: LISTS_MODE=builtin vpnctl worker
LISTS_MODE="${LISTS_MODE:-kv}"
# Метка версии: код и настройки. По ней ниже ждём, пока Cloudflare начнёт
# отдавать именно эту выкатку, — откат одной переменной тоже меняет метку.
WORKER_VERSION=$( { cat "$HERE/worker.js"; echo "$LISTS_MODE $KV_ID $VPN_HOST $VPN_HY2_PORT $VPN_HY2_PORTS" \
    "$VPN_HY2_UP $VPN_HY2_DOWN $VPN_HY2_OBFS"; } | sha256sum | cut -c1-12)
# Параметры Reality едут биндингами: в коде Worker их нет, менять можно
# переразвёртыванием, не трогая логику.
VPN_HOST="$VPN_HOST" VPN_PORT="$VPN_PORT" VPN_PUBLIC_KEY="$VPN_PUBLIC_KEY" \
VPN_SHORT_ID="$VPN_SHORT_ID" VPN_SNI="$VPN_SNI" VPN_FINGERPRINT="$VPN_FINGERPRINT" \
VPN_HY2_PORT="$VPN_HY2_PORT" VPN_HY2_OBFS="$VPN_HY2_OBFS" \
VPN_HY2_PORTS="$VPN_HY2_PORTS" VPN_HY2_UP="$VPN_HY2_UP" VPN_HY2_DOWN="$VPN_HY2_DOWN" \
COMPAT_DATE="$COMPAT_DATE" WORKER_VERSION="$WORKER_VERSION" LISTS_MODE="$LISTS_MODE" \
KV_ID="$KV_ID" ADMIN_KEY="$ADMIN_KEY" python3 > "$TMP/metadata.json" <<'PYEOF'
import json, os
keys = ("VPN_HOST","VPN_PORT","VPN_PUBLIC_KEY","VPN_SHORT_ID","VPN_SNI","VPN_FINGERPRINT",
        "VPN_HY2_PORT","VPN_HY2_OBFS","VPN_HY2_PORTS","VPN_HY2_UP","VPN_HY2_DOWN")
print(json.dumps({
    "main_module": "worker.js",
    "compatibility_date": os.environ["COMPAT_DATE"],
    "bindings": [{"type": "plain_text", "name": k, "text": os.environ[k]} for k in keys]
                + [{"type": "plain_text", "name": k, "text": os.environ[k]} for k in ("WORKER_VERSION", "LISTS_MODE")]
                + ([{"type": "kv_namespace", "name": "LISTS", "namespace_id": os.environ["KV_ID"]}]
                   if os.environ.get("KV_ID") else [])
                + ([{"type": "secret_text", "name": "ADMIN_KEY", "text": os.environ["ADMIN_KEY"]}]
                   if os.environ.get("ADMIN_KEY") else []),
}))
PYEOF

say "заливаю воркер $SCRIPT_NAME"
check_ok "$(api PUT "/accounts/$ACCOUNT_ID/workers/scripts/$SCRIPT_NAME" \
    -F "metadata=<$TMP/metadata.json;type=application/json" \
    -F "worker.js=@$HERE/worker.js;type=application/javascript+module")" "заливка воркера"

say "настраиваю DNS $HOSTNAME_ARG"
EXISTING=$(api GET "/zones/$ZONE_ID/dns_records?name=$HOSTNAME_ARG&type=A")
RECORD_ID=$(printf '%s' "$EXISTING" | jq_get 'd["result"][0]["id"]')
DNS='{"type":"A","name":"'"$HOSTNAME_ARG"'","content":"192.0.2.1","proxied":true,"ttl":1}'
if [[ -n "$RECORD_ID" ]]; then
    check_ok "$(api PATCH "/zones/$ZONE_ID/dns_records/$RECORD_ID" -H 'Content-Type: application/json' --data "$DNS")" "обновление DNS"
else
    check_ok "$(api POST "/zones/$ZONE_ID/dns_records" -H 'Content-Type: application/json' --data "$DNS")" "создание DNS"
fi

say "привязываю маршрут $HOSTNAME_ARG/*"
ROUTES=$(api GET "/zones/$ZONE_ID/workers/routes")
ROUTE_ID=$(PATTERN="$HOSTNAME_ARG/*" python3 -c '
import json,os,sys
d=json.loads(sys.stdin.read() or "{}")
for r in d.get("result") or []:
    if r.get("pattern")==os.environ["PATTERN"]: print(r["id"]); break
' <<<"$ROUTES")
BODY='{"pattern":"'"$HOSTNAME_ARG"'/*","script":"'"$SCRIPT_NAME"'"}'
if [[ -n "$ROUTE_ID" ]]; then
    check_ok "$(api PUT "/zones/$ZONE_ID/workers/routes/$ROUTE_ID" -H 'Content-Type: application/json' --data "$BODY")" "обновление маршрута"
else
    check_ok "$(api POST "/zones/$ZONE_ID/workers/routes" -H 'Content-Type: application/json' --data "$BODY")" "создание маршрута"
fi

# Расписание синхронизации списков — из самого worker.js (SYNC_CRON).
CRON=$(grep -oE '^const SYNC_CRON = "[^"]+"' "$HERE/worker.js" | cut -d'"' -f2)
if [[ -n "$KV_ID" && -n "$CRON" ]]; then
    check_ok "$(api PUT "/accounts/$ACCOUNT_ID/workers/scripts/$SCRIPT_NAME/schedules" \
        -H 'Content-Type: application/json' --data "[{\"cron\":\"$CRON\"}]")" "расписание синхронизации"
    say "синхронизация списков по расписанию: $CRON (UTC)"
fi

say "проверяю"
PROBE="00000000-0000-4000-8000-000000000000"
# Ждём не просто ответа, а ответа НОВОГО кода: Cloudflare разносит выкатку
# по своим серверам не мгновенно, и в первые секунды ещё отвечает старый.
SEEN=""
for _ in $(seq 1 24); do
    CODE=$(curl -sS -o "$TMP/sub.json" -D "$TMP/sub.head" -w '%{http_code}' --max-time 10 \
        "https://$HOSTNAME_ARG/sub/$PROBE" || true)
    SEEN=$(grep -i '^x-worker-version:' "$TMP/sub.head" 2>/dev/null | tr -d '\r' | awk '{print $2}')
    [[ "$CODE" == "200" && "$SEEN" == "$WORKER_VERSION" ]] && break
    sleep 5
done
[[ "$SEEN" == "$WORKER_VERSION" ]] || warn "новая версия ($WORKER_VERSION) за 2 минуты так и не показалась (видна ${SEEN:-без метки})"

# Зеркало на VPN-сервере держит ответы воркера час. Без сброса кэша люди ещё
# час читают старую инструкцию и качают старый профиль — а выглядит это так,
# будто развёртывание не сработало. Сбрасываем только теперь, когда новый код
# уже отвечает: раньше зеркало успевало закэшировать на час старую версию.
MIRROR_CACHE=/var/cache/sub-mirror
if [[ -d "$MIRROR_CACHE" ]]; then
    COUNT=$(find "$MIRROR_CACHE" -type f | wc -l | tr -d ' ')
    find "$MIRROR_CACHE" -type f -delete
    say "сбросил кэш зеркала: $COUNT файл(ов)"
fi
echo
if [[ "${CODE:-}" == "200" ]]; then
    say "подписка отвечает: https://$HOSTNAME_ARG/sub/<uuid>"
    python3 - "$TMP/sub.json" <<'PYEOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
# Проверяем связность ссылок: правило не должно указывать на несуществующий тег.
outs = {o["tag"] for o in cfg["outbounds"]}
# Наборов правил у нас больше нет: списки подставлены прямо в конфиг, чтобы
# телефону нечего было качать на старте. Если они вернутся — проверим и их.
sets = {r["tag"] for r in cfg["route"].get("rule_set", [])}
problems = []
if cfg["route"].get("rule_set"):
    problems.append("вернулись скачиваемые наборы правил — телефон не запустится, если их не скачать")
for rule in cfg["route"]["rules"]:
    if rule.get("outbound") and rule["outbound"] not in outs:
        problems.append(f"route: нет outbound {rule['outbound']}")
    for tag in rule.get("rule_set", []):
        if tag not in sets:
            problems.append(f"route: нет rule_set {tag}")
if cfg["route"]["final"] not in outs:
    problems.append("route.final указывает в пустоту")
servers = {s["tag"] for s in cfg["dns"]["servers"]}
for rule in cfg["dns"]["rules"]:
    if rule.get("server") and rule["server"] not in servers:
        problems.append(f"dns: нет сервера {rule['server']}")
    for tag in rule.get("rule_set", []):
        if tag not in sets:
            problems.append(f"dns: нет rule_set {tag}")
if cfg["dns"]["final"] not in servers:
    problems.append("dns.final указывает в пустоту")
by_tag = {o["tag"]: o for o in cfg["outbounds"]}
for s in cfg["dns"]["servers"]:
    detour = s.get("detour")
    if not detour:
        continue
    if detour not in outs:
        problems.append(f"dns: detour {detour} не существует")
    # Ядро отказывается стартовать с detour на пустой direct и пишет
    # «start dns/udp[<тег>]»: такой detour для него бессмыслица.
    elif set(by_tag[detour]) <= {"type", "tag"}:
        problems.append(f"dns: detour {detour} ведёт на пустой outbound — ядро не запустится")
# С sing-box 1.14 outbound с доменом в адресе требует резолвера, если DNS-серверов
# больше одного. Без этого профиль не запускается вообще.
domain_outs = [o for o in cfg["outbounds"] if isinstance(o.get("server"), str) and not o["server"].replace(".", "").isdigit()]
if domain_outs and len(servers) > 1 and not cfg["route"].get("default_domain_resolver") \
        and not all(o.get("domain_resolver") for o in domain_outs):
    problems.append("route.default_domain_resolver не задан, а в адресе сервера домен")
# Списки должны быть непустыми: пустой «российский» список означает, что весь
# трафик пойдёт в туннель, и человек этого не заметит, пока не откроет банк.
# «Российское напрямую» — то правило, где кроме доменов есть и IP-сети: правил
# «напрямую» теперь несколько (сервисы «какой у меня адрес» — тоже напрямую).
direct = [r for r in cfg["route"]["rules"] if r.get("outbound") == "direct" and r.get("domain_suffix")
          and r.get("ip_cidr")]
if not direct:
    problems.append("в конфиге нет правила «российское — напрямую»")
else:
    names = len(direct[0].get("domain", [])) + len(direct[0].get("domain_suffix", []))
    nets = len(direct[0].get("ip_cidr", []))
    if names < 50:
        problems.append(f"список доменов подозрительно короткий: {names}")
    print("российских имён:", names, "| IP-зон:", nets)
print("ссылки внутри конфига:", "; ".join(problems) if problems else "все теги на месте ✅")
print("правил маршрутизации:", len(cfg["route"]["rules"]))
PYEOF
    # Настоящая проверка — тем же ядром, что стоит у людей на телефонах.
    # Наши самодельные проверки ловят оборванные ссылки, но не незнакомые поля
    # и не запрещённые сочетания: на них ядро просто не стартует, и человек
    # видит простыню на пол-экрана вместо работающего VPN.
    if command -v /opt/panel/sing-box >/dev/null; then
        if /opt/panel/sing-box check -c "$TMP/sub.json" 2>"$TMP/check.err"; then
            say "ядро sing-box $(/opt/panel/sing-box version | head -1 | awk '{print $3}') принимает конфиг"
        else
            cat "$TMP/check.err" >&2
            die "ядро отвергает конфиг — на телефоне он тоже не запустится"
        fi
    else
        warn "sing-box не установлен, конфиг проверен только на связность ссылок"
    fi
else
    warn "подписка пока не отвечает (код ${CODE:-нет}) — DNS и маршруты Cloudflare расходятся до минуты"
fi
CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "https://$HOSTNAME_ARG/sub/not-a-uuid" || true)
[[ "$CODE" == "404" ]] && say "мусор в пути отбивается 404" || warn "на мусорный путь ответ $CODE"

# Страница инструкции. Её читают люди, которые про VPN не знают ничего, и
# сломанной её никто не починит: проверяем, что она вообще отдаётся и что в
# ней не осталось неподставленных кусков шаблона.
CODE=$(curl -sS -o "$TMP/page.html" -w '%{http_code}' --max-time 10 "https://$HOSTNAME_ARG/" || true)
if [[ "$CODE" == "200" ]]; then
    PROBLEMS=""
    grep -q '\${' "$TMP/page.html" && PROBLEMS="осталась неподставленная вставка \${…}"
    # Имени хоста на странице нет намеренно: её отдают и origin, и зеркало, и
    # конкретный адрес в карточке только путал людей.
    for NEEDLE in "sing-box" "AmneziaWG" "/sub/" "</html>"; do
        grep -qF -- "$NEEDLE" "$TMP/page.html" || PROBLEMS="$PROBLEMS; нет «$NEEDLE»"
    done
    if [[ -n "$PROBLEMS" ]]; then
        warn "страница инструкции: ${PROBLEMS#; }"
    else
        say "страница инструкции отдаётся: $(wc -c < "$TMP/page.html" | tr -d ' ') байт, оба способа на месте"
    fi
else
    warn "страница инструкции не ответила (код ${CODE:-нет})"
fi
# Синхронизация списков сразу после выкатки: проверяет весь путь админки
# (ключ, подпись, хранилище) и наполняет хранилище, если оно пустое. Не вышло —
# VPN это не ломает: подписка без хранилища работает по-старому.
LISTS_ADMIN="$HERE/../panel/lists-admin.py"
if [[ -n "$KV_ID" && -n "$ADMIN_KEY" && -f "$LISTS_ADMIN" ]]; then
    if python3 "$LISTS_ADMIN" sync > "$TMP/sync.json" 2>"$TMP/sync.err"; then
        python3 - "$TMP/sync.json" <<'PYEOF'
import json, sys
run = json.load(open(sys.argv[1]))
for r in run["results"]:
    state = {"live": "ок", "kept": "ОШИБКА, оставлен прежний", "failed": "ОШИБКА"}.get(r["state"], r["state"])
    print(f"  {r['title']}: {r['count']} строк (+{r.get('added') or 0} / −{r.get('removed') or 0}), {state}"
          + (f" — {r['error']}" if r.get("error") else ""))
PYEOF
        say "списки синхронизированы и лежат в хранилище"
    else
        warn "синхронизация списков не прошла: $(head -c 300 "$TMP/sync.err")"
    fi
fi
echo
echo "Страница для пользователей: https://$HOSTNAME_ARG/"
echo "Подписка:                   https://$HOSTNAME_ARG/sub/<uuid-клиента>"
echo "Ссылка vless:               https://$HOSTNAME_ARG/vless/<uuid-клиента>"
