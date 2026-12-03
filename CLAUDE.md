# vpn-ip-rotator — как здесь работать

Личный VPN для нескольких человек и Telegram-бот, который им управляет.
Этот файл читает Claude CLI на VPN-сервере. Здесь всё, что нужно, чтобы
менять систему самостоятельно и не просить владельца запускать команды.

## Где что живёт

| Что | Где | Как управлять |
|---|---|---|
| Рабочая копия репозитория | VPN-сервер, `/root/vpn-ip-rotator` | git; источник правды — GitHub `UIbodulloev/vpn-ip-rotator`, ветка `main` |
| База ключей (бывший VLESS) | VPN-сервер, панель `3x-ui` на 127.0.0.1:2053 | `panel/client.py`. **VLESS выключен 23.11.2026**: inbound 443 слушает только 127.0.0.1 (`panel/vless-listen.sh status / local / public`), но остаётся — UUID в нём = пароль Hysteria2, из него ключи берут сторож и бот |
| Hysteria2 :39443/UDP | VPN-сервер, `hysteria-server.service` (официальный сервер) | `/etc/hysteria/config.yaml`, ставится `panel/hysteria-official.sh` |
| Сторож «1 ключ = 1 устройство» | VPN-сервер, `device-guard.service` | `panel/device-guard.py status / events / unblock <имя>` |
| Ответчик UDP-пробы :39444 | VPN-сервер, `udp-probe.service` | `panel/udp-probe.py check [IP]`; по нему детектор бота видит, доходит ли UDP |
| Сторож здоровья | VPN-сервер, `vpn-watchdog.timer` раз в минуту | `panel/watchdog.py status / events` |
| Уборщик диска | VPN-сервер, `vpn-janitor.timer` раз в сутки (04:30 МСК) | `panel/janitor.py status / run --dry-run`; он же держит журнал ≤ 500 МБ |
| Зеркало подписок :8443 | VPN-сервер, `sub-mirror.service` (sub.mos8.online) | `panel/sub-mirror.py devices / reset / limit` |
| AmneziaWG 3.1 | VPN-сервер, контейнер `awg31` (UDP 51260) | `awg31/*.sh` |
| AmneziaWG 2.0 | контейнер `amnezia-awg2` — **выключен с 09.11.2026** (restart=no), не поднимать | все переведены на VLESS/Hysteria2; конфиги сохранены в `/opt/panel/backup/amnezia-awg2-*` |
| Генератор подписок | Cloudflare Worker, origin.mos8.online | `subs/worker.js`, выкатка `vpnctl worker` |
| Telegram-бот | сервер medbot (91.218.115.82), `vpn-rotator.service`, код в `/opt/vpn-rotator` | только через `vpnctl bot-*` |
| Статистика | medbot, `/var/lib/vpn-rotator/stats.db` (SQLite, почасово: адрес × протокол × клиент) | `rotator/stats.py`; снимок с VPN-сервера — `panel/stats-snapshot.py` раз в 5 мин |
| Веб-админка | https://admin.mos8.online → nginx на medbot → бот на 127.0.0.1:8787 | вход — TOTP, секрет выпускает `/admin` в боте; `rotator/admin.py` (вход, маршруты, подтверждения), `admin_pages.py` (страницы), `admin_ops.py` (действия — те же, что у бота), `admin_ui.py` (дизайн-система, графики SVG) |
| Журнал смен адреса | medbot, `/var/lib/vpn-rotator/rotations.jsonl` — бессрочный, строка на смену (в `state.json` только последние 50) | пишет `State.record_rotation`; у автоматической смены — показания проб (`probe`) и портрет адреса из статистики (`was`); читает раздел «Адреса» (`rotator/blocks.py`) |
| Списки маршрутизации | генератор подписок, хранилище Cloudflare KV `vpn-subscriptions-lists` | синхронизация по расписанию воркера (`SYNC_CRON`, каждые 6 ч) и из админки («Маршруты»); админка ходит через `panel/lists-admin.py` на VPN-сервере (ключ `/opt/panel/lists-admin.key`, на medbot его нет) |

Скрипты панели работают из `/opt/panel` — это копии `panel/` из репозитория.

Графики админки — одна система в `rotator/admin_ui.py` (`stacked_bars`, `line_chart`, `share`,
`bar_list`, `timeline`): геометрия на HTML и CSS, подсказка по наведению и нажатию без скриптов,
под каждым графиком таблица. Цвета протоколов (`--p-*`) проверены на различимость в обеих темах —
менять только вместе с проверкой. Скриптов на страницах нет, кроме двух, каждый разрешён в CSP
по хешу только на своей странице (`LOGIN_JS` и `ORDER_JS` в `admin_ui.py`, `script_csp` в `admin.py`):
вход — шесть ячеек кода и автоотправка, «Порядок людей» — перетаскивание. Без скриптов обе страницы
работают (кнопка «Войти», номера в полях).

## Главный инструмент: vpnctl

```
vpnctl status        здоровье всего: службы, память, сторож, подписка, бот
vpnctl ship          push → panel → worker (если менялся subs/) → бот (если менялся rotator/)
vpnctl panel         panel/ → /opt/panel, перезапуск сторожа/зеркала при их изменении
vpnctl worker        выкатить subs/worker.js на Cloudflare и проверить подписку
vpnctl bot-test      тесты бота на medbot на коммите из GitHub
vpnctl bot-deploy    выкатить бота на medbot (тесты → копия → перезапуск → откат при сбое)
vpnctl bot-rollback  вернуть предыдущую версию бота
vpnctl bot-logs [N]  журнал бота
```

## Порядок любой правки

1. `cd /root/vpn-ip-rotator && git pull --ff-only`
2. Правка. Для бота и сторожа — тест в `tests/` (сторож: `tests/test_guard.py`,
   работает без сети; запуск здесь: `python3 -m unittest tests.test_guard`).
3. `git commit` (сообщение по-русски, как в истории) → `vpnctl ship`.
4. `vpnctl status` — убедиться, что всё зелёное.

На medbot нет доступа к консоли — и не нужен: ключ VPN-сервера там пускает
только в `ops/vpn-rotator-ops` (status, logs, test, deploy, rollback, restart).
Выкатывается только то, что уже лежит в origin/main, и только после тестов.

## Как устроена подписка (коротко)

- Телефон (sing-box) качает `https://sub.mos8.online:8443/sub/<UUID>`. Зеркало
  привязывает ссылку к устройству и отдаёт копию ответа воркера (кэш 1 час).
- Воркер собирает конфиг sing-box: один исходящий `proxy` — Hysteria2 (VLESS
  убран 23.11.2026; где UDP не проходит — запасной профиль AmneziaWG 3.1),
  российское напрямую, заблокированное в РФ (даже в .ru) — через VPN, QUIC — отказ с `no_drop`.
- Заблокированное: курируемые списки itdoginfo (Russia/inside) и antifilter
  community, из них берутся только домены, попадающие под «российское».
- `https://origin.mos8.online/health` — состояние списков: режим (kv/live), источники, `problems`.
- Списки: зоны .ru/.su/.рф и др. зашиты в `RU_TLDS`; домены и IP-сети России —
  opencck, заблокированное — itdoginfo и antifilter (`DEFAULT_SOURCES`). Воркер
  качает их сам по расписанию и кладёт в KV; подписка берёт готовое. Плохой ответ
  источника (ошибка, пустота, мусор, сокращение вдвое) рабочий список не затирает —
  остаётся последняя хорошая версия, ошибка видна в `/health`, сторож шлёт тревогу.
  Пустое хранилище — подписка качает источники на запрос, как раньше.
  Откат на работу без хранилища: `LISTS_MODE=builtin vpnctl worker`; обратно — `vpnctl worker`.
  Ручная синхронизация: `/opt/panel/lists-admin.py sync [id]`, состояние — `... state`.
- Android-приложения мимо VPN — `BYPASS_APPS_LIST` (пакет и название; только
  проверенные по RuStore/Google Play, без браузеров). Идут мимо VPN целиком
  (`exclude_package`) и вторым рубежом `package_name → direct`.
- Сервисы «какой у меня адрес» (`IP_CHECK_DOMAINS`) — напрямую: иначе они
  отвечают приложениям адресом сервера.
- Параметры воркер получает при выкатке из `/opt/panel/hysteria2.env`; из
  `/opt/panel/reality-params.env` берётся только домен (HOST).

## Детектор блокировок (бот)

Раз в минуту с medbot: свой канал → UDP-проба на 39444 (рабочий канал) →
TCP 22 (контрольный). UDP отвечает — всё в порядке, даже если TCP к адресу
режут (так уже бывало, Hysteria2 при этом работал). UDP молчит, а 22 открыт —
блок UDP, ротация не поможет, только сообщение. Молчат оба — блок адреса,
ротация. Порт пробы — `vpn.udp_probe_port` (по умолчанию в коде, 0 — старая
TCP-проба по `probe_port`).

## Сторож устройств

Видит живые подключения VLESS (API ядра) и Hysteria2 (API статистики). Два
живых подключения ключа из разных /24 дольше ~1,5 мин → пришедший позже
отрезается на 30 мин; бот присылает владельцу событие. Лимит на ключ — из
`/var/lib/sub-mirror/devices.json` (кнопки бота «Разрешить два устройства»).
Режим — `/opt/panel/device-guard.env` (`MODE=enforce` или `notify`).
Hysteria2 проверяет каждый вход через сторож: если служба лежит, новые
подключения Hysteria2 не пускаются — чинить первым делом.
Откат Hysteria2 на sing-box: `/opt/panel/hysteria-official.sh rollback`.

## Сторож здоровья

`panel/watchdog.py` раз в минуту: упавшие службы и контейнеры поднимает,
неотвечающие (ядро VLESS, Hysteria2, сторож, зеркало) перезапускает со
второго провала, следит за памятью, свопом, диском, нагрузкой и OOM, раз в
5 минут проверяет бота на medbot (лёг — перезапускает), раз в 6 часов —
`https://origin.mos8.online/health` (не перешёл ли генератор на запасные
списки). Ещё он раз в минуту ставит приоритеты для убийства при нехватке памяти:
VPN-процессам (Hysteria2, 3x-ui, AmneziaWG, сторож, зеркало, проба)
`oom_score_adj -800`, Claude CLI и его командам `+1000` и группе
tmux/SSH, где он запущен, — потолок 350 МБ (своп 150 МБ). Если тесно, ядро
убьёт Claude, а не VPN. События — в `/var/lib/vpn-watchdog/events.jsonl`, бот забирает их
раз в минуту вместе с событиями сторожа устройств и пишет владельцу. Если
VPN-сервер не отвечает по SSH 3 минуты, бот пишет об этом сам.

## Уборщик диска и журнал

Диск 9,8 ГБ. `panel/janitor.py run` раз в сутки удаляет старые ядра (оставляет
работающее и самое новое), старые версии Claude CLI, кэш apt, старые
ротированные логи и безымянные слои Docker. Освободил больше 200 МБ или диск
и после уборки занят на 85%+ — событие боту. `janitor.py install` (повтор
безопасен) ставит таймер и настройки журнала: `journalctl` ≤ 500 МБ, уровень
info, без болтовни systemd о каждом входе бота по SSH (раньше 80 МБ в сутки);
rsyslog выключен — всё смотреть в `journalctl`.

Тарифа больше 843 МБ не будет — это решение владельца. Не предлагай его;
если тесно, ищи, что съело память.

## Нельзя

- Печатать в ответах содержимое секретов: `/root/.config/vpn/cf-deploy-token`,
  `/opt/panel/*.env`, `/opt/panel/credentials`, `/etc/hysteria/config.yaml`,
  UUID и пароли из базы панели.
- Перезапускать `3x-ui`/xray и `hysteria-server` без причины — это рвёт
  сессии всем. Выдача ключей их перезапуска не требует.
- Менять `/opt/panel` руками в обход репозитория — следующий `vpnctl panel`
  вернёт файлы из git.
- Держать тяжёлые процессы: у сервера 843 МБ памяти. Не запускать сборки,
  браузеры, большие загрузки; закончил — выходи.
- Пушить мимо `main` или переписывать историю (`--force`).

## Если токена Cloudflare нет

`vpnctl worker` скажет об этом. Владелец кладёт токен один раз (права:
Workers Scripts Edit, Workers Routes Edit, DNS Edit, Zone Read):

```
install -d -m 700 /root/.config/vpn && read -rsp 'Токен: ' t && printf '%s' "$t" > /root/.config/vpn/cf-deploy-token && chmod 600 /root/.config/vpn/cf-deploy-token; echo
```
