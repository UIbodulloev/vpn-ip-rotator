"""Telegram-бот: единственный интерфейс управления.

Long-polling идёт через релей, поэтому на российском сервере ничего проксировать
не нужно — api.telegram.org оттуда всё равно недоступен.

Мастер настройки устроен так, чтобы руками не вводить ничего, кроме двух токенов:
сервер, зона и DNS-запись выбираются кнопками из того, что вернул API.
"""

from __future__ import annotations

import json
import re
import shlex
import threading
import time
from pathlib import Path
from typing import Any

from . import costs, guide, log, modes, probes, remote, sshkeys, ui
from .config import Secrets, domain_of, masked, set_tuned, tuned
from .engine import Engine
from .relay import Relay

logger = log.get("bot")

# Интерактивные проверки не должны заставлять человека ждать: лучше быстрая
# ошибка, чем полминуты тишины.
UI_TIMEOUT = 12.0

# Потолок длины long-poll независимо от конфига.
MAX_POLL_SEC = 25

# Порядок обязательных шагов. CF_ZONE_ID выставляется по дороге, отдельным
# шагом не показывается — пользователю про zone_id знать незачем.
REQUIRED_STEPS = [
    ("UPCLOUD_TOKEN", "Токен UpCloud"),
    ("SERVER_UUID", "Сервер"),
    ("CF_TOKEN", "Токен Cloudflare"),
    ("CF_A_RECORD_ID", "Домен и DNS-запись"),
]

# Что остаётся между ротациями. Storage Template обязателен во время операции,
# вопрос только в том, удалять его после или держать.
STORAGE_POLICIES = [
    ("none", "Ничего не хранить", 0, 0,
     "Storage Template делается на время ротации и удаляется после. Между ротациями "
     "платить не за что, но и восстановить сервер будет нечем."),
    ("bkp", "Только Backup", 1, 0,
     "Самый свежий Backup хранится как страховка: дешевле Storage Template и "
     "переживает удаление сервера. Развернуть из него сервер напрямую нельзя."),
    ("tpl", "Только Storage Template", 0, 1,
     "Storage Template не удаляется после ротации — из него можно поднять сервер "
     "заново через /rollback. Дороже Backup."),
    ("both", "Backup и Storage Template", 1, 1,
     "И страховка, и точка отката. Самый дорогой вариант."),
]


OPTIONAL_KEYS = [
    ("UPCLOUD_ADMIN_TOKEN", "Админ-токен UpCloud", "чтобы recreate работал под субаккаунтом"),
    ("UPCLOUD_SUBACCOUNT", "Логин субаккаунта", "в паре с админ-токеном"),
    ("CF_AAAA_RECORD_ID", "AAAA-запись", "обновлять заодно и IPv6"),
    ("SUB_BASE_URL", "Генератор подписок", "белые списки для телефонов"),
    ("SSH_KEY_PATH", "SSH-ключ агента", "контейнеры, протоколы и плавающий адрес"),
    ("SSH_PUBKEY", "SSH-ключ, публичный", "прописать новому серверу при копии и переезде"),
]

# Единственный источник правды по командам: из него строится и /help, и меню
# Telegram (setMyCommands), чтобы они не разъезжались.
COMMANDS = [
    ("menu", "единое меню: всё управление в одном месте"),
    ("admin", "веб-админка со статистикой: адрес и вход через Google Authenticator"),
    ("server", "управление сервером: питание, хранение, контейнеры"),
    ("settings", "настройки: автоматика, хранение, доступы"),
    ("awg", "AmneziaWG 3.1: конфиги для роутеров"),
    ("vless", "VLESS Reality: ссылки для телефонов"),
    ("status", "адрес, состояние сервера, последние пробы"),
    ("probe", "проверить доступность VPN прямо сейчас"),
    ("ip", "что у сервера и что стоит в DNS"),
    ("simulate", "холостой прогон: что сделала бы автоматика"),
    ("plan", "что именно сделает каждый режим на вашем сервере"),
    ("costs", "расходы в UpCloud: за что и сколько"),
    ("servers", "все серверы аккаунта, включая забытые"),
    ("rotate", "сменить адрес"),
    ("mode", "режим автоматики: auto / clone / move / floating"),
    ("pause", "выключить автоматику"),
    ("resume", "включить автоматику"),
    ("log", "последние строки журнала"),
    ("setup", "пошаговая настройка доступов"),
    ("check", "проверить все доступы"),
    ("diag", "диагностика: версия, PID, чаты, чего ждёт бот"),
    ("guide", "справка: как работает, режимы, ключи, проверки"),
    ("zones", "зоны UpCloud"),
    ("plans", "планы UpCloud"),
    ("rollback", "пересоздать сервер из последнего Storage Template"),
]

def _plural(count: int) -> str:
    """«Ещё 1 сервер» / «Ещё 2 сервера» / «Ещё 5 серверов»."""
    tail = count % 100
    if 11 <= tail <= 14:
        word = "серверов"
    elif count % 10 == 1:
        word = "сервер"
    elif count % 10 in (2, 3, 4):
        word = "сервера"
    else:
        word = "серверов"
    return f"Ещё {count} {word}"


def _help_text() -> str:
    """Собирается из COMMANDS, чтобы список в чате не расходился с меню."""
    by_name = dict(COMMANDS)
    blocks = []
    for title, names in HELP_GROUPS:
        rows = [f"/{n} — {by_name[n]}" for n in names if n in by_name]
        blocks.append(title + "\n" + "\n".join(rows))
    return "Команды\n\n" + "\n\n".join(blocks)


HELP_GROUPS = [
    ('Главное', ['menu', 'server', 'settings', 'awg', 'vless']),
    ('Наблюдение', ['admin', 'status', 'probe', 'ip', 'log']),
    ('Проверка вхолостую', ['simulate', 'plan', 'costs', 'servers']),
    ('Управление', ['rotate', 'mode', 'pause', 'resume', 'rollback']),
    ('Настройка', ['setup', 'check', 'diag', 'zones', 'plans']),
    ('Справка', ['guide']),
]


HELP = _help_text()

# Одна и та же «подвал-клавиатура» на всех экранах — чтобы не искать, куда идти.
MAIN_KEYBOARD = [
    [{"text": "📊 Состояние", "callback_data": "cmd:status"},
     {"text": "🔍 Проверить", "callback_data": "cmd:probe"}],
    [{"text": "📖 Инструкция", "callback_data": "guide:menu"},
     {"text": "⚙️ Настройка", "callback_data": "wiz:board"}],
]

FIELD_PROMPTS = {
    "UPCLOUD_TOKEN": (
        "Токен UpCloud — им агент останавливает сервер, заказывает адреса и создаёт серверы.\n\n"
        "Где взять: панель UpCloud → People → API tokens → Create token.\n"
        "Начинается с ucat_\n\n"
        "Пришлите его сообщением — я удалю его сразу после чтения."
    ),
    "CF_TOKEN": (
        "Токен Cloudflare — им агент переписывает DNS-запись после смены адреса.\n\n"
        "Где взять: dash.cloudflare.com → My Profile → API Tokens → Create Token "
        "→ Create Custom Token.\n"
        "Права: Zone → DNS → Edit, и больше ничего.\n"
        "Zone Resources: Include → Specific zone → ваш домен.\n"
        "Global API Key не подойдёт — он даёт слишком много.\n\n"
        "Пришлите токен — я удалю сообщение сразу после чтения."
    ),
    "UPCLOUD_ADMIN_TOKEN": (
        "Админ-токен UpCloud (необязательно).\n\n"
        "Нужен, только если основной токен выпущен под субаккаунтом. После recreate "
        "появляется новый сервер, которого в правах субаккаунта нет — с этим токеном "
        "агент выдаст права сам.\n\n"
        "Пришлите токен или /skip."
    ),
    "UPCLOUD_SUBACCOUNT": (
        "Логин субаккаунта UpCloud (необязательно) — кому выдавать права после recreate.\n\n"
        "Пришлите логин или /skip, если работаете под основным аккаунтом."
    ),
    "SSH_KEY_PATH": (
        "Путь к приватному SSH-ключу на ЭТОМ сервере (необязательно).\n\n"
        "Нужен только режиму floating. Заведите отдельный ключ, не тот, которым ходите руками:\n"
        "  ssh-keygen -t ed25519 -f /etc/vpn-rotator/id_vpn -N \"\"\n\n"
        "Пришлите путь или /skip."
    ),
    "SSH_PUBKEY": (
        "Публичный SSH-ключ — пропишется новому серверу при копии и переезде, "
        "чтобы вы не потеряли к нему доступ.\n\n"
        "В UpCloud нет общего хранилища ключей: ключ передаётся строкой при создании "
        "сервера. Строка целиком, начинается с ssh-ed25519 или ssh-rsa.\n\n"
        "/auto — взять из файла рядом с приватным ключом (<путь>.pub)\n"
        "/skip — пропустить"
    ),
    "VPN_DOMAIN": "Домен, чью DNS-запись переписывать. Например vpn.example.com",
    "SUB_BASE_URL": (
        "Адрес генератора подписок — он отдаёт телефонам конфиг с белыми списками, "
        "чтобы банки и Госуслуги шли напрямую. Он же отдаёт страницу с инструкцией, "
        "ссылку на которую бот кладёт в сообщение для человека.\n\n"
        "Воркер на Cloudflare (subs/deploy.sh): https://sub.example.com\n"
        "Зеркало на VPN-сервере (panel/sub-mirror-install.sh): "
        "https://sub2.example.com:8443 — порт нужен, 443 там занят Xray.\n\n"
        "Без пути и без слэша на конце."
    ),
    "SERVER_UUID": "UUID сервера в UpCloud.",
    "CF_ZONE_ID": "Zone ID зоны в Cloudflare — со страницы обзора домена.",
    "CF_A_RECORD_ID": "ID A-записи в Cloudflare.",
    "CF_AAAA_RECORD_ID": "ID AAAA-записи в Cloudflare. /skip — не обновлять IPv6.",
}


# Что считать осмысленным значением. Без этого бот молча принимал мусор,
# а падало всё позже и в другом месте — на вызовах API.
def _check_upcloud_token(v: str) -> str:
    if v.startswith("ucat_") and len(v) >= 20:
        return ""
    if ":" in v and len(v) >= 8:
        return ""            # легаси-пара логин:пароль
    return ("Токен UpCloud начинается с ucat_ и длиннее 30 символов.\n\n"
            "Панель показывает полное значение ОДИН раз — сразу при создании. "
            "Если окно уже закрыто, значение не восстановить: создайте новый токен "
            "(People → API tokens → Create token) и скопируйте его целиком кнопкой копирования.")


def _check_cf_token(v: str) -> str:
    if len(v) >= 30 and " " not in v:
        return ""
    return ("Токен Cloudflare — сплошная строка примерно из 40 символов без пробелов.\n\n"
            "dash.cloudflare.com → My Profile → API Tokens → Create Token → Create Custom Token.\n"
            "Показывается один раз при создании; Global API Key не подойдёт.")


def _check_uuid(v: str) -> str:
    return "" if re.fullmatch(r"[0-9a-fA-F-]{32,36}", v) else "Это не похоже на UUID (36 символов с дефисами)."


def _check_hex32(v: str) -> str:
    return "" if re.fullmatch(r"[0-9a-fA-F]{32}", v) else "Идентификатор Cloudflare — 32 шестнадцатеричных символа."


def _check_pubkey(v: str) -> str:
    return "" if v.startswith(("ssh-", "ecdsa-")) else "Публичный ключ начинается с ssh-ed25519 или ssh-rsa."


def _check_keypath(v: str) -> str:
    if not v.startswith("/"):
        return "Нужен абсолютный путь к файлу ключа на ЭТОМ сервере."
    if not Path(v).exists():
        return f"Файла {v} на этом сервере нет. Проверьте путь."
    return ""


# --- Страницы в списках ------------------------------------------------------
# Людей десятки, а в одном сообщении Telegram — 4096 символов и разумная
# клавиатура в пару экранов. Поэтому любой список людей идёт страницами по
# PAGE_SIZE, кнопки — в два столбца, а листание правит то же сообщение, а не
# шлёт новое.

PAGE_SIZE = 10


def _page(items: list, page: int, per: int = PAGE_SIZE) -> tuple[list, int, int]:
    """(кусок списка, номер страницы, всего страниц). Номер вне диапазона
    прижимается к краю: список мог стать короче, пока человек листал."""
    pages = max(1, -(-len(items) // per))
    page = min(max(int(page), 0), pages - 1)
    return items[page * per:(page + 1) * per], page, pages


def _nav(kind: str, page: int, pages: int) -> list[list[dict]]:
    """Ряд «◀️ 2 / 5 ▶️». На единственной странице — ничего."""
    if pages <= 1:
        return []
    return [[
        {"text": "◀️", "callback_data": f"pg:{kind}:{page - 1}"} if page > 0
        else {"text": "·", "callback_data": "noop"},
        {"text": f"{page + 1} / {pages}", "callback_data": "noop"},
        {"text": "▶️", "callback_data": f"pg:{kind}:{page + 1}"} if page < pages - 1
        else {"text": "·", "callback_data": "noop"},
    ]]


def _two_columns(buttons: list[dict]) -> list[list[dict]]:
    return [buttons[i:i + 2] for i in range(0, len(buttons), 2)]


def _check_client_name(v: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", v):
        return ""
    return ("Имя пойдёт в команду на сервере, поэтому только латиница, цифры, дефис и "
            "подчёркивание, до 32 символов.\n\nНапример: keenetic-home, iphone-oleg")


def _check_sub_base(v: str) -> str:
    # Порт нужен зеркалу на VPN-сервере: 443 там занят Xray, оно живёт на 8443.
    if re.fullmatch(r"https://[A-Za-z0-9.-]+[A-Za-z0-9](:\d{1,5})?", v.rstrip("/")):
        return ""
    return ("Нужен адрес вида https://sub.example.com или https://sub.example.com:8443 — "
            "без пути и без слэша на конце.\n\n"
            "Это хост, на который развёрнут генератор подписок: воркер "
            "(subs/deploy.sh) либо зеркало на VPN-сервере (panel/sub-mirror-install.sh).")


def _check_domain(v: str) -> str:
    return "" if "." in v and " " not in v else "Домен выглядит как vpn.example.com"


def _check_plain(v: str) -> str:
    return "" if v and " " not in v else "Значение не должно быть пустым и содержать пробелы."


VALIDATORS = {
    "UPCLOUD_TOKEN": _check_upcloud_token,
    "UPCLOUD_ADMIN_TOKEN": _check_upcloud_token,
    "UPCLOUD_SUBACCOUNT": _check_plain,
    "SERVER_UUID": _check_uuid,
    "CF_TOKEN": _check_cf_token,
    "CF_ZONE_ID": _check_hex32,
    "CF_A_RECORD_ID": _check_hex32,
    "CF_AAAA_RECORD_ID": _check_hex32,
    "SSH_KEY_PATH": _check_keypath,
    "SSH_PRIVATE_KEY": sshkeys.looks_like_private,
    "AWG_CLIENT_NAME": _check_client_name,
    "VLESS_CLIENT_NAME": _check_client_name,
    "VLESS_PAIR_NAME": _check_client_name,
    "SUB_BASE_URL": _check_sub_base,
    "SSH_PUBKEY": _check_pubkey,
    "VPN_DOMAIN": _check_domain,
}


# Поля, сообщение с которыми удаляется из переписки сразу после чтения.
SECRET_FIELDS = ("UPCLOUD_TOKEN", "UPCLOUD_ADMIN_TOKEN", "CF_TOKEN", "SSH_PRIVATE_KEY")


def is_secret(key: str) -> bool:
    return key in SECRET_FIELDS or "TOKEN" in key


def preview(value: str) -> str:
    """Показать присланное, не раскрывая его целиком."""
    if len(value) <= 8:
        return f"«{value}» ({len(value)} симв.)"
    return f"«{value[:4]}…{value[-2:]}» ({len(value)} симв.)"


class Bot:
    def __init__(self, relay: Relay, secrets: Secrets, engine: Engine, cfg):
        self.relay = relay
        self.secrets = secrets
        self.engine = engine
        self.cfg = cfg
        self.token = secrets.get("TG_BOT_TOKEN")
        # Разрешённых чатов может быть несколько через запятую: обычно личка
        # плюс группа. Первый — основной, в него уходят уведомления.
        self.admins = [a.strip() for a in str(secrets.get("TG_ADMIN_ID")).split(",") if a.strip()]
        self.admin = self.admins[0] if self.admins else ""
        self._unknown_chats_seen: set[str] = set()
        self.offset = 0
        self._picks: dict[str, list] = {}
        self._lock = threading.Lock()
        # Сообщение, которое сейчас листают: show() правит его, а не шлёт новое.
        # Апдейты обрабатываются по одному (self._lock), поэтому поле не гоняется.
        self._turn_msg = 0

    # Ожидаемое поле живёт в state, а не в памяти: перезапуск сервиса посреди
    # мастера не должен молча съедать следующее сообщение пользователя.
    @property
    def awaiting(self) -> str:
        return self.engine.state["awaiting"] or ""

    @awaiting.setter
    def awaiting(self, value: str) -> None:
        self.engine.state["awaiting"] = value or ""

    # --- транспорт ----------------------------------------------------------

    def api(self, method: str, payload: dict[str, Any] | None = None, timeout: float | None = None) -> Any:
        response = self.relay.request(
            "tg", "POST", f"/bot{self.token}/{method}", json=payload or {}, timeout=timeout
        )
        try:
            body = response.json()
        except ValueError:
            logger.warning("Telegram %s вернул не-JSON (HTTP %s)", method, response.status_code)
            return None
        if not body.get("ok"):
            description = str(body.get("description") or "")
            if "Conflict" in description or "terminated by other" in description:
                # Классическая причина «половина сообщений пропадает»: два
                # процесса с одним токеном тянут getUpdates, и Telegram отдаёт
                # каждое обновление только одному из них.
                logger.error(
                    "КОНФЛИКТ: этот токен опрашивает кто-то ещё (%s). "
                    "Проверьте: pgrep -af 'rotator run'. Лишний процесс надо убить, "
                    "иначе сообщения будут теряться через одно.", description
                )
            else:
                logger.warning("Telegram %s: %s", method, description)
            return None
        return body.get("result")

    def send(self, text: str, keyboard: list[list[dict]] | None = None, chat: str = "") -> int:
        payload: dict[str, Any] = {
            "chat_id": chat or self.admin,
            "text": text[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if keyboard:
            payload["reply_markup"] = {"inline_keyboard": keyboard}
        result = self.api("sendMessage", payload)
        if result is None:
            # Неожиданный символ в значении не должен превращать бота в молчуна:
            # повторяем то же самое без разметки.
            payload["text"] = ui.strip_tags(text)[:4000]
            payload.pop("parse_mode", None)
            result = self.api("sendMessage", payload)
        return (result or {}).get("message_id", 0)

    def edit(self, message_id: int, text: str, keyboard: list[list[dict]] | None = None) -> None:
        if not message_id:
            return
        payload = {
            "chat_id": self.admin,
            "message_id": message_id,
            "text": text[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
            "reply_markup": {"inline_keyboard": keyboard or []},
        }
        if self.api("editMessageText", payload) is None:
            payload["text"] = ui.strip_tags(text)[:4000]
            payload.pop("parse_mode", None)
            self.api("editMessageText", payload)

    def show(self, text: str, keyboard: list[list[dict]] | None = None) -> int:
        """Показать экран: при листании — в том же сообщении, иначе новым."""
        if self._turn_msg:
            self.edit(self._turn_msg, text, keyboard)
            return self._turn_msg
        return self.send(text, keyboard)

    def send_document(self, filename: str, content: str, caption: str = "") -> bool:
        """Отправить файл в чат. Нужно для конфигов: приложения импортируют их файлом."""
        response = self.relay.request(
            "tg", "POST", f"/bot{self.token}/sendDocument",
            data={"chat_id": self.admin, "caption": caption[:1000], "parse_mode": "HTML"},
            files={"document": (filename, content.encode("utf-8"), "text/plain")},
            timeout=60,
        )
        try:
            ok = bool(response.json().get("ok"))
        except ValueError:
            ok = False
        if not ok:
            logger.warning("не удалось отправить файл %s: HTTP %s", filename, response.status_code)
        return ok

    def delete(self, chat_id: Any, message_id: int) -> None:
        self.api("deleteMessage", {"chat_id": chat_id, "message_id": message_id})

    def answer_callback(self, callback_id: str, text: str = "") -> None:
        self.api("answerCallbackQuery", {"callback_query_id": callback_id, "text": text[:190]})

    # --- цикл ---------------------------------------------------------------

    def run(self, stop_event: threading.Event) -> None:
        configured = int(self.cfg.get("telegram.poll_timeout_sec", 25))
        # Cloudflare рвёт слишком долгие запросы через воркер-релей, и опрос
        # начинает срываться. Ограничиваем независимо от того, что в конфиге:
        # старые config.toml остаются с прежним значением, install.sh их не трогает.
        poll = min(configured, MAX_POLL_SEC)
        if poll != configured:
            logger.warning("long-poll укорочен с %s до %s с: через релей длинные "
                           "запросы обрывает Cloudflare", configured, poll)
        import os

        from . import __version__

        me = self.api("getMe")
        if me:
            logger.info("бот @%s на связи · версия %s · PID %s · long-poll %s с · "
                        "видит весь текст в группах: %s · разрешённые чаты: %s",
                        me.get("username", "?"), __version__, os.getpid(), poll,
                        me.get("can_read_all_group_messages"), ", ".join(self.admins) or "—")
            self.warn_about_privacy(me)
            self.publish_commands()
        else:
            logger.error("Telegram недоступен — проверьте релей и токен бота")

        failures = 0
        while not stop_event.is_set():
            try:
                updates = self.api(
                    "getUpdates",
                    {
                        "offset": self.offset,
                        "timeout": poll,
                        "allowed_updates": ["message", "callback_query"],
                    },
                    timeout=poll + 20,
                ) or []
                if failures >= 3:
                    self.send(f"🟢 связь с Telegram восстановилась (было {failures} обрывов подряд)")
                failures = 0
                if updates:
                    logger.info("получено апдейтов: %s (%s)", len(updates),
                                ", ".join(_describe(u) for u in updates))
                for update in updates:
                    self.offset = update["update_id"] + 1
                    # Обработка уносится в отдельный поток: один медленный вызов
                    # API иначе застопорил бы опрос, и Telegram успевал отвечать
                    # «query is too old» на следующие нажатия.
                    threading.Thread(
                        target=self._handle_safely, args=(update,), name="update", daemon=True
                    ).start()
            except Exception as exc:                           # noqa: BLE001
                failures += 1
                logger.warning("long-poll сорвался (%s подряд): %s", failures, exc)
                stop_event.wait(min(5 * failures, 60))

    def _handle_safely(self, update: dict[str, Any]) -> None:
        try:
            with self._lock:            # апдейты по одному: мастер имеет состояние
                self.handle(update)
        except Exception as exc:                               # noqa: BLE001
            logger.exception("ошибка обработки апдейта: %s", exc)
            self.send(f"❌ {exc}")

    def handle(self, update: dict[str, Any]) -> None:
        if "callback_query" in update:
            return self.on_callback(update["callback_query"])
        message = update.get("message") or {}
        chat = message.get("chat") or {}
        chat_id = str(chat.get("id", ""))
        if chat_id not in self.admins:
            logger.info("сообщение из чата %s (%s) не в списке разрешённых",
                        chat_id, chat.get("type", "?"))
            self.offer_chat(chat_id, chat)
            return
        text = (message.get("text") or "").strip()
        if not text:
            return
        # В журнал — факт получения, но не содержимое: там бывают токены.
        logger.info("сообщение от админа: %s символов, ждём поле %r",
                    len(text), self.awaiting or "—")
        if self.awaiting and not text.startswith("/"):
            logger.info("→ как значение поля %s", self.awaiting)
            return self.on_setup_value(message, text)
        logger.info("→ как команда %r", text.split()[0][:20] if text else "")
        self.on_command(text)

    # --- команды ------------------------------------------------------------

    def on_command(self, text: str) -> None:
        command, _, argument = text.partition(" ")
        command = command.split("@")[0].lower()
        argument = argument.strip()

        if command.startswith("/guide"):
            return self.cmd_guide(command)
        if command in ("/start", "/help"):
            self.send(
                ui.joined(ui.title("Команды", "🤖"), ui.esc(HELP.split("\n", 2)[-1].strip())),
                [[{"text": "🧭 Шпаргалка: что делать", "callback_data": "guide:howto"}]]
                + MAIN_KEYBOARD,
            )
        elif command == "/menu":
            self.main_menu()
        elif command == "/admin":
            self.cmd_admin()
        elif command == "/server":
            self.server_menu()
        elif command == "/settings":
            self.settings_menu()
        elif command == "/awg":
            self.awg_menu()
        elif command == "/vless":
            self.vless_menu()
        elif command == "/status":
            self.send(self.status_text(), MAIN_KEYBOARD)
        elif command == "/probe":
            self.cmd_probe()
        elif command == "/simulate":
            self.cmd_simulate()
        elif command == "/plan":
            self.cmd_plan(argument)
        elif command == "/costs":
            self.cmd_costs()
        elif command == "/servers":
            self.cmd_servers()
        elif command == "/ip":
            self.cmd_ip()
        elif command == "/rotate":
            self.cmd_rotate(argument)
        elif command == "/mode":
            self.cmd_mode(argument)
        elif command == "/zones":
            self.cmd_zones()
        elif command == "/plans":
            self.cmd_plans()
        elif command == "/pause":
            self.engine.state["paused"] = True
            self.send("⏸ автоматика на паузе. Пробы продолжаются, ротация — нет.")
        elif command == "/resume":
            self.engine.state["paused"] = False
            self.send("▶️ автоматика включена.")
        elif command == "/log":
            lines = log.tail(25)
            self.send("Журнал:\n\n" + ("\n".join(lines) if lines else "пусто"))
        elif command == "/setup":
            self.setup_board()
        elif command == "/check":
            self.cmd_check()
        elif command == "/diag":
            self.cmd_diag()
        elif command == "/rollback":
            self.cmd_rollback()
        elif command in ("/cancel", "/skip", "/auto"):
            self.cmd_wizard_control(command)
        else:
            self.send("Не знаю такой команды.\n\n" + HELP)

    def cmd_guide(self, command: str) -> None:
        page = command.replace("/guide", "").lstrip("_")
        if page in guide.PAGES:
            return self.show_guide(page)
        rows = [[{"text": heading, "callback_data": f"guide:{key}"}]
                for key, (heading, _) in guide.PAGES.items()]
        rows.append([{"text": "⚙️ Перейти к настройке", "callback_data": "wiz:board"}])
        self.send(ui.joined(ui.title("Инструкция", "📖"), ui.esc(guide.MENU.split("\n", 2)[-1].strip())), rows)

    def show_guide(self, page: str) -> None:
        heading, body = guide.PAGES[page]
        others = [[{"text": t, "callback_data": f"guide:{k}"}]
                  for k, (t, _) in guide.PAGES.items() if k != page]
        self.send(
            ui.joined(ui.title(heading), ui.esc(body.split("\n", 2)[-1].strip())),
            others + [[{"text": "⚙️ Настройка", "callback_data": "wiz:board"}]],
        )

    def status_text(self) -> str:
        state = self.engine.state
        probe = state["last_probe"] or {}
        mode = state["mode"] or self.cfg.get("rotation.mode", "auto")
        verdict = state["last_verdict"]

        head = ui.title("Состояние", _verdict_emoji(verdict))
        server = ui.table([
            ("Адрес", state["ipv4"]),
            ("IPv6", state["ipv6"]),
            ("Домен", domain_of(self.cfg, self.secrets)),
            ("Локация", " · ".join(x for x in (state["zone"], state["plan"]) if x)),
            ("Сервер", probe.get("server_state") or "—"),
            ("Режим", mode + ("   ⏸ пауза" if state["paused"] else "")),
        ])

        if probe.get("ip"):
            age = int(time.time() - (state["last_probe_ts"] or time.time()))
            checks = ui.table([
                ("свой канал", ui.mark(probe.get("sanity"))),
                (f"порт {self.cfg.get('vpn.probe_port')}", ui.mark(probe.get("work_port"))),
                (f"порт {self.cfg.get('vpn.control_port')}", ui.mark(probe.get("control_port"))),
            ])
            checks = ui.joined(
                ui.title(f"Проверка · {age} с назад"),
                checks,
                ui.note(probes.VERDICT_TEXT.get(verdict, "—")),
            )
        else:
            checks = ui.joined(ui.title("Проверка"), ui.note("проб ещё не было"))

        footer_rows = [
            f"серия неудач   {state['fail_streak']} из {self.cfg.get('detector.fail_threshold')}",
            f"ротаций сегодня {state.rotations_today()} из {self.cfg.get('rotation.max_per_day')}",
        ]
        if self.cfg.get("detector.enabled", True):
            footer_rows.append(f"проверка каждые {self.cfg.get('detector.interval_sec')} с")
        else:
            footer_rows.append("детектор выключен")
        footer = ui.block(footer_rows)

        flags = []
        if self.cfg.get("dry_run"):
            flags.append(f"{ui.WARN} dry_run: ротации только имитируются")
        if state["pending"]:
            pending = state["pending"]
            flags.append(f"{ui.WARN} незавершённая ротация: {pending.get('mode')} / {pending.get('step')}")

        history = state["history"]
        last = ""
        if history:
            entry = history[0]
            when = time.strftime("%d.%m %H:%M", time.localtime(entry["ts"]))
            last = ui.joined(
                ui.title("Последняя ротация"),
                ui.block([f"{when}  {entry['mode']}",
                          f"{entry['from']} → {entry['to']}",
                          f"причина: {entry['reason']}"]),
            )

        return ui.joined(head, server, checks, footer, "\n".join(flags), last)

    def cmd_probe(self) -> None:
        message_id = self.send(f"{ui.WAIT} Проверяю…")
        result = self.engine.probe()
        self.edit(message_id, self._probe_card(result), [
            [{"text": "📊 Состояние", "callback_data": "cmd:status"}],
            [{"text": "🧪 Что сделала бы автоматика", "callback_data": "cmd:simulate"}],
        ])

    def _probe_card(self, result: probes.ProbeResult) -> str:
        rotatable = result.verdict in probes.ROTATABLE
        head = ui.title("Проверка доступности", _verdict_emoji(result.verdict))
        if not result.ip:
            return ui.joined(head, ui.note("адрес сервера неизвестен — сначала /setup"))

        checks = ui.table([
            ("свой канал", ui.mark(result.sanity)),
            (f"порт {self.cfg.get('vpn.probe_port')}", ui.mark(result.work_port)),
            (f"порт {self.cfg.get('vpn.control_port')}", ui.mark(result.control_port)),
            ("сервер", result.server_state or "—"),
        ] + ([("сессия Reality", ui.mark(result.reality))] if result.reality is not None else [])
          + ([("хендшейк AmneziaWG", ui.mark(result.awg))] if result.awg is not None else []))

        verdict = ui.joined(
            ui.title("Вердикт"),
            ui.block([probes.VERDICT_TEXT.get(result.verdict, result.verdict)]),
            ui.note("смена адреса помогла бы" if rotatable else "смена адреса не помогла бы"),
        )
        doubt = ui.note("уверенности нет: сузить причину нечем") if not result.confident else ""
        return ui.joined(head, ui.block([f"адрес {result.ip}"]), checks, verdict, doubt)

    def cmd_plan(self, argument: str) -> None:
        """Пошаговый разбор режима на реальных данных сервера. Ничего не делает."""
        if argument not in modes.ALL_MODES:
            return self.send(
                ui.joined(
                    ui.title("Что именно сделает скрипт", "📋"),
                    ui.esc("Выберите режим — покажу точные шаги с вашими значениями. "
                           "Ничего при этом не выполняется."),
                ),
                [[{"text": m, "callback_data": f"plan:{m}"}] for m in modes.ALL_MODES]
                + [[{"text": "◀️ Назад", "callback_data": "cmd:status"}]],
            )

        message_id = self.send(f"{ui.WAIT} Собираю данные сервера…")
        try:
            info = self.engine.refresh()
        except Exception as exc:                               # noqa: BLE001
            return self.edit(message_id, ui.joined(
                ui.title("Не удалось прочитать сервер", ui.NO), ui.block([str(exc)])))

        domain = domain_of(self.cfg, self.secrets) or "—"
        short_uuid = (info["uuid"] or "")[:8] + "…"
        facts = ui.table([
            ("сервер", f"{info['hostname']} ({short_uuid})"),
            ("адрес", info["ipv4"]),
            ("зона", info["zone"]),
            ("план", info["plan"]),
            ("диск", f"{info['storage_size']} ГБ, {info['storage_tier'] or 'standard'}"),
            ("домен", domain),
        ])

        if argument == modes.CLONE or argument == modes.MOVE:
            target = (self.engine.next_zone() or info["zone"]) if argument == modes.MOVE else info["zone"]
            same = target == info["zone"]
            steps_list = []
            if self.cfg.get("rotation.backup_before_rotation", True):
                steps_list.append(("Сделать Backup",
                                   "на работающем сервере, до остановки — страховка"))
            plan = ui.steps(steps_list + [
                ("Остановить сервер", "Storage Template делается только с остановленного"),
                (f"Сделать Storage Template, {info['storage_size']} ГБ",
                 "внутри всё: ключи, клиенты, swap, authorized_keys"),
            ] + ([] if same else [(f"Скопировать диск в {target}", "самый долгий шаг, до получаса")]) + [
                (f"Создать сервер {info['plan']} в {target}", "из Storage Template, адрес бесплатный"),
                (f"Переписать A и AAAA {domain}", "старые конфиги клиентов остаются рабочими"),
                ("Удалить старый сервер", f"адрес {info['ipv4']} освобождается автоматически"),
                ("Удалить Storage Template",
                 "сразу после успеха — он тарифицируется, пока существует"
                 if int(self.cfg.get("rotation.keep_templates", 0)) == 0
                 else f"оставляем {self.cfg.get('rotation.keep_templates')} как точку отката, "
                      "за ежемесячную плату"),
            ] + ([("Оставить Backup",
                   "переживает удаление старого сервера")]
                 if int(tuned(self.cfg, self.engine.state, "keep_backups", 1)) > 0 else []))
            cost = [
                "даунтайм ~5–10 минут" + ("" if same else " плюс копирование диска"),
                "адрес бесплатный, остаток за старый сервер возвращается на счёт",
                (f"Storage Template {info['storage_size']} ГБ живёт только во время операции"
                 if int(tuned(self.cfg, self.engine.state, "keep_templates", 0)) == 0
                 else f"Storage Template {info['storage_size']} ГБ остаётся и тарифицируется"),
                "конфиги клиентов не меняются: ключи внутри Storage Template",
            ]

        else:
            previous = self.engine.state.data.get("floating_ip") or "—"
            plan = ui.steps([
                ("Заказать плавающий адрес", f"на интерфейс {info['mac'] or '—'}, сервер не останавливается"),
                ("Поднять его по SSH", "netplan 99-floating.yaml, соединение не рвётся"),
                (f"Переписать A-запись {domain}", ""),
                (f"Освободить прошлый плавающий {previous}", "основной адрес сервера не трогается"),
            ])
            cost = [
                "даунтайма нет",
                "плавающий адрес тарифицируется помесячно",
                "нужен SSH-ключ; если закрыт и 22-й порт, режим не сработает",
                "конфиги клиентов не меняются",
            ]

        self.edit(message_id, ui.joined(
            ui.title(modes.MODE_TITLES.get(argument, argument), "📋"),
            facts,
            ui.title("Что произойдёт"),
            plan,
            ui.title("Цена вопроса"),
            ui.block(cost),
            ui.note("Это только описание — ничего не выполнено."),
        ), [
            [{"text": f"▶️ Выполнить {argument}", "callback_data": f"rot:{argument}"}],
            [{"text": "◀️ Другие режимы", "callback_data": "cmd:plan"}],
        ])

    def cmd_costs(self) -> None:
        """Расходы по прайсу вашего аккаунта, а не по средним цифрам из интернета."""
        message_id = self.send(f"{ui.WAIT} Читаю прайс аккаунта…")
        uc = self.engine.uc
        try:
            currency = uc.currency(timeout=UI_TIMEOUT)
            server = uc.server(self.secrets.get("SERVER_UUID"))
            prices = uc.prices(timeout=UI_TIMEOUT)
            storages = uc.storages(timeout=UI_TIMEOUT)
            addresses = uc.ip_addresses(timeout=UI_TIMEOUT)
        except Exception as exc:                               # noqa: BLE001
            return self.edit(message_id, ui.joined(
                ui.title("Не удалось посчитать", ui.NO), ui.block([str(exc)])))

        result = costs.estimate(
            prices=prices,
            currency=currency or "в валюте счёта",
            server=server,
            storages=storages,
            ip_addresses=addresses,
            template_uuids={x["uuid"] for x in self.engine.state["templates"]},
        )
        cur = result.currency

        standing = [(line.what, f"{line.per_month:.2f} {cur}/мес") for line in result.lines if line.always]
        details = [f"{line.what}: {line.detail}" for line in result.lines if line.always]
        transient = [(line.what, f"≈{line.per_month / 730 * 0.5:.3f} {cur} за полчаса")
                     for line in result.lines if not line.always]

        blocks = [
            ui.title("Расходы в UpCloud", "💶"),
            ui.table(standing + [("ИТОГО", f"{result.standing:.2f} {cur}/мес")]),
            ui.block(details) if details else "",
        ]
        if transient:
            blocks += [ui.title("Только во время ротации"), ui.table(transient)]
        if result.unknown:
            blocks += [ui.note("не удалось определить: " + "; ".join(result.unknown))]
        blocks += [
            ui.title("Когда списывается"),
            ui.esc("Тарификация почасовая, счёт приходит раз в месяц. Остановленный "
                   "сервер продолжает считаться за хранилище и адреса, но не за CPU и "
                   "память. Удалённый сервер перестаёт считаться сразу."),
            ui.note("Оценка по прайсу вашего аккаунта (GET /1.3/price). "
                    "Точная сумма — в счёте UpCloud."),
        ]
        rows = [[{"text": "🗂 Все серверы аккаунта", "callback_data": "cmd:servers"}],
                [{"text": "📖 Подробнее про деньги", "callback_data": "guide:money"}]]
        if any(line.what == "Шаблон диска" for line in result.lines):
            rows.insert(0, [{"text": "🧹 Убрать лишнее", "callback_data": "costs:prune"}])
        self.edit(message_id, ui.joined(*blocks), rows)

    def cmd_servers(self) -> None:
        """Все серверы аккаунта, с пометкой тех, о которых ротатор не знает.

        Сбой ротации может оставить работающий сервер: он тикает по счётчику и
        может держать копии ключей. Снаружи это не видно никак — пока не придёт
        счёт или жалоба на его адрес.
        """
        message_id = self.send(f"{ui.WAIT} Читаю список серверов…")
        uc = self.engine.uc
        try:
            found = uc.servers(timeout=UI_TIMEOUT)
            addresses = uc.ip_addresses(timeout=UI_TIMEOUT)
            currency = uc.currency(timeout=UI_TIMEOUT)
            prices = uc.prices(timeout=UI_TIMEOUT)
        except Exception as exc:                               # noqa: BLE001
            return self.edit(message_id, ui.joined(
                ui.title("Не удалось прочитать список", ui.NO), ui.block([str(exc)])))

        by_server: dict[str, list[str]] = {}
        for ip in addresses:
            if ip.get("access") == "public" and ip.get("family") == "IPv4" and ip.get("server"):
                by_server.setdefault(ip["server"], []).append(ip.get("address") or "")

        ours = (self.secrets.get("SERVER_UUID") or "").strip()
        cur = currency or "в валюте счёта"
        lines, strangers, extra_cost = [], [], 0.0
        # Свой сервер первым, остальные по имени: так список читается сверху вниз.
        for srv in sorted(found, key=lambda s: (s.get("uuid") != ours, s.get("title") or "")):
            uuid = srv.get("uuid") or ""
            mine = uuid == ours
            price = costs.server_monthly(prices, srv.get("zone") or "", srv.get("plan") or "")
            if not mine:
                strangers.append(srv)
                extra_cost += price or 0.0
            lines.append(f"{'🏠' if mine else '❓'} {(srv.get('title') or '—')[:30]}")
            lines.append(f"   {uuid}")
            lines.append(f"   {srv.get('plan') or '?'} · {srv.get('zone') or '?'} · "
                         f"{srv.get('state') or '?'}"
                         + (f" · {price:.2f} {cur}/мес" if price else ""))
            for address in by_server.get(uuid, []) or ["адрес не найден"]:
                lines.append(f"   {address}")

        blocks = [ui.title("Серверы аккаунта", "🗂"), ui.block(lines) if lines else
                  ui.note("в аккаунте нет ни одного сервера")]
        if not ours:
            blocks.append(ui.note("SERVER_UUID не задан, поэтому пометить свой сервер нечем."))
        elif strangers:
            blocks += [
                ui.title("Незнакомые", ui.WARN),
                ui.esc(f"Ротатор знает только один сервер — ваш. {_plural(len(strangers))} "
                       f"он не трогает — но деньги идут: примерно "
                       f"{extra_cost:.2f} {cur}/мес."),
                ui.note("Сбой ротации мог оставить копию с вашими ключами. Прежде чем "
                        "удалять, посмотрите, что на сервере: удаление необратимо."),
            ]
        else:
            blocks.append(ui.note(f"{ui.YES} посторонних серверов нет — в аккаунте только ваш."))

        self.edit(message_id, ui.joined(*blocks),
                  [[{"text": "💶 Расходы", "callback_data": "cmd:costs"}]])

    def prune_templates(self) -> None:
        """Убрать Storage Template — и те, что в state, и осиротевшие от прошлых сбоев."""
        message_id = self.send(f"{ui.WAIT} Убираю Storage Template…")
        ctx = self.engine.ctx(lambda _t: None)
        lines: list[str] = []

        removed = modes.cleanup_templates(ctx, force=True)
        lines.append(f"по записям: удалено {len(removed)}")

        try:
            orphans = modes.orphan_templates(ctx)
        except Exception as exc:                               # noqa: BLE001
            orphans = []
            lines.append(f"поиск осиротевших не удался: {exc}")
        for storage in orphans:
            try:
                self.engine.uc.delete_storage(storage["uuid"])
                lines.append(f"осиротевший {storage.get('title', '')[:30]} · "
                             f"{storage.get('size')} ГБ — удалён")
            except Exception as exc:                           # noqa: BLE001
                lines.append(f"{storage.get('title', '')[:30]} — не удалён: {exc}")

        keep = int(self.cfg.get("rotation.keep_templates", 0))
        tail = (ui.note("Storage Template не хранится: живёт только во время ротации, "
                        "ежемесячной платы нет")
                if keep == 0 else
                ui.note(f"Хранится Storage Template ({keep}) — точка отката для /rollback, "
                        "тарифицируется ежемесячно"))
        self.edit(message_id, ui.joined(
            ui.title("Уборка", ui.YES), ui.block(lines), tail,
        ), [[{"text": "💶 Пересчитать расходы", "callback_data": "cmd:costs"}]])

    def cmd_simulate(self) -> None:
        """Что сделала бы автоматика прямо сейчас. Ничего не меняет."""
        message_id = self.send("Прогоняю вхолостую…")
        result = self.engine.probe()

        rotatable = result.verdict in probes.ROTATABLE
        lines = [
            "🧪 Холостой прогон — ничего не меняется",
            "",
            f"Пробы:   {result.short()}",
            f"Вердикт: {probes.VERDICT_TEXT.get(result.verdict, result.verdict)}",
            "",
        ]

        if not rotatable:
            lines += [
                "Ротация НЕ была бы запущена: смена адреса этот случай не лечит.",
                "Автоматика прислала бы алерт и осталась ждать.",
            ]
        else:
            mode, zone = self.engine.choose()
            streak = self.engine.state["fail_streak"]
            threshold = int(self.cfg.get("detector.fail_threshold", 5))
            interval = int(self.cfg.get("detector.interval_sec", 60))
            lines += [
                f"Серия неудач: {streak} из {threshold} "
                f"(порог набирается примерно за {threshold * interval // 60} мин)",
            ]
            if not mode:
                lines.append("Эскалировать некуда: прошлый переезд не помог — автоматика позвала бы вас.")
            else:
                blocked = self.engine.guard()
                lines.append(f"Выбранный режим: {mode}" + (f" → {zone}" if zone else ""))
                lines.append("Предохранители: " + (f"держат — {blocked}" if blocked else "пропускают"))

        lines += ["", "Что стоит в конфиге:"]
        lines.append(f"  проверка каждые {self.cfg.get('detector.interval_sec')} с, "
                     f"порог {self.cfg.get('detector.fail_threshold')} неудач подряд")
        lines.append(f"  cooldown {self.cfg.get('rotation.cooldown_hours')} ч, "
                     f"не больше {self.cfg.get('rotation.max_per_day')} ротаций в сутки")
        if self.cfg.get("dry_run"):
            lines += ["", "⚠️ dry_run включён: даже реальная ротация сейчас только имитируется."]
        else:
            lines += ["", "❗️ dry_run выключен: при настоящей блокировке адрес сменится по-настоящему."]

        lines += ["", "Как проверить по-настоящему — /guide_checklist"]
        self.edit(message_id, "\n".join(lines))

    def cmd_ip(self) -> None:
        message_id = self.send(f"{ui.WAIT} Сверяю сервер и DNS…")
        try:
            info = self.engine.refresh()
        except Exception as exc:                               # noqa: BLE001
            return self.edit(message_id, ui.joined(
                ui.title("UpCloud не ответил", ui.NO), ui.block([str(exc)])))

        rows = [("UpCloud IPv4", info["ipv4"]), ("UpCloud IPv6", info["ipv6"] or "—")]
        problems = []
        zone_id = self.secrets.get("CF_ZONE_ID")
        for key, rtype, expected in (("CF_A_RECORD_ID", "A", info["ipv4"]),
                                     ("CF_AAAA_RECORD_ID", "AAAA", info["ipv6"])):
            record_id = self.secrets.get(key)
            if not (zone_id and record_id):
                continue
            try:
                record = self.engine.cf.get_record(zone_id, record_id)
                agrees = record.get("content") == expected
                rows.append((f"DNS {rtype}", f"{record.get('content')} {ui.mark(agrees)}"))
                if not agrees:
                    problems.append(f"{rtype}-запись расходится с адресом сервера")
                ttl = record.get("ttl")
                if isinstance(ttl, int) and ttl > 120:
                    problems.append(f"TTL {rtype}-записи {ttl} с — поставьте 60")
                if record.get("proxied"):
                    problems.append(f"{rtype}-запись проксируется — через оранжевое облако VPN не ходит")
            except Exception as exc:                           # noqa: BLE001
                rows.append((f"DNS {rtype}", f"ошибка: {exc}"))

        self.edit(message_id, ui.joined(
            ui.title("Адрес и DNS", "🌐"),
            ui.table(rows),
            ui.block(problems) if problems else ui.note("расхождений нет"),
        ), [[{"text": "📊 Состояние", "callback_data": "cmd:status"}]])

    def cmd_mode(self, argument: str) -> None:
        choices = ("auto",) + modes.ALL_MODES
        if argument in choices:
            self.engine.state["mode"] = "" if argument == "auto" else argument
            return self.send(f"Режим автоматики: {argument}")
        return self.automation_menu()

    def cmd_zones(self) -> None:
        try:
            zones = self.engine.uc.zones()
        except Exception as exc:                               # noqa: BLE001
            return self.send(f"❌ {exc}")
        public = [z for z in zones if z.get("public") in ("yes", True, "1")]
        current = self.engine.state["zone"]
        lines = [("→ " if z["id"] == current else "   ") + f"{z['id']:<12} {z.get('description', '')}" for z in public]
        self.send("Зоны UpCloud:\n\n" + "\n".join(lines))

    def cmd_plans(self) -> None:
        try:
            plans = self.engine.uc.plans()
        except Exception as exc:                               # noqa: BLE001
            return self.send(f"❌ {exc}")
        current = self.engine.state["plan"]
        lines = [
            ("→ " if p["name"] == current else "   ")
            + f"{p['name']:<16} {p.get('core_number')} vCPU, {p.get('memory_amount')} МБ, {p.get('storage_size')} ГБ"
            for p in plans[:40]
        ]
        self.send("Планы UpCloud:\n\n" + "\n".join(lines))

    # --- единое меню ---------------------------------------------------------

    def main_menu(self) -> None:
        state = self.engine.state
        head = ui.joined(
            ui.title("vpn-ip-rotator", "🤖"),
            ui.table([
                ("сервер", state["ipv4"] or "не выбран"),
                ("локация", state["zone"] or "—"),
                ("домен", domain_of(self.cfg, self.secrets) or "—"),
                ("состояние", probes.VERDICT_TEXT.get(state["last_verdict"],
                                                      "проверок ещё не было")),
            ]),
            ui.note("dry_run включён — ротации только имитируются"
                    if self.cfg.get("dry_run") else "боевой режим"),
        )
        self.send(head, [
            [{"text": "📊 Состояние", "callback_data": "cmd:status"},
             {"text": "🔍 Проверить", "callback_data": "cmd:probe"}],
            [{"text": "🔄 Сменить адрес", "callback_data": "cmd:rotate"}],
            [{"text": "🖥 Сервер", "callback_data": "srv:menu"},
             {"text": "💶 Расходы", "callback_data": "cmd:costs"}],
            [{"text": "⚙️ Настройки", "callback_data": "cmd:settings"},
             {"text": "🧭 Шпаргалка", "callback_data": "guide:howto"}],
            [{"text": "📖 Вся инструкция", "callback_data": "guide:menu"}],
        ])

    # --- настройки -----------------------------------------------------------

    def settings_menu(self) -> None:
        state = self.engine.state
        mode = state["mode"] or self.cfg.get("rotation.mode", "auto")
        done = sum(1 for key, _ in REQUIRED_STEPS if self.secrets.get(key))
        head = ui.joined(
            ui.title("Настройки", "⚙️"),
            ui.table([
                ("автоматика", f"{mode}" + ("  ⏸ пауза" if state["paused"] else "")),
                ("хранение", self.policy_title()),
                ("доступы", f"{done} из {len(REQUIRED_STEPS)}"),
            ]),
        )
        self.send(head, [
            [{"text": "🤖 Автоматика", "callback_data": "set:auto"},
             {"text": "💾 Хранение", "callback_data": "srv:storage"}],
            [{"text": "🔑 Доступы", "callback_data": "wiz:board"},
             {"text": "✅ Проверка", "callback_data": "wiz:check"}],
            [{"text": "🩺 Диагностика", "callback_data": "cmd:diag"}],
            [{"text": "◀️ Меню", "callback_data": "cmd:menu"}],
        ])

    def automation_menu(self) -> None:
        state = self.engine.state
        current = state["mode"] or self.cfg.get("rotation.mode", "auto")
        human = {"auto": "auto — выбирать самому", **{
            m: modes.MODE_TITLES[m] for m in modes.ALL_MODES}}
        rows = [[{"text": ("▸ " if c == current else "") + human[c],
                  "callback_data": f"mode:{c}"}]
                for c in ("auto",) + modes.ALL_MODES]
        rows.append([{"text": "▶️ Включить" if state["paused"] else "⏸ Поставить на паузу",
                      "callback_data": "auto:toggle"}])
        rows.append([{"text": "❓ Чем режимы отличаются", "callback_data": "guide:modes"}])
        rows.append([{"text": "◀️ Настройки", "callback_data": "cmd:settings"}])
        self.send(ui.joined(
            ui.title("Автоматика", "🤖"),
            ui.table([
                ("режим", current),
                ("состояние", "на паузе" if state["paused"] else "работает"),
                ("проверка каждые", f"{self.cfg.get('detector.interval_sec')} с"),
                ("порог", f"{self.cfg.get('detector.fail_threshold')} неудач подряд"),
                ("не чаще", f"{self.cfg.get('rotation.max_per_day')} раз в сутки"),
            ]),
            ui.esc("auto сам выбирает: сначала копия в той же локации, потом переезд "
                   "в другую, потом останавливается и зовёт вас."),
        ), rows)

    # --- ручное управление сервером ---    # --- ручное управление сервером ------------------------------------------

    def server_menu(self) -> None:
        try:
            info = self.engine.refresh()
        except Exception as exc:                               # noqa: BLE001
            return self.send(ui.joined(
                ui.title("Сервер не читается", ui.NO), ui.block([str(exc)])),
                [[{"text": "⚙️ Настройка", "callback_data": "wiz:board"}]])

        running = info["state"] == "started"
        templates = self.engine.state["templates"]
        head = ui.joined(
            ui.title("Управление сервером", "🖥"),
            ui.table([
                ("имя", info["hostname"]),
                ("состояние", f"{'🟢' if running else '🔴'} {info['state']}"),
                ("адрес", info["ipv4"]),
                ("локация", f"{info['zone']} · {info['plan']}"),
                ("диск", f"{info['storage_size']} ГБ, {info['storage_tier'] or 'standard'}"),
                ("Storage Template", len(templates)),
                ("Backup", len(self.engine.state["backups"])),
            ]),
            ui.note("Действия ниже выполняются вручную и не трогают DNS, "
                    "если не сказано иное."),
        )
        power = ([{"text": "⏸ Остановить", "callback_data": "srv:ask:stop"}]
                 if running else [{"text": "▶️ Запустить", "callback_data": "srv:go:start"}])
        self.send(head, [
            power + [{"text": "🔁 Перезагрузить", "callback_data": "srv:ask:reboot"}],
            [{"text": "📸 Сделать Storage Template", "callback_data": "srv:ask:template"}],
            [{"text": "💾 Хранение: Backup и Template", "callback_data": "srv:storage"}],
            [{"text": "🔐 AmneziaWG 3.1 · роутеры", "callback_data": "awg:menu"}],
            [{"text": "📱 VLESS Reality · телефоны", "callback_data": "vless:menu"}],
            [{"text": "🆕 Поднять сервер из Storage Template", "callback_data": "srv:new"}],
            [{"text": "🐳 Контейнеры", "callback_data": "srv:docker"},
             {"text": "🔍 Протоколы", "callback_data": "srv:go:protocols"}],
            [{"text": "🗑 Удалить сервер", "callback_data": "srv:ask:delete"}],
            [{"text": "◀️ Меню", "callback_data": "cmd:menu"}],
        ])

    SERVER_ACTIONS = {
        "stop": ("Остановить сервер",
                 "VPN перестанет работать до запуска. Адрес и диск сохранятся. "
                 "DNS не меняется.", "⏸ Да, остановить"),
        "reboot": ("Перезагрузить сервер",
                   "Мягкая остановка и запуск. VPN недоступен около минуты. "
                   "Адрес не меняется.", "🔁 Да, перезагрузить"),
        "template": ("Сделать Storage Template",
                     "Сервер будет остановлен на время снятия, потом запущен обратно. "
                     "Шаблон — это дамп: ключи, клиенты, настройки. "
                     "Он тарифицируется как дополнительное хранилище.", "📸 Да, снять"),
        "storage-del": ("Удалить всё хранящееся",
                        "Все Backup и Storage Template будут удалены безвозвратно. Платы за "
                        "них не станет, но восстановить сервер будет нечем.", "🧹 Да, удалить"),
        "backup-del": ("Удалить все Backup",
                       "Backup будут удалены безвозвратно. Платы за них не станет, но и "
                       "вернуть диск к прежнему состоянию будет нечем.", "🗑 Да, удалить"),
        "delete": ("Удалить сервер",
                   "СЕРВЕР И ЕГО ДИСК БУДУТ УДАЛЕНЫ БЕЗВОЗВРАТНО, адрес освободится. "
                   "Если нет ни Backup, ни Storage Template — восстановить будет нечем. "
                   "Обычно вместо этого нужен «Сменить адрес».", "🗑 Да, удалить навсегда"),
    }

    def server_confirm(self, action: str) -> None:
        heading, what, button = self.SERVER_ACTIONS[action]
        state = self.engine.state
        extra = ""
        if action == "delete" and not state["templates"]:
            extra = f"\n\n{ui.WARN} Шаблонов нет — восстановить сервер будет не из чего."
        self.send(
            ui.joined(ui.title(heading, ui.WARN), ui.esc(what) + extra,
                      ui.table([("сервер", state["ipv4"]), ("локация", state["zone"])])),
            [[{"text": button, "callback_data": f"srv:go:{action}"}],
             [{"text": "◀️ Отмена", "callback_data": "srv:menu"}]],
        )

    def server_action(self, action: str, argument: str = "") -> None:
        header = ui.title(f"Сервер: {action}", "🖥")
        message_id = self.send(ui.joined(header, ui.note("выполняю…")))
        lines: list[str] = []

        def say(text: str) -> None:
            lines.append(text)
            self.edit(message_id, ui.joined(header, ui.block(lines[-12:])))

        def worker() -> None:
            try:
                self._server_action_body(action, argument, say)
            except Exception as exc:                           # noqa: BLE001
                logger.exception("действие %s не удалось", action)
                say(f"{ui.NO} {exc}")
            self.send("Что дальше?", [[{"text": "🖥 К управлению", "callback_data": "srv:menu"}]])

        threading.Thread(target=worker, name=f"srv-{action}", daemon=True).start()

    def _server_action_body(self, action: str, argument: str, say) -> None:
        uc = self.engine.uc
        uuid = self.secrets.get("SERVER_UUID")
        ctx = self.engine.ctx(say)

        if action == "start":
            say("запускаю…")
            modes._start_and_wait(ctx, uuid)
            info = self.engine.refresh()
            return say(f"{ui.YES} работает на {info['ipv4']}")

        if action == "stop":
            modes._stop_and_wait(ctx, uuid)
            return say(f"{ui.YES} остановлен. Запустить: 🖥 → ▶️")

        if action == "reboot":
            modes._stop_and_wait(ctx, uuid)
            modes._start_and_wait(ctx, uuid)
            info = self.engine.refresh()
            return say(f"{ui.YES} перезагружен, адрес {info['ipv4']}")

        if action == "template":
            say(ui.strip_tags("Образ тарифицируется как отдельное хранилище, пока существует. "
                              "Снятый вручную не удаляется сам — уберите его через /costs."))
            info = self.engine.refresh()
            was_running = info["state"] == "started"
            if was_running:
                modes._stop_and_wait(ctx, uuid)
            say(f"делаю Storage Template, {info['storage_size']} ГБ…")
            stamp = time.strftime("%Y%m%d-%H%M%S")
            template = uc.templatize(info["storage_uuid"], f"manual-{info['hostname']}-{stamp}")
            uc.wait_storage_online(template["uuid"], int(self.cfg.get("rotation.wait_storage_sec", 3600)),
                                   on_tick=lambda st, left: say(f"готовится… ({st})"))
            self.engine.state.add_template(template["uuid"], info["zone"])
            say(f"{ui.YES} Storage Template {template['uuid'][:8]}… готов")
            if was_running:
                modes._start_and_wait(ctx, uuid)
                say("сервер запущен обратно")
            return say(ui.strip_tags("Он тарифицируется как доп. хранилище. "
                                     "Удалить лишние можно после следующей ротации."))

        if action == "delete":
            info = self.engine.refresh()
            if info["state"] != "stopped":
                modes._stop_and_wait(ctx, uuid)
            uc.delete_server(uuid, storages=True, backups="delete")
            self.engine.state.update(server_uuid="", ipv4="", ipv6="")
            self.secrets.unset("SERVER_UUID")
            return say(f"{ui.YES} сервер удалён, адрес {info['ipv4']} освобождён. "
                       "Поднимите новый: 🖥 → 🆕")

        if action == "backup-now":
            info = self.engine.refresh()
            say(f"делаю Backup, {info['storage_size']} ГБ…")
            stamp = time.strftime("%Y%m%d-%H%M%S")
            backup = uc.create_backup(info["storage_uuid"],
                                      f"rotator-backup-{info['hostname']}-{stamp}")
            self.engine.state.add_backup(backup["uuid"], info["zone"],
                                         int(info["storage_size"] or 0))
            uc.wait_storage_online(backup["uuid"],
                                   int(self.cfg.get("rotation.wait_storage_sec", 3600)),
                                   on_tick=lambda st, left: say(f"готовится… ({st})"))
            removed = modes.cleanup_backups(ctx, force=True)
            if removed:
                say(f"убрано старых Backup: {len(removed)}")
            return say(f"{ui.YES} Backup готов")

        if action in ("backup-del", "storage-del"):
            removed = modes.cleanup_backups(ctx, keep=0, force=True)
            if action == "storage-del":
                removed += modes.cleanup_templates(ctx, keep=0, force=True)
                for storage in modes.orphan_templates(ctx):
                    try:
                        uc.delete_storage(storage["uuid"])
                        removed.append(storage["uuid"])
                    except Exception as exc:                   # noqa: BLE001
                        say(f"{storage.get('title', '')[:30]} — не удалён: {exc}")
            for storage in modes.orphan_backups(ctx):
                try:
                    uc.delete_storage(storage["uuid"])
                    removed.append(storage["uuid"])
                except Exception as exc:                       # noqa: BLE001
                    say(f"{storage.get('title', '')[:30]} — не удалён: {exc}")
            return say(f"{ui.YES} удалено: {len(removed)}. Платы за это больше нет.")

        if action.startswith("restore:"):
            backup_uuid = action.split(":", 1)[1]
            info = self.engine.refresh()
            was_running = info["state"] == "started"
            if was_running:
                modes._stop_and_wait(ctx, uuid)
            say("записываю Backup обратно на диск…")
            uc.restore_backup(backup_uuid)
            uc.wait_storage_online(info["storage_uuid"],
                                   int(self.cfg.get("rotation.wait_storage_sec", 3600)),
                                   on_tick=lambda st, left: say(f"восстановление… ({st})"))
            if was_running:
                modes._start_and_wait(ctx, uuid)
            return say(f"{ui.YES} диск восстановлен, адрес {info['ipv4']} не менялся")

        if action in ("containers", "protocols", "docker-up", "docker-restart"):
            return self._remote_action(action, say)

        if action == "create":
            return self._create_from_template(argument, say)

        say(f"{ui.NO} неизвестное действие {action}")

    def _remote_action(self, action: str, say) -> None:
        key = self.secrets.get("SSH_KEY_PATH")
        if not key:
            return say(ui.strip_tags(
                "SSH-ключ не задан — без него контейнеры не посмотреть. "
                "/setup → Необязательное → SSH-ключ, приватный"))
        host = self.engine.state["ipv4"]
        port = int(self.cfg.get("vpn.control_port", 22)) or 22
        command = {
            "containers": remote.CONTAINERS,
            "docker-up": remote.CONTAINERS_UP,
            "docker-restart": remote.CONTAINERS_RESTART,
            "protocols": remote.LISTENERS + " ; " + remote.DISK,
        }[action]
        result = remote.run(host, command, key_path=key, port=port)
        say(result.text())
        if action == "protocols":
            probe = self.engine.probe()
            say(f"снаружи: {ui.strip_tags(probe.short())}")

    def _create_from_template(self, template_uuid: str, say) -> None:
        templates = self.engine.state["templates"]
        entry = next((x for x in templates if x["uuid"] == template_uuid), None)
        if not entry:
            return say(f"{ui.NO} Storage Template не найден — сделайте новый")
        state = self.engine.state
        spec = {
            "zone": entry["zone"],
            "title": state["hostname"] or "amnezia",
            "hostname": state["hostname"] or "amnezia",
            "plan": state["plan"] or "1xCPU-1GB",
            "storage_devices": {"storage_device": [{
                "action": "clone", "storage": entry["uuid"],
                "title": (state["hostname"] or "amnezia") + "-osdisk",
                "size": 10, "tier": "standard",
            }]},
            "networking": {"interfaces": {"interface": [
                {"type": "public", "ip_addresses": {"ip_address": [{"family": "IPv4"}]}},
                {"type": "utility", "ip_addresses": {"ip_address": [{"family": "IPv4"}]}},
                {"type": "public", "ip_addresses": {"ip_address": [{"family": "IPv6"}]}},
            ]}},
        }
        pubkey = modes.resolve_pubkey(self.secrets)
        if pubkey:
            spec["login_user"] = {"username": "root", "ssh_keys": {"ssh_key": [pubkey]}}
        else:
            say(f"{ui.WARN} публичный SSH-ключ не задан — доступ будет только тем, "
                "что запечён в Storage Template")
        say(f"создаю сервер в {entry['zone']} из Storage Template {entry['uuid'][:8]}…")
        created = self.engine.uc.create_server(spec)
        new_uuid = created.get("uuid", "")
        server = self.engine.uc.wait_server_state(
            new_uuid, "started", int(self.cfg.get("rotation.wait_start_sec", 300)),
            on_tick=lambda st, left: say(f"поднимается… ({st})"))
        info = modes.upcloud.summarize(server)
        self.secrets.set("SERVER_UUID", new_uuid)
        self.engine.refresh()
        say(f"{ui.YES} готов: {info['ipv4']} в {info['zone']}")
        say(ui.strip_tags("DNS НЕ обновлён — сделайте это сами или запустите смену адреса. "
                          "Старый сервер, если он ещё есть, тоже надо удалить вручную."))

    def docker_menu(self) -> None:
        has_key = bool(self.secrets.get("SSH_KEY_PATH"))
        body = ui.joined(
            ui.title("Контейнеры Amnezia", "🐳"),
            ui.esc("Действия выполняются на VPN-сервере по SSH. Ротации это не требуется — "
                   "там всё идёт через API, и ключей на сервере не хранится."),
            "" if has_key else ui.note("SSH-ключ не задан: /setup → Необязательное → SSH-ключ, приватный"),
        )
        rows = [
            [{"text": "📋 Показать состояние", "callback_data": "srv:go:containers"}],
            [{"text": "▶️ Поднять остановленные", "callback_data": "srv:go:docker-up"}],
            [{"text": "🔁 Перезапустить все", "callback_data": "srv:go:docker-restart"}],
            [{"text": "◀️ Назад", "callback_data": "srv:menu"}],
        ] if has_key else [
            [{"text": "⚙️ Задать SSH-ключ", "callback_data": "set:SSH_KEY_PATH"}],
            [{"text": "◀️ Назад", "callback_data": "srv:menu"}],
        ]
        self.send(body, rows)

    def policy_key(self) -> str:
        backups = int(tuned(self.cfg, self.engine.state, "keep_backups", 1))
        templates = int(tuned(self.cfg, self.engine.state, "keep_templates", 0))
        for key, _title, kb, kt, _why in STORAGE_POLICIES:
            if (kb > 0) == (backups > 0) and (kt > 0) == (templates > 0):
                return key
        return "none"

    def policy_title(self) -> str:
        key = self.policy_key()
        return next(title for k, title, _kb, _kt, _why in STORAGE_POLICIES if k == key)

    def _storage_prices(self) -> dict[str, float]:
        """Сколько в месяц стоит хранить Backup и Storage Template этого диска."""
        state = self.engine.state
        size = 0
        try:
            info = self.engine.refresh()
            size = float(info["storage_size"] or 0)
            tier = info["storage_tier"] or "standard"
            zone = costs.zone_prices(self.engine.uc.prices(timeout=UI_TIMEOUT), info["zone"])
        except Exception as exc:                               # noqa: BLE001
            logger.info("цены хранения не получены: %s", exc)
            return {}
        out: dict[str, float] = {}
        for name, keys in (("bkp", ("storage_backup",)),
                           ("tpl", (f"storage_{tier}", "storage_maxiops", "storage_standard"))):
            for key in keys:
                entry = zone.get(key)
                if isinstance(entry, dict) and "price" in entry:
                    out[name] = costs.monthly(float(entry["price"]),
                                              size / float(entry.get("amount") or 1))
                    break
        return out

    def storage_menu(self) -> None:
        """Единый экран: что хранится, во что это обходится и чем управлять."""
        state = self.engine.state
        backups, templates = state["backups"], state["templates"]
        auto = tuned(self.cfg, state, "backup_before_rotation", True)
        current = self.policy_key()
        prices = self._storage_prices()

        def cost_of(kb: int, kt: int) -> str:
            if not prices:
                return ""
            total = kb * prices.get("bkp", 0) + kt * prices.get("tpl", 0)
            return f"  ~{total:.2f}/мес"

        rows = [[{"text": ("▸ " if key == current else "   ") + title + cost_of(kb, kt),
                  "callback_data": f"policy:{key}"}]
                for key, title, kb, kt, _why in STORAGE_POLICIES]
        rows.append([{"text": f"{'🔴 Выключить' if auto else '🟢 Включить'} Backup перед ротацией",
                      "callback_data": "policy:toggle-backup"}])
        rows.append([{"text": "📷 Сделать Backup сейчас", "callback_data": "srv:go:backup-now"}])
        if backups:
            rows.append([{"text": "↩️ Восстановить диск из Backup", "callback_data": "srv:restore"}])
        if backups or templates:
            rows.append([{"text": "🧹 Удалить всё хранящееся", "callback_data": "srv:ask:storage-del"}])
        rows.append([{"text": "❓ Чем Backup отличается от Template",
                      "callback_data": "guide:money"}])
        rows.append([{"text": "◀️ Настройки", "callback_data": "cmd:settings"}])

        stored = []
        for entry in backups:
            stored.append(f"Backup · {time.strftime('%d.%m %H:%M', time.localtime(entry['created']))}"
                          f" · {entry.get('size', '?')} ГБ")
        for entry in templates:
            stored.append(f"Storage Template · "
                          f"{time.strftime('%d.%m %H:%M', time.localtime(entry['created']))}"
                          f" · {entry['zone']}")

        why = next(w for k, _t, _kb, _kt, w in STORAGE_POLICIES if k == current)
        self.send(ui.joined(
            ui.title("Хранение", "💾"),
            ui.table([("режим", self.policy_title()),
                      ("Backup перед ротацией", "да" if auto else "нет")]),
            ui.note(why),
            ui.title("Сейчас хранится"),
            ui.block(stored) if stored else ui.note("ничего"),
        ), rows)

    def apply_policy(self, key: str) -> None:
        if key == "toggle-backup":
            now = bool(tuned(self.cfg, self.engine.state, "backup_before_rotation", True))
            set_tuned(self.engine.state, "backup_before_rotation", not now)
            return self.storage_menu()
        found = next((p for p in STORAGE_POLICIES if p[0] == key), None)
        if not found:
            return self.storage_menu()
        _key, title, keep_backups, keep_templates, _why = found
        set_tuned(self.engine.state, "keep_backups", keep_backups)
        set_tuned(self.engine.state, "keep_templates", keep_templates)
        self.send(ui.joined(
            ui.title(f"Режим хранения: {title}", ui.YES),
            ui.esc("Применится при следующей ротации. Уже лежащее можно убрать "
                   "кнопкой «Удалить всё хранящееся»."),
        ), [[{"text": "💾 К хранению", "callback_data": "srv:storage"}]])

    def restore_menu(self) -> None:
        kept = self.engine.state["backups"]
        if not kept:
            return self.storage_menu()
        rows = [[{"text": f"{time.strftime('%d.%m %H:%M', time.localtime(b['created']))} · "
                          f"{b.get('size', '?')} ГБ",
                  "callback_data": f"srv:ask:restore:{b['uuid']}"}] for b in kept[:8]]
        rows.append([{"text": "◀️ Назад", "callback_data": "srv:storage"}])
        self.send(ui.joined(
            ui.title("Восстановить диск из снимка", "↩️"),
            ui.esc("Данные снимка будут записаны ПОВЕРХ текущего диска сервера. "
                   "Всё, что появилось после снятия снимка — новые клиенты, правки "
                   "настроек — пропадёт. Сервер будет остановлен и запущен обратно."),
            ui.note("Адрес сервера при этом не меняется."),
        ), rows)

    # --- VLESS Reality: пользователи 3X-UI -----------------------------------

    PANEL_SCRIPT = "/opt/panel/client.py"

    def _panel(self, args: str, timeout: int = 60) -> remote.Result:
        """Команда управления панелью. Панель слушает только localhost на
        VPN-сервере, поэтому ходим туда по SSH, а не открываем порт наружу."""
        return self._awg(f"{self.PANEL_SCRIPT} {args}", timeout=timeout)

    def vless_menu(self, page: int = 0) -> None:
        try:
            listing = self._panel("list")
        except remote.RemoteError as exc:
            return self.send(
                ui.joined(ui.title("VLESS Reality", ui.WARN), ui.esc(str(exc))),
                [[{"text": "🔑 Задать SSH-ключ", "callback_data": "set:SSH_KEY_PATH"}],
                 [{"text": "◀️ Сервер", "callback_data": "srv:menu"}]])
        if not listing.ok:
            return self.send(ui.joined(ui.title("Панель не ответила", ui.NO),
                                       ui.block([listing.text(400)])),
                             [[{"text": "◀️ Сервер", "callback_data": "srv:menu"}]])

        rows, names, stale = [], [], []
        for line in listing.out.strip().splitlines():
            parts = line.split("\t")
            if len(parts) == 4:
                name, _uuid, traffic, state = parts
                names.append(name)
                # «НЕ В ЯДРЕ» — ключ есть в панели, но запущенное ядро его не
                # знает. Снаружи это выглядит как timeout на телефоне, поэтому
                # метку видно отдельно от обычного «выключен».
                if "НЕ В ЯДРЕ" in state:
                    mark = " ⚠️"
                    stale.append(name)
                elif state != "вкл":
                    mark = " ⏸"
                else:
                    mark = ""
                rows.append(f"{name:<14} {traffic:>8}{mark}")
            elif line.strip():
                rows.append(line.strip())

        keyboard = [[{"text": "➕ Выдать ссылку", "callback_data": "vless:new"}],
                    [{"text": "➕ Выдать ссылку и файл AmneziaWG",
                      "callback_data": "vless:newpair"}]]
        if stale:
            keyboard.append([{"text": "🔄 Применить конфиг к ядру", "callback_data": "vless:sync"}])
        if names:
            keyboard.append([{"text": "📤 Прислать ключи заново", "callback_data": "vless:sub"}])
            keyboard.append([{"text": "🔗 Только ссылка vless://", "callback_data": "vless:link"}])
            keyboard.append([{"text": "📄 Профиль файлом", "callback_data": "vless:file"}])
            keyboard.append([{"text": "📵 Устройства", "callback_data": "vless:devices"}])
            keyboard.append([{"text": "🗑 Удалить", "callback_data": "vless:del"}])
        shown, page, pages = _page(rows, page)
        keyboard += _nav("vm", page, pages)
        keyboard.append([{"text": "◀️ Сервер", "callback_data": "srv:menu"}])
        rows = shown

        self.show(ui.joined(
            ui.title("VLESS Reality · мобильные", "📱"),
            ui.esc(f"Порт 443 на {domain_of(self.cfg, self.secrets) or 'вашем домене'}, "
                   "маскировка под обычный HTTPS."),
            ui.esc("«Выдать ссылку» присылает одно сообщение с одной ссылкой — "
                   "подпиской с белыми списками. Она привязывается к первому "
                   "устройству, на котором её установят."),
            ui.esc("Вторая кнопка добавляет к ней файл AmneziaWG — запасной канал "
                   "для роутера и для операторов, где подписка не качается."),
            ui.title(f"Клиенты · {len(names)}" + (f" · стр. {page + 1}/{pages}" if pages > 1 else "")),
            ui.block(rows) if rows else ui.note("пока ни одного"),
            ui.note("Трафик — вверх и вниз вместе, за всё время: его считает панель, "
                    "и перезапуск ядра счётчик не сбрасывает.") if rows else "",
            ui.note(f"{ui.WARN} у {len(stale)} ключ(ей) настройки не доехали до ядра — "
                    "на устройстве будет timeout. Нажмите «Применить конфиг к ядру».")
            if stale else "",
        ), keyboard)

    def vless_sync(self) -> None:
        """Пересобрать конфиг ядра из базы панели — лечит метку «НЕ В ЯДРЕ»."""
        message_id = self.send(ui.joined(ui.title("Применяю конфиг", "🔄"),
                                         ui.note("перечитываю клиентов в ядре…")))

        def worker() -> None:
            try:
                done = self._panel("sync")
                if done.ok:
                    self.edit(message_id, ui.joined(ui.title("Готово", ui.YES),
                                                    ui.block([done.text(300)])))
                else:
                    self.edit(message_id, ui.joined(ui.title("Не вышло", ui.NO),
                                                    ui.block([done.text(500)])))
            except Exception as exc:                           # noqa: BLE001
                logger.exception("пересборка конфига ядра не удалась")
                self.edit(message_id, ui.joined(ui.title("Ошибка", ui.NO), ui.block([str(exc)])))

        threading.Thread(target=worker, name="vless-sync", daemon=True).start()

    def vless_pick(self, action: str, page: int = 0) -> None:
        try:
            listing = self._panel("list")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        names = [l.split("\t")[0] for l in listing.out.strip().splitlines() if "\t" in l]
        if not names:
            return self.vless_menu()
        shown, page, pages = _page(names, page)
        rows = _two_columns([{"text": n, "callback_data": f"vless:{action}:{n}"} for n in shown])
        rows += _nav(f"vp.{action}", page, pages)
        rows.append([{"text": "◀️ Назад", "callback_data": "vless:menu"}])
        titles = {
            "del": ("Удалить клиента", "🗑", "Удаление необратимо: ключ перестанет работать сразу."),
            "link": ("Простая ссылка", "🔗", "Весь трафик пойдёт через VPN, без белых списков."),
            "sub": ("Прислать ключи заново", "📤",
                    "Пришлю готовое сообщение — его можно переслать человеку как есть."),
            "file": ("Профиль файлом", "📄",
                     "Для тех, у кого ссылка на подписку не открывается."),
            "unbind": ("Снять привязку", "📵",
                       "Ссылка встанет на следующее устройство, которое её установит."),
            "two": ("Разрешить два устройства", "2️⃣",
                    "По одной ссылке будут работать два устройства."),
            "one": ("Вернуть одно устройство", "1️⃣",
                    "Лишние привязки при этом не снимаются — снимите их отдельно."),
        }
        heading, emoji, note = titles[action]
        self.show(ui.joined(ui.title(heading, emoji), ui.esc(note),
                            ui.note(f"ключей {len(names)}" + (f" · страница {page + 1} из {pages}"
                                                              if pages > 1 else ""))), rows)

    # --- Выдача человеку: два ключа и одно сообщение --------------------------

    def _sub_base(self) -> str:
        """Адрес генератора подписок или пустая строка с объяснением в чате."""
        base = self.secrets.get("SUB_BASE_URL").rstrip("/")
        if base:
            return base
        self.send(ui.joined(
            ui.title("Генератор подписок не настроен", ui.WARN),
            ui.esc("Разверните его (subs/deploy.sh) и укажите адрес в настройках — "
                   "без него телефонам нечего присылать."),
        ), [[{"text": "⚙️ Указать адрес", "callback_data": "set:SUB_BASE_URL"}],
            [{"text": "◀️ Назад", "callback_data": "vless:menu"}]])
        return ""

    MIRROR_SCRIPT = "/opt/panel/sub-mirror.py"

    def _uuid_of(self, name: str) -> str:
        listing = self._panel("list")
        return next((l.split("\t")[1] for l in listing.out.splitlines()
                     if l.split("\t")[0] == name and "\t" in l), "")

    def vless_devices(self, page: int = 0) -> None:
        """Кто к каким ссылкам привязан.

        Счёт ведёт зеркало подписок: ссылка привязывается к первому
        устройству, которое её установило. Приложения, присылающие отпечаток
        устройства (Happ, v2RayTun), считаются точно; sing-box и Hiddify
        отпечаток не присылают, и для них счёт приблизительный — по
        приложению, числу сетей и одновременности.
        """
        try:
            listing = self._panel("list")
            answer = self._awg(f"{self.MIRROR_SCRIPT} devices --json")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        if not answer.ok:
            return self.send(ui.joined(
                ui.title("Зеркало не ответило", ui.WARN),
                ui.block([answer.text(400)]),
                ui.note("Привязку считает зеркало подписок на VPN-сервере. "
                        "Пока его нет, ссылки работают без ограничения."),
            ), [[{"text": "◀️ Назад", "callback_data": "vless:menu"}]])
        try:
            links = json.loads(answer.out.strip() or "{}")
        except ValueError:
            links = {}

        rows, has = [], False
        for line in listing.out.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            name, uuid = parts[0], parts[1]
            link = links.get(uuid) or {}
            devices = link.get("devices") or []
            if not devices:
                rows.append(f"{name:<15} не установлена")
                continue
            has = True
            first = devices[0]
            exact = "точно" if first["kind"] == "hwid" else "примерно"
            more = f" +{len(devices) - 1}" if len(devices) > 1 else ""
            denied = f"  отказов {link['denied']}" if link.get("denied") else ""
            rows.append(f"{name:<15} {first['ua']:<9} {exact:<8} "
                        f"сетей {len(first['nets'])}{more}{denied}")

        # Что видит сторож прямо сейчас: кто подключён, откуда, кто отрезан.
        guard = self.guard_status()
        live_rows: list[str] = []
        blocks = []
        if guard is not None:
            for who, nets in sorted((guard.get("online") or {}).items()):
                live_rows.append(f"{who:<15} {', '.join(nets.values())}")
            blocks = guard.get("blocks") or []
            now = time.time()
            for b in blocks:
                live_rows.append(f"⛔ {b['user']:<12} {b['ip']}  ещё "
                                 f"{max(0, int((b['until'] - now) // 60))} мин")

        keyboard = []
        if blocks:
            for who in sorted({b["user"] for b in blocks}):
                keyboard.append([{"text": f"🔓 Снять блокировку: {who}",
                                  "callback_data": f"guard:unblock:{who}"}])
        if has:
            keyboard.append([{"text": "📵 Снять привязку", "callback_data": "vless:unbind"}])
            keyboard.append([{"text": "2️⃣ Разрешить два устройства",
                              "callback_data": "vless:two"}])
            keyboard.append([{"text": "1️⃣ Вернуть одно устройство",
                              "callback_data": "vless:one"}])
        total = len(rows)
        rows, page, pages = _page(rows, page)
        keyboard += _nav("vd", page, pages)
        keyboard.append([{"text": "◀️ Назад", "callback_data": "vless:menu"}])
        self.show(ui.joined(
            ui.title("Подключены сейчас", "🛡"),
            (ui.block(live_rows) if live_rows else ui.note("никого"))
            if guard is not None else
            ui.note("сторож устройств не отвечает — ключи работают без "
                    "ограничения по подключениям (panel/hysteria-official.sh install)"),
            ui.note(f"Сторож: режим {guard.get('mode')}. Два живых подключения ключа из "
                    "разных сетей дольше полутора минут — лишнее отрезается на 30 минут. "
                    "Смена Wi-Fi на LTE не считается.") if guard is not None else "",
            ui.title(f"Устройства по ссылкам · {total}" + (f" · стр. {page + 1}/{pages}" if pages > 1 else ""), "📵"),
            ui.esc("Ссылка встаёт на первое устройство, которое её установило. "
                   "Второму приходит отказ."),
            ui.block(rows) if rows else ui.note("клиентов нет"),
            ui.note("«точно» — приложение присылает отпечаток устройства "
                    "(Happ, v2RayTun), и счёт честный. «примерно» — sing-box и "
                    "Hiddify отпечаток не присылают: там видно приложение, число "
                    "сетей и одновременные включения, но различить два одинаковых "
                    "телефона в одной сети нельзя."),
            ui.note("Человек сменил телефон — снимите привязку, ссылка встанет "
                    "заново. Нужно два устройства на одну ссылку — разрешите два."),
        ), keyboard)

    def vless_unbind(self, name: str) -> None:
        uuid = self._uuid_of(name)
        if not uuid:
            return self.send(f"{ui.NO} клиента {ui.esc(name)} нет")
        done = self._awg(f"{self.MIRROR_SCRIPT} reset {uuid}")
        self.send(ui.joined(
            ui.title("Привязка снята" if done.ok else "Не вышло",
                     ui.YES if done.ok else ui.NO),
            ui.block([done.text(300)]),
            ui.note("Ссылка встанет на то устройство, которое установит её первым.")
            if done.ok else "",
        ), [[{"text": "📵 К устройствам", "callback_data": "vless:devices"}]])

    def vless_limit(self, name: str, number: int) -> None:
        uuid = self._uuid_of(name)
        if not uuid:
            return self.send(f"{ui.NO} клиента {ui.esc(name)} нет")
        done = self._awg(f"{self.MIRROR_SCRIPT} limit {uuid} {int(number)}")
        self.send(ui.joined(
            ui.title("Готово" if done.ok else "Не вышло", ui.YES if done.ok else ui.NO),
            ui.block([done.text(300)]),
        ), [[{"text": "📵 К устройствам", "callback_data": "vless:devices"}]])

    # --- Сторож устройств: один ключ — одно устройство на уровне подключения --

    GUARD_SCRIPT = "/opt/panel/device-guard.py"
    GUARD_POLL_SEC = 60

    def guard_loop(self, stop_event: threading.Event) -> None:
        """Раз в минуту забирает события сторожа с VPN-сервера и присылает их.

        Решает и действует сам сторож (panel/device-guard.py): он видит трафик,
        а бот нет. Бот только сообщает и даёт кнопки. Так токен бота не
        приходится класть на VPN-сервер."""
        stop_event.wait(30)
        fails, alerted = 0, False
        while not stop_event.is_set():
            try:
                self.guard_report()
                if alerted:
                    self.send(ui.joined(ui.title("VPN-сервер снова на связи", "🟢"),
                                        ui.note(f"не отвечал около {fails} мин")))
                fails, alerted = 0, False
            except remote.RemoteError as exc:
                # Сторож здоровья живёт на самом VPN-сервере и о собственной
                # смерти сказать не может — это делает бот со стороны.
                fails += 1
                logger.warning("VPN-сервер не ответил по SSH (%s подряд): %s", fails, exc)
                if fails == self.SERVER_DOWN_AFTER and not alerted:
                    alerted = True
                    self.send(ui.joined(
                        ui.title("VPN-сервер не отвечает", "🔴"),
                        ui.esc(f"Уже {fails} мин нет ответа по SSH. Скорее всего, у людей "
                               "сейчас не работает VPN. Проверьте сервер в панели UpCloud."),
                        ui.block([str(exc)[:300]]),
                    ))
            except Exception as exc:                           # noqa: BLE001
                logger.warning("события сторожей не забрались: %s", exc)
            stop_event.wait(self.GUARD_POLL_SEC)

    WATCHDOG_SCRIPT = "/opt/panel/watchdog.py"
    SERVER_DOWN_AFTER = 3          # минут без ответа, после которых будить владельца
    _EVENTS_SPLIT = "=====watchdog====="

    def guard_report(self) -> None:
        """События обоих сторожей одним заходом по SSH: устройства и здоровье."""
        since = float(self.engine.state["guard_seen_ts"] or 0)
        wsince = float(self.engine.state["watch_seen_ts"] or 0)
        if not since or not wsince:
            # Первый запуск: историю до него не пересылаем, начинаем с этой минуты.
            now = time.time()
            self.engine.state.update(guard_seen_ts=since or now, watch_seen_ts=wsince or now)
            return
        answer = self._awg(
            f"{self.GUARD_SCRIPT} events --json --since {int(since)}; echo; "
            f"echo {self._EVENTS_SPLIT}; "
            f"{self.WATCHDOG_SCRIPT} events --json --since {int(wsince)} 2>/dev/null || echo '[]'",
            timeout=30)
        if answer.code == 255:
            # 255 — это сам ssh: сервер не ответил или не пустил.
            raise remote.RemoteError(answer.err.strip()[:200] or "ssh: нет соединения")
        guard_part, _, watch_part = answer.out.partition(self._EVENTS_SPLIT)
        try:
            events = json.loads(guard_part.strip() or "[]")
        except ValueError:
            events = []
        for ev in events:
            if ev.get("kind") in ("blocked", "shared"):
                self.guard_notify(ev)
            since = max(since, float(ev.get("t", 0)))
        try:
            health = json.loads(watch_part.strip() or "[]")
        except ValueError:
            health = []
        for ev in health:
            self.watchdog_notify(ev)
            wsince = max(wsince, float(ev.get("t", 0)))
        self.engine.state.update(guard_seen_ts=since, watch_seen_ts=wsince)

    _WATCH_ICONS = {"restarted": "🛠", "recovered": "🟢", "down": "🔴", "tight": "⚠️", "oom": "⚠️",
                   "cleaned": "🧹"}
    _WATCH_TITLES = {"restarted": "Починил сам", "recovered": "Снова работает",
                     "down": "Не могу починить", "tight": "VPN-серверу тесно",
                     "oom": "Серверу не хватило памяти", "cleaned": "Уборка диска"}

    def watchdog_notify(self, ev: dict[str, Any]) -> None:
        kind = str(ev.get("kind", ""))
        self.send(ui.joined(
            ui.title(self._WATCH_TITLES.get(kind, "Сторож здоровья"), self._WATCH_ICONS.get(kind, "ℹ️")),
            ui.esc(str(ev.get("text", ""))),
        ))

    def guard_notify(self, ev: dict[str, Any]) -> None:
        name = str(ev.get("user", ""))
        owner = ", ".join(ev.get("owner") or []) or "—"
        others = ", ".join(ev.get("others") or []) or "—"
        limit = ev.get("limit", 1)
        blocked = ev.get("kind") == "blocked"
        lines = [
            ui.title(f"Ключ {name}: устройств больше, чем можно", "📵"),
            ui.esc(f"Разрешено: {limit}. Одновременно работали из разных сетей "
                   "дольше полутора минут — это не смена Wi-Fi на LTE, а второе устройство."),
            ui.block([f"раньше всех: {owner}", f"лишние:      {others}"]),
            ui.esc(f"Лишние отрезаны на {ev.get('minutes', 30)} мин — и по VLESS, и по "
                   "Hysteria2. Хозяин ключа работает как работал.") if blocked else
            ui.note("Режим «только уведомлять»: никого не отрезали."),
        ]
        keyboard = []
        if blocked:
            keyboard.append([{"text": "🔓 Снять блокировку", "callback_data": f"guard:unblock:{name}"}])
        keyboard.append([{"text": "2️⃣ Разрешить этому ключу два устройства",
                          "callback_data": f"vless:two:{name}"}])
        keyboard.append([{"text": "🎁 Выдать отдельный ключ", "callback_data": "vless:new"}])
        self.send(ui.joined(*lines), keyboard)

    def guard_status(self) -> dict[str, Any] | None:
        try:
            answer = self._awg(f"{self.GUARD_SCRIPT} status --json", timeout=40)
        except remote.RemoteError:
            return None
        if not answer.ok:
            return None
        try:
            return json.loads(answer.out.strip() or "{}")
        except ValueError:
            return None

    def guard_unblock(self, name: str) -> None:
        done = self._awg(f"{self.GUARD_SCRIPT} unblock {shlex.quote(name)}")
        self.send(ui.joined(
            ui.title("Блокировка снята" if done.ok else "Не вышло", ui.YES if done.ok else ui.NO),
            ui.block([done.text(300)]),
            ui.note("Если ключ снова окажется на двух устройствах сразу, сторож "
                    "отрежет лишнее опять. Нужно два — разрешите два.") if done.ok else "",
        ), [[{"text": "📵 К устройствам", "callback_data": "vless:devices"}]])

    # --- Веб-админка -------------------------------------------------------

    ADMIN_URL = "https://admin.mos8.online"

    def cmd_admin(self) -> None:
        """Адрес админки и, если ещё нет, секрет для Google Authenticator.

        Секрет показывается один раз — при выпуске. Потом бот его не повторяет:
        переписка в Telegram хранится вечно, и секрет в ней лежал бы рядом
        с адресом. Потеряли — «Выпустить новый»."""
        from . import admin
        secret = self.secrets.get("ADMIN_TOTP_SECRET")
        if secret:
            return self.send(ui.joined(
                ui.title("Админка", "🔐"),
                ui.esc(f"{self.ADMIN_URL}\nВход — код из Google Authenticator (запись «mos8 VPN»)."),
                ui.note("Сменили телефон или удалили запись — выпустите новый секрет."),
            ), [[{"text": "🌐 Открыть", "url": self.ADMIN_URL}],
                [{"text": "🔄 Выпустить новый секрет", "callback_data": "admin:reset"}]])
        secret = admin.new_secret()
        self.secrets.set("ADMIN_TOTP_SECRET", secret)
        pretty = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
        self.send(ui.joined(
            ui.title("Админка: подключите Google Authenticator", "🔐"),
            ui.esc("1. Откройте Google Authenticator → «+» → «Ввести ключ настройки».\n"
                   "2. Название — любое, например mos8 VPN. Ключ — строка ниже. "
                   "Тип — «По времени».\n"
                   f"3. Откройте {self.ADMIN_URL} и введите 6 цифр из приложения."),
            f"<code>{ui.esc(pretty)}</code>",
            ui.esc("Или нажмите на ссылку ниже на телефоне — Authenticator добавит запись сам:"),
            f"<code>{ui.esc(admin.otpauth_uri(secret))}</code>",
            ui.note("Это сообщение лучше удалить после настройки: ключ показывается один раз."),
        ), [[{"text": "🌐 Открыть админку", "url": self.ADMIN_URL}]])

    def vless_issue_one(self, name: str) -> None:
        """Выпуск по умолчанию: один ключ, одна ссылка, одно сообщение."""
        self.vless_issue(name, mode="")

    def vless_ask_mode(self, name: str) -> None:
        """Один вопрос перед выпуском: как вести российский трафик в AmneziaWG.

        Подписка для телефона пускает российское напрямую всегда — у неё есть
        список доменов. У AmneziaWG доменов нет, только адреса, поэтому там это
        отдельный выбор и отдельная цена: список на 800 строк вместо одной.
        """
        self.send(ui.joined(
            ui.title(f"Выдать {name}", "🎁"),
            ui.esc("Выпущу сразу два ключа: подписку для телефона (VLESS и Hysteria2) "
                   "и конфиг AmneziaWG 3.1 — запасным каналом и для роутера."),
            ui.esc("Выбор ниже касается только файла AmneziaWG: подписка российские "
                   "сайты мимо VPN пускает в любом случае."),
            ui.note("Весь трафик — проверенный режим, работает у всех. "
                    "Российское мимо VPN — банки видят домашний адрес, "
                    "но конфиг разрастается до ~800 строк, и старые роутеры "
                    "такое иногда не принимают."),
        ), [
            [{"text": "🌍 Весь трафик через VPN", "callback_data": f"vless:go:full:{name}"}],
            [{"text": "🇷🇺 Российское мимо VPN", "callback_data": f"vless:go:split:{name}"}],
            [{"text": "◀️ Отмена", "callback_data": "vless:menu"}],
        ])

    def vless_issue(self, name: str, mode: str = "") -> None:
        """Выпуск. Пустой mode — только подписка, это режим по умолчанию;
        «full» или «split» — вместе с файлом AmneziaWG.

        Ключ VLESS — первым: если на нём споткнёмся, отменять ещё нечего. Если
        споткнётся AmneziaWG, ключ для телефона всё равно уедет человеку, а в
        чате будет сказано, чего не хватает.
        """
        mode = mode if mode in ("full", "split") else ""
        base = self._sub_base()
        if not base:
            return
        header = ui.title(f"Выдаю {name}", "🎁")
        message_id = self.send(ui.joined(header, ui.note("выпускаю ключ VLESS…")))

        def worker() -> None:
            try:
                made = self._panel(f"add {name}")
                if not made.ok or "vless://" not in made.out:
                    return self.edit(message_id, ui.joined(
                        ui.title("Ключ VLESS не выпустился", ui.NO),
                        ui.block([made.text(500)]),
                        ui.note("AmneziaWG не трогал: выпускать половину комплекта "
                                "смысла нет.") if mode else "",
                    ))
                link = next(l.strip() for l in made.out.splitlines()
                            if l.strip().startswith("vless://"))
                uuid = link.split("://", 1)[1].split("@", 1)[0]

                conf, trouble = "", ""
                if mode:
                    self.edit(message_id, ui.joined(
                        header, ui.note("выпускаю ключ AmneziaWG 3.1…")))
                    conf, trouble = self._awg_conf_new(name, mode)

                if not mode:
                    done = ("Ссылка готова. Сообщение ниже можно переслать человеку "
                            "целиком — там и ссылка, и адрес инструкции.")
                    where = "одна ссылка — одно устройство"
                elif conf:
                    done = ("Выпущены оба ключа. Сообщение ниже можно переслать "
                            "человеку целиком — там и подписка, и файл.")
                    where = ("AmneziaWG: российское идёт мимо VPN" if mode == "split"
                             else "AmneziaWG: весь трафик через VPN")
                else:
                    done = ("Ключ для телефона выпущен, сообщение ниже готово "
                            "к пересылке. Конфига AmneziaWG в нём нет.")
                    where = ""
                self.edit(message_id, ui.joined(
                    ui.title(f"Готово · {name}", ui.YES if conf or not mode else ui.WARN),
                    ui.esc(done),
                    ui.note(where),
                    ui.joined(ui.title("AmneziaWG не выпустился", ui.WARN),
                              ui.block([trouble])) if trouble else "",
                ))
                self.send_bundle(base, name, uuid, "" if not mode else link, conf)
            except Exception as exc:                           # noqa: BLE001
                logger.exception("выдача не удалась")
                self.edit(message_id, ui.joined(ui.title("Ошибка", ui.NO), ui.block([str(exc)])))

        threading.Thread(target=worker, name="vless-issue", daemon=True).start()

    # Ошибки AmneziaWG возвращаются текстом, а не исключением: ключ VLESS к этому
    # моменту уже выпущен, и упасть здесь значило бы не отдать человеку вообще
    # ничего. Пусть уедет половина комплекта, а в чате будет видно, чего нет.
    def _awg_conf_new(self, name: str, mode: str) -> tuple[str, str]:
        """Выпустить конфиг AmneziaWG и вернуть (текст, что пошло не так)."""
        try:
            made = self._awg(f"{self.AWG_DIR}/add-client.sh {name} {mode}", timeout=150)
        except remote.RemoteError as exc:
            return "", str(exc)
        if not made.ok:
            return "", made.text(400)
        return self._awg_conf(name)

    def _awg_conf(self, name: str) -> tuple[str, str]:
        """Прочитать уже выпущенный конфиг. Пустой текст — конфига нет."""
        try:
            got = self._awg(f"cat {self.AWG_DIR}/clients/{name}.conf")
        except remote.RemoteError as exc:
            return "", str(exc)
        if got.ok and "[Interface]" in got.out:
            return got.out, ""
        return "", got.text(300)

    # Сообщение для пересылки. Пишется для человека, который про VPN не знает
    # ничего: сначала что делать, потом почему.
    @staticmethod
    def bundle_caption(base: str, name: str, uuid: str, link: str,
                       with_file: bool) -> tuple[str, str]:
        """Текст сообщения и остаток, который в него не влез.

        Подпись к файлу Telegram обрезает на 1024 символах, а ссылка vless://
        длинная и зависит от домена. Обрезанный ключ выглядит как рабочий, но
        не работает, поэтому лишнее уходит вторым сообщением целиком.
        """
        sub = f"{ui.esc(base)}/sub/{ui.esc(uuid)}"
        if not with_file and not link:
            # Одна ссылка — ни нумерации, ни выбора: человеку нечего решать.
            return "\n".join([
                "<b>Ваш личный VPN</b>",
                "",
                f"Инструкция с картинками: {ui.esc(base)}/",
                "",
                "Установите приложение <b>sing-box</b>, скопируйте ссылку "
                "и нажмите в приложении «+»:",
                f"<code>{sub}</code>",
                "",
                "Российские сайты, банки и Госуслуги работают сами — "
                "выключать VPN не нужно.",
                "Ссылка рассчитана на одно устройство: на втором она не "
                "установится. Нужна вторая — попросите отдельную.",
            ]), ""
        head = [
            "<b>Ваш личный VPN</b>",
            "",
            f"Инструкция с картинками: {ui.esc(base)}/",
            "",
            "<b>1. Телефон — основной способ</b>",
            "Установите приложение <b>sing-box</b>, скопируйте ссылку и нажмите "
            "в приложении «+»:",
            f"<code>{sub}</code>",
        ]
        if with_file:
            head += [
                "",
                "<b>2. Запасной способ и роутеры</b>",
                "Установите приложение <b>AmneziaWG</b> и откройте в нём файл "
                f"<b>{ui.esc(name)}.conf</b> из этого сообщения.",
            ]
        extra = [
            "",
            "<b>3. Если приложение просит ссылку vless://</b>",
            f"<code>{ui.esc(link)}</code>",
        ] if link else []
        foot = [
            "",
            "Российские сайты, банки и Госуслуги работают сами — выключать VPN не нужно.",
            "Ссылка — для телефона, файл — для второго устройства или роутера. "
            "Один и тот же файл на двух устройствах не работает: они перебивают "
            "друг друга. Нужно больше — попросите ещё ключ.",
        ]
        caption = "\n".join(head + extra + foot)
        if len(caption) <= 950:
            return caption, ""
        return "\n".join(head + foot), "\n".join(extra[1:])

    def send_bundle(self, base: str, name: str, uuid: str, link: str, conf: str) -> None:
        caption, spare = self.bundle_caption(base, name, uuid, link, bool(conf))
        if conf and self.send_document(f"{name}.conf", conf, caption=caption):
            if spare:
                self.send(spare)
            return
        if conf:
            self.send(ui.joined(
                ui.title("Файл не ушёл", ui.WARN),
                ui.esc(f"Конфиг лежит на сервере: {self.AWG_DIR}/clients/{name}.conf — "
                       "заберите его через scp. Ключи ниже рабочие."),
            ))
        self.send(caption)
        if spare:
            self.send(spare)

    def vless_link(self, name: str) -> None:
        """Простая ссылка vless:// — для приложений на ядре Xray.

        Её отдаёт панель напрямую, минуя зеркало: ни белых списков, ни привязки
        к устройству здесь нет. Поэтому это не вариант по умолчанию, а запасной.
        """
        try:
            got = self._panel(f"link {name}")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        link = next((l.strip() for l in got.out.splitlines()
                     if l.strip().startswith("vless://")), "")
        if not got.ok or not link:
            return self.send(ui.joined(
                ui.title("Ссылка не нашлась", ui.NO), ui.block([got.text(300)])),
                [[{"text": "📱 К списку", "callback_data": "vless:menu"}]])
        self._show_link(self.send(ui.note("готовлю ссылку…")), name, link)

    def vless_sub(self, name: str) -> None:
        """Прислать комплект заново — тому же человеку или на новое устройство.

        Ключи не перевыпускаются: подписка живёт по тому же адресу, а конфиг
        AmneziaWG лежит на сервере с момента выдачи.
        """
        base = self._sub_base()
        if not base:
            return
        try:
            listing = self._panel("list")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        uuid = next((l.split("\t")[1] for l in listing.out.splitlines()
                     if l.split("\t")[0] == name and "\t" in l), "")
        if not uuid:
            return self.send(f"{ui.NO} клиента {ui.esc(name)} нет")

        def worker() -> None:
            try:
                got = self._panel(f"link {name}")
                link = next((l.strip() for l in got.out.splitlines()
                             if l.strip().startswith("vless://")), "")
                conf, _ = self._awg_conf(name)
                self.send(ui.joined(
                    ui.title(f"Комплект · {name}", ui.YES),
                    ui.esc("Следующее сообщение можно переслать человеку целиком."),
                    ui.note("Ссылки персональные. У каждого устройства должны быть свои.")
                    if conf else ui.note("Конфига AmneziaWG у этого имени нет — "
                                         "в сообщении только ключи для телефона. "
                                         "Выпустить его: 🔐 AmneziaWG 3.1 → Выпустить конфиг."),
                ))
                self.send_bundle(base, name, uuid, link, conf)
            except Exception as exc:                           # noqa: BLE001
                logger.exception("повторная отправка комплекта не удалась")
                self.send(ui.joined(ui.title("Ошибка", ui.NO), ui.block([str(exc)])))

        threading.Thread(target=worker, name="vless-resend", daemon=True).start()

    def vless_file(self, name: str) -> None:
        """Подписка файлом — отдельной кнопкой, потому что нужна не всем."""
        base = self._sub_base()
        if not base:
            return
        try:
            listing = self._panel("list")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        uuid = next((l.split("\t")[1] for l in listing.out.splitlines()
                     if l.split("\t")[0] == name and "\t" in l), "")
        if not uuid:
            return self.send(f"{ui.NO} клиента {ui.esc(name)} нет")
        threading.Thread(target=self.send_profile_file, args=(base, uuid, name),
                         name="vless-file", daemon=True).start()

    def send_profile_file(self, base: str, uuid: str, name: str) -> None:
        """Тот же профиль файлом — на случай, когда ссылка не открывается.

        У части мобильных операторов Cloudflare недоступен, и телефон не может
        скачать подписку, хотя сам VPN через этот же канал работает. Файл
        приходит Телеграмом и импортируется в приложение вручную. Цена — он не
        обновляется сам: сменятся ключи Reality, и файл придётся выдать заново.
        Смена IP при ротации файлу не страшна, внутри домен.
        """
        import requests

        try:
            answer = requests.get(f"{base}/sub/{uuid}", timeout=20)
            answer.raise_for_status()
            json.loads(answer.text)      # не рассылаем мусор, если воркер ответил ошибкой
        except Exception as exc:         # noqa: BLE001
            logger.warning("подписка не забралась файлом: %s", exc)
            return self.send(ui.joined(
                ui.title("Файл профиля не забрался", ui.WARN),
                ui.esc(str(exc)[:200]),
                ui.note("Ссылка выше всё равно рабочая — файл нужен только там, "
                        "где она не открывается."),
            ))
        self.send_document(
            f"{name}.json", answer.text,
            caption=("<b>Тот же профиль файлом</b>\n\n"
                     "Перешлите его, если у человека не открывается ссылка на подписку — "
                     "так бывает у мобильных операторов. В приложении файл добавляется "
                     "как профиль.\n\n"
                     "Минус: файл не обновляется сам."),
        )

    def _show_link(self, message_id: int, name: str, link: str) -> None:
        """Ссылка отдельным сообщением моноширинным блоком — чтобы копировалась
        одним касанием и не ломалась переносами."""
        self.edit(message_id, ui.joined(
            ui.title(f"Готово · {name}", ui.YES),
            ui.esc("Скопируйте ссылку ниже и вставьте в приложение: sing-box, "
                   "Hiddify, v2rayNG или v2RayTun. Добавление профиля из буфера "
                   "обмена."),
            ui.note("Весь трафик пойдёт через VPN: белых списков в такой ссылке "
                    "нет, российские сайты и банки увидят иностранный адрес."),
            ui.note("Привязки к устройству здесь тоже нет — ссылку отдаёт панель, "
                    "минуя зеркало. Её можно установить на сколько угодно "
                    "устройств, и отличить их будет нечем."),
            ui.note("Ссылка — это ключ доступа. Не публикуйте её."),
        ))
        self.send(f"<code>{ui.esc(link)}</code>")

    def vless_del(self, name: str) -> None:
        try:
            done = self._panel(f"del {name}")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        self.send(ui.joined(
            ui.title("Удалён" if done.ok else "Не вышло", ui.YES if done.ok else ui.NO),
            ui.block([done.text(300)]),
        ), [[{"text": "📱 К списку", "callback_data": "vless:menu"}]])

    # --- AmneziaWG 3.1: выпуск ключей ----------------------------------------

    AWG_DIR = "/opt/awg31"

    def _awg(self, command: str, timeout: int = 90) -> remote.Result:
        """Команда на VPN-сервере. Ключи AmneziaWG живут там, а не в боте."""
        key = self.secrets.get("SSH_KEY_PATH")
        if not key:
            raise remote.RemoteError(
                "нужен SSH-ключ агента: ⚙️ Настройки → 🔑 Доступы → "
                "Необязательное → SSH-ключ агента")
        host = self.engine.state["ipv4"]
        port = int(self.cfg.get("vpn.control_port", 22)) or 22
        return remote.run(host, command, key_path=key, port=port, timeout=timeout)

    def awg_menu(self, page: int = 0) -> None:
        try:
            listing = self._awg(f"{self.AWG_DIR}/list-clients.sh")
        except remote.RemoteError as exc:
            return self.send(
                ui.joined(ui.title("AmneziaWG 3.1", ui.WARN), ui.esc(str(exc))),
                [[{"text": "🔑 Задать SSH-ключ", "callback_data": "set:SSH_KEY_PATH"}],
                 [{"text": "◀️ Сервер", "callback_data": "srv:menu"}]])

        rows, names = [], []
        for line in listing.out.strip().splitlines():
            parts = line.split("\t")
            # Четыре поля — имя, адрес, трафик, рукопожатие. Старый
            # list-clients.sh отдавал три, без трафика: сервер и бот
            # обновляются порознь, поэтому понимаем оба формата.
            if len(parts) in (3, 4):
                name, address = parts[0], parts[1]
                traffic, seen = (parts[2], parts[3]) if len(parts) == 4 else ("", parts[2])
                names.append(name)
                rows.append(f"{name:<16}{address:<11}{traffic:>8}  {seen}")
            elif line.strip():
                rows.append(line.strip())

        keyboard = [[{"text": "➕ Выпустить конфиг", "callback_data": "awg:new"}]]
        if names:
            keyboard.append([{"text": "📤 Прислать существующий", "callback_data": "awg:send"}])
            keyboard.append([{"text": "🗑 Отозвать", "callback_data": "awg:revoke"}])
        total = len(rows)
        rows, page, pages = _page(rows, page)
        keyboard += _nav("am", page, pages)
        keyboard.append([{"text": "◀️ Сервер", "callback_data": "srv:menu"}])

        self.show(ui.joined(
            ui.title("AmneziaWG 3.1", "🔐"),
            ui.esc("Отдельный интерфейс: свой порт, своя подсеть, свои ключи — для роутеров "
                   "и как запасной канал. AmneziaWG 2.0 выключен с 09.11.2026."),
            ui.title(f"Выпущенные конфиги · {total}" + (f" · стр. {page + 1}/{pages}" if pages > 1 else "")),
            ui.block(rows) if rows else ui.note("пока ни одного"),
            ui.note("Трафик — вверх и вниз вместе, с последнего перезапуска интерфейса: "
                    "счётчики живут в ядре и обнуляются вместе с контейнером."),
            ui.note("Конфиг приходит файлом — откройте его в приложении AmneziaWG. "
                    "НЕ добавляйте сервер в приложение Amnezia: оно пересоздаст "
                    "контейнер 2.0 и отключит текущих пользователей."),
        ), keyboard)

    def awg_pick(self, action: str, page: int = 0) -> None:
        """Список имён кнопками: для отправки или отзыва."""
        try:
            listing = self._awg(f"{self.AWG_DIR}/list-clients.sh")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        names = [l.split("\t")[0] for l in listing.out.strip().splitlines() if "\t" in l]
        if not names:
            return self.awg_menu()
        verb = "Отозвать" if action == "revoke" else "Прислать"
        shown, page, pages = _page(names, page)
        rows = _two_columns([{"text": n, "callback_data": f"awg:{action}:{n}"} for n in shown])
        rows += _nav(f"ap.{action}", page, pages)
        rows.append([{"text": "◀️ Назад", "callback_data": "awg:menu"}])
        self.show(ui.joined(
            ui.title(f"{verb} конфиг", "🗑" if action == "revoke" else "📤"),
            ui.esc("Отзыв необратим: ключ перестанет работать сразу."
                   if action == "revoke" else "Файл придёт в этот чат."),
            ui.note(f"конфигов {len(names)}" + (f" · страница {page + 1} из {pages}" if pages > 1 else "")),
        ), rows)

    def awg_issue(self, name: str) -> None:
        header = ui.title(f"Выпуск конфига {name}", "🔐")
        message_id = self.send(ui.joined(header, ui.note("создаю ключи на сервере…")))

        def worker() -> None:
            try:
                made = self._awg(f"{self.AWG_DIR}/add-client.sh {name}")
                if not made.ok:
                    return self.edit(message_id, ui.joined(
                        ui.title("Не вышло", ui.NO), ui.block([made.text(600)])))
                conf = self._awg(f"cat {self.AWG_DIR}/clients/{name}.conf")
                if not conf.ok or "[Interface]" not in conf.out:
                    return self.edit(message_id, ui.joined(
                        ui.title("Конфиг не прочитался", ui.NO), ui.block([conf.text(400)])))
                self.edit(message_id, ui.joined(header, ui.block([made.out.strip()])))
                sent = self.send_document(
                    f"{name}.conf", conf.out,
                    caption=f"<b>AmneziaWG 3.1 · {ui.esc(name)}</b>\n\n"
                            "Откройте файл в приложении AmneziaWG (не в Amnezia).\n"
                            "Файл содержит приватный ключ — не пересылайте его дальше.",
                )
                if not sent:
                    self.send(ui.joined(
                        ui.title("Файл не ушёл", ui.WARN),
                        ui.esc(f"Конфиг создан на сервере: {self.AWG_DIR}/clients/{name}.conf — "
                               "заберите его через scp.")))
            except Exception as exc:                           # noqa: BLE001
                logger.exception("выпуск конфига не удался")
                self.edit(message_id, ui.joined(ui.title("Ошибка", ui.NO), ui.block([str(exc)])))

        threading.Thread(target=worker, name="awg-issue", daemon=True).start()

    def awg_send(self, name: str) -> None:
        try:
            conf = self._awg(f"cat {self.AWG_DIR}/clients/{name}.conf")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        if not conf.ok or "[Interface]" not in conf.out:
            return self.send(f"{ui.NO} конфиг {ui.esc(name)} не найден")
        self.send_document(f"{name}.conf", conf.out,
                           caption=f"<b>AmneziaWG 3.1 · {ui.esc(name)}</b>\n\n"
                                   "Файл содержит приватный ключ — не пересылайте его дальше.")

    def awg_revoke(self, name: str) -> None:
        try:
            done = self._awg(f"{self.AWG_DIR}/revoke-client.sh {name}")
        except remote.RemoteError as exc:
            return self.send(f"{ui.NO} {ui.esc(str(exc))}")
        self.send(ui.joined(
            ui.title("Отозван" if done.ok else "Не вышло", ui.YES if done.ok else ui.NO),
            ui.block([done.text(400)]),
        ), [[{"text": "🔐 К списку", "callback_data": "awg:menu"}]])

    def server_new(self) -> None:
        templates = self.engine.state["templates"]
        if not templates:
            return self.send(
                ui.joined(ui.title("Шаблонов нет", ui.WARN),
                          ui.esc("Сначала снимите дамп текущего сервера — из него и поднимется новый.")),
                [[{"text": "📸 Снять шаблон", "callback_data": "srv:ask:template"}],
                 [{"text": "◀️ Назад", "callback_data": "srv:menu"}]])
        rows = [[{"text": f"{time.strftime('%d.%m %H:%M', time.localtime(x['created']))} · {x['zone']}",
                  "callback_data": f"srv:create:{x['uuid']}"}] for x in templates[:8]]
        rows.append([{"text": "◀️ Назад", "callback_data": "srv:menu"}])
        self.send(ui.joined(
            ui.title("Поднять сервер из шаблона", "🆕"),
            ui.esc("Новый сервер поднимется в той же локации, что и шаблон. "
                   "DNS не обновляется, старый сервер не удаляется — это ручной режим."),
        ), rows)

    # --- ротация ------------------------------------------------------------

    def cmd_rotate(self, argument: str) -> None:
        missing = [name for key, name in REQUIRED_STEPS if not self.secrets.get(key)]
        if missing:
            return self.send(
                "Сначала настройка — не хватает: " + ", ".join(missing),
                [[{"text": "⚙️ Настроить", "callback_data": "wiz:board"}]],
            )
        blocked = self.engine.guard(force=False)
        hint = f"\n\nПредохранитель: {blocked}\nПодтверждение всё равно запустит ротацию." if blocked else ""

        if argument in modes.ALL_MODES:
            return self.ask_confirm(argument, "")

        keyboard = [
            [{"text": "1️⃣ Копия здесь · ~10 мин · бесплатно", "callback_data": "rot:clone"}],
            [{"text": "2️⃣ Переезд в другую страну · бесплатно", "callback_data": "rot:move"}],
            [{"text": "3️⃣ Плавающий адрес · без даунтайма · платно", "callback_data": "rot:floating"}],
            [{"text": "📋 Что именно произойдёт", "callback_data": "cmd:plan"}],
            [{"text": "❓ Чем они отличаются", "callback_data": "guide:modes"}],
            [{"text": "◀️ Отмена", "callback_data": "cancel"}],
        ]
        mode, zone = self.engine.choose()
        auto = f"Автоматика выбрала бы: {mode or 'ничего — эскалировать некуда'}" + (f" → {zone}" if zone else "")
        self.send(f"Как менять адрес?\n\n{auto}{hint}", keyboard)

    def ask_zone(self) -> None:
        try:
            zones = [z for z in self.engine.uc.zones() if z.get("public") in ("yes", True, "1")]
        except Exception as exc:                               # noqa: BLE001
            return self.send(f"❌ {exc}")
        current = self.engine.state["zone"]
        preferred = [z for z in self.cfg.get("rotation.zone_rotation", []) if z != current]
        ordered = [z for z in zones if z["id"] in preferred] + [z for z in zones if z["id"] not in preferred]
        keyboard = [
            [{
                "text": ("• " if z["id"] == current else "") + f"{z['id']} — {z.get('description', '')}",
                "callback_data": f"rot:move:{z['id']}",
            }]
            for z in ordered[:12]
        ]
        keyboard.append([{"text": "отмена", "callback_data": "cancel"}])
        self.send("В какую зону переезжаем?\n(• — текущая: адрес сменится, а подсеть нет)", keyboard)

    def ask_confirm(self, mode: str, zone: str) -> None:
        state = self.engine.state
        details = {
            modes.CLONE: "Снимется шаблон диска, поднимется новый сервер в той же локации, "
                         "старый будет удалён. Даунтайм ~5–10 минут. Адрес бесплатный, "
                         "конфиги клиентов не меняются.",
            modes.MOVE: "То же самое, но новый сервер поднимется в другой локации. Копирование "
                        "диска между зонами долгое — до получаса. Адрес бесплатный.",
            modes.FLOATING: "Плавающий адрес поднимется на живом сервере через SSH. Даунтайма нет, "
                            "адрес тарифицируется помесячно.",
        }.get(mode, "")
        target = f"\nЗона: {zone}" if zone else ""
        keyboard = [
            [{"text": "да, запускаю", "callback_data": f"go:{mode}:{zone}"}],
            [{"text": "отмена", "callback_data": "cancel"}],
        ]
        self.send(
            f"Режим: {mode}{target}\nТекущий адрес: {state['ipv4'] or '—'}\n\n{details}\n\nПодтверждаете?",
            keyboard,
        )

    def start_rotation(self, mode: str, zone: str) -> None:
        header = ui.title(f"Ротация {mode}" + (f" → {zone}" if zone else ""), "🔄")
        message_id = self.send(ui.joined(header, ui.note("начинаю…")))
        lines: list[str] = []

        def progress(text: str) -> None:
            lines.append(text)
            body = ui.block([f"{i:>2}. {line}" for i, line in enumerate(lines[-14:], 1)])
            self.edit(message_id, ui.joined(header, body))

        def worker() -> None:
            try:
                result = self.engine.rotate(mode, zone, reason="manual", force=True, progress=progress)
                if result.get("dry_run"):
                    progress("dry_run включён — ничего не менялось")
                    return
                progress(f"✅ {result['old_ip']} → {result['new_ip']}")
                self.send(self.status_text())
            except Exception as exc:                           # noqa: BLE001
                logger.exception("ротация не удалась")
                progress(f"{ui.NO} {exc}")
                rows = [[{"text": "🖥 Проверить сервер", "callback_data": "srv:menu"}]]
                if self.engine.state["pending"]:
                    rows.insert(0, [{"text": "🧹 Снять отметку и попробовать снова",
                                     "callback_data": "wiz:unstick"}])
                self.send("Что дальше?", rows)

        threading.Thread(target=worker, name="rotate", daemon=True).start()

    def cmd_rollback(self) -> None:
        templates = self.engine.state["templates"]
        if not templates:
            return self.send("Шаблонов нет — откатываться не к чему.")
        newest = templates[0]
        when = time.strftime("%d.%m %H:%M", time.localtime(newest["created"]))
        self.send(
            f"Откат пересоздаст сервер из шаблона {newest['uuid'][:8]}… ({newest['zone']}, снят {when}).\n"
            "Клиенты, добавленные после снятия шаблона, пропадут.\n\n"
            "Это тот же recreate — подтвердите зону:",
            [
                [{"text": f"откатить в {newest['zone']}", "callback_data": f"rot:move:{newest['zone']}"}],
                [{"text": "отмена", "callback_data": "cancel"}],
            ],
        )

    # --- мастер настройки ---------------------------------------------------

    def setup_board(self) -> None:
        """Доска состояния: что готово, что осталось, одна кнопка «дальше»."""
        done = [key for key, _ in REQUIRED_STEPS if self.secrets.get(key)]
        rows = []
        for number, (key, name) in enumerate(REQUIRED_STEPS, 1):
            filled = bool(self.secrets.get(key))
            extra = ""
            if filled and key == "SERVER_UUID":
                extra = self.engine.state["ipv4"] or ""
            if filled and key == "CF_A_RECORD_ID":
                extra = domain_of(self.cfg, self.secrets)
            rows.append(f"{ui.YES if filled else '▫️'} {number}. {name}" + (f"  ({extra})" if extra else ""))

        optional_done = [name for k, name, _ in OPTIONAL_KEYS if self.secrets.get(k)]

        head = ui.joined(
            ui.title("Настройка", "⚙️"),
            ui.block([f"{ui.bar(len(done), len(REQUIRED_STEPS))}  {len(done)} из {len(REQUIRED_STEPS)}"]),
            ui.block(rows),
            ui.note(f"необязательное: {len(optional_done)} из {len(OPTIONAL_KEYS)}"
                    + (" · " + ", ".join(optional_done) if optional_done else "")),
        )

        keyboard: list[list[dict]] = []
        if len(done) < len(REQUIRED_STEPS):
            nxt = next(name for k, name in REQUIRED_STEPS if not self.secrets.get(k))
            keyboard.append([{"text": f"▶️  Дальше: {nxt}", "callback_data": "wiz:next"}])
            head = ui.joined(head, ui.note("Печатать нужно только два токена — остальное выбирается кнопками."))
        else:
            keyboard.append([{"text": f"{ui.YES} Проверить всё", "callback_data": "wiz:check"}])
            head = ui.joined(head, ui.note("Обязательное готово."))
        keyboard.append([{"text": "⚙️ Необязательное", "callback_data": "wiz:opt"},
                         {"text": "📖 Инструкция", "callback_data": "guide:keys"}])
        self.send(head, keyboard)

    def wizard_next(self) -> None:
        """Следующий незакрытый обязательный шаг. Вызывается после каждого успеха."""
        if not self.secrets.get("UPCLOUD_TOKEN"):
            return self.ask_field("UPCLOUD_TOKEN")
        if not self.secrets.get("SERVER_UUID"):
            return self.pick_server()
        if not self.secrets.get("CF_TOKEN"):
            return self.ask_field("CF_TOKEN")
        if not self.secrets.get("CF_ZONE_ID"):
            return self.pick_zone()
        if not self.secrets.get("CF_A_RECORD_ID"):
            return self.pick_record()
        self.send(
            "🎉 Обязательное настроено.\n\n"
            "Дальше стоит: проверить доступы, заглянуть в необязательные ключи "
            "и пройти проверки до боевого режима.",
            [
                [{"text": "✅ Проверить доступы", "callback_data": "wiz:check"}],
                [{"text": "⚙️ Необязательное", "callback_data": "wiz:opt"}],
                [{"text": "📋 Что проверить до боя", "callback_data": "guide:checklist"}],
            ],
        )

    def pick_server(self) -> None:
        """Сервер выбирается кнопкой — UUID руками не вводят."""
        try:
            servers = self.engine.uc.servers(timeout=UI_TIMEOUT)
        except Exception as exc:                               # noqa: BLE001
            return self.send(
                f"❌ не получилось получить список серверов: {exc}\n\n"
                "Проверьте токен UpCloud.",
                [[{"text": "Ввести токен заново", "callback_data": "set:UPCLOUD_TOKEN"}]],
            )
        if not servers:
            return self.send("В аккаунте UpCloud нет серверов — создайте сервер и вернитесь.")
        self._picks["server"] = servers
        rows = [
            [{
                "text": f"{s.get('hostname') or s.get('title')} · {s.get('zone')} · {s.get('state')}",
                "callback_data": f"pick:server:{i}",
            }]
            for i, s in enumerate(servers[:20])
        ]
        rows.append([{"text": "отмена", "callback_data": "cancel"}])
        self.send(f"Шаг 2. Какой сервер ротировать?\n\nНашёл {len(servers)} шт.:", rows)

    def pick_zone(self) -> None:
        try:
            zones = self.engine.cf.zones(timeout=UI_TIMEOUT)
        except Exception as exc:                               # noqa: BLE001
            logger.info("список зон не получен: %s", exc)
            return self.ask_field("CF_ZONE_ID")
        if not zones:
            return self.ask_field("CF_ZONE_ID")
        self._picks["zone"] = zones
        rows = [
            [{"text": z.get("name", "?"), "callback_data": f"pick:zone:{i}"}]
            for i, z in enumerate(zones[:20])
        ]
        rows.append([{"text": "ввести Zone ID вручную", "callback_data": "set:CF_ZONE_ID"}])
        self.send("Шаг 3. Какая зона в Cloudflare?", rows)

    def pick_record(self, rtype: str = "A") -> None:
        zone_id = self.secrets.get("CF_ZONE_ID")
        try:
            records = [r for r in self.engine.cf.list_records(zone_id, rtype) if not r.get("proxied")]
            proxied = [r for r in self.engine.cf.list_records(zone_id, rtype) if r.get("proxied")]
        except Exception as exc:                               # noqa: BLE001
            return self.send(f"❌ не получилось получить записи: {exc}")
        if not records:
            note = ""
            if proxied:
                note = ("\n\nЗаписи в зоне есть, но все проксируются (оранжевое облако). "
                        "Через прокси Cloudflare VPN не ходит — выключите его на нужной записи.")
            return self.send(f"В зоне нет подходящих {rtype}-записей.{note}")
        self._picks["rec"] = records
        rows = [
            [{"text": f"{r['name']} → {r['content']}", "callback_data": f"pick:rec:{i}"}]
            for i, r in enumerate(records[:20])
        ]
        self.send(
            f"Шаг 4. Какую запись переписывать при смене адреса?\n\n"
            f"Это должна быть запись, на которую смотрят конфиги клиентов.",
            rows,
        )

    def optional_menu(self) -> None:
        rows = [f"{ui.YES if self.secrets.get(k) else '▫️'} {name} — {why}"
                for k, name, why in OPTIONAL_KEYS]
        keyboard = [[{"text": f"{ui.YES if self.secrets.get(k) else '▫️'} {name}",
                      "callback_data": f"set:{k}"}] for k, name, _ in OPTIONAL_KEYS]
        keyboard.append([{"text": "◀️ К настройке", "callback_data": "wiz:board"}])
        self.send(ui.joined(
            ui.title("Необязательные ключи", "⚙️"),
            ui.note("Каждый включает отдельную возможность. Без них работают "
                    "копия здесь и переезд."),
            ui.block(rows),
        ), keyboard)

    # --- SSH-ключ агента -----------------------------------------------------

    def ssh_menu(self) -> None:
        current = self.secrets.get("SSH_KEY_PATH")
        body = ui.joined(
            ui.title("SSH-ключ агента", "🔑"),
            ui.esc(
                "Нужен только ручному управлению: посмотреть контейнеры и протоколы "
                "на VPN-сервере, и режиму «плавающий адрес». Смене адреса он не нужен — "
                "там всё через API."
            ),
            ui.note("Разумно держать на сервере два ключа: ваш личный — для работы "
                    "руками с компьютера, и отдельный ключ агента. Тогда компрометация "
                    "российского сервера не даёт доступа вашим ключом. Но можно и один."),
            ui.table([("сейчас", current or "не задан")]) if current else "",
        )
        self.send(body, [
            [{"text": "🔑 Сгенерировать пару здесь", "callback_data": "ssh:gen"}],
            [{"text": "📋 Прислать приватный ключ текстом", "callback_data": "ssh:paste"}],
            [{"text": "📂 Указать путь к файлу", "callback_data": "ssh:path"}],
            [{"text": "◀️ Назад", "callback_data": "wiz:opt"}],
        ])

    def ssh_action(self, action: str) -> None:
        if action == "path":
            return self.ask_field("SSH_KEY_PATH")
        if action == "paste":
            self.awaiting = "SSH_PRIVATE_KEY"
            return self.send(ui.joined(
                ui.title("Приватный ключ текстом", "📋"),
                ui.esc(
                    "Пришлите содержимое приватного ключа одним сообщением — целиком, "
                    "вместе со строками BEGIN и END. Я сохраню его в файл с правами 0600 "
                    "и удалю ваше сообщение."
                ),
                ui.note("Ключ пройдёт через серверы Telegram и Cloudflare. Если это "
                        "неприемлемо — лучше «Сгенерировать пару здесь»: тогда приватная "
                        "часть никуда не уезжает."),
                ui.esc("/cancel — выйти"),
            ))
        if action == "gen":
            return self.generate_key()

    def generate_key(self) -> None:
        message_id = self.send(f"{ui.WAIT} Генерирую пару…")
        directory = Path(self.secrets.path).parent
        try:
            private, public = sshkeys.generate(directory)
        except sshkeys.KeyError_ as exc:
            return self.edit(message_id, ui.joined(ui.title("Не вышло", ui.NO), ui.block([str(exc)])))
        self._store_key(private, public)
        self.edit(message_id, self._key_installed_text(private, public, generated=True))

    def install_private_key(self, text: str, receipt: int) -> None:
        directory = Path(self.secrets.path).parent
        try:
            private, public = sshkeys.install(text, directory)
        except sshkeys.KeyError_ as exc:
            self.awaiting = "SSH_PRIVATE_KEY"          # остаёмся на шаге
            return self.edit(receipt, ui.joined(
                ui.title("Ключ не принят", ui.NO),
                ui.esc(str(exc)),
                ui.esc("Пришлите ещё раз или /cancel."),
            ))
        self._store_key(private, public)
        self.edit(receipt, self._key_installed_text(private, public, generated=False))

    def _store_key(self, private: Path, public: str) -> None:
        self.secrets.set("SSH_KEY_PATH", str(private))
        self.secrets.set("SSH_PUBKEY", public)

    def _key_installed_text(self, private: Path, public: str, *, generated: bool) -> str:
        head = ui.title("Ключ сгенерирован" if generated else "Ключ принят", ui.YES)
        note = ("Приватная часть создана здесь и никуда не передавалась."
                if generated else "Сообщение с ключом удалено из переписки.")
        return ui.joined(
            head,
            ui.table([("приватный", str(private)), ("права", "0600"),
                      ("публичный", str(private) + ".pub")]),
            ui.note(note),
            ui.title("Осталось разрешить его на VPN-сервере"),
            ui.esc("Выполните это на VPN-сервере — через консоль UpCloud или своим "
                   "личным SSH-ключом:"),
            ui.block([sshkeys.authorize_command(public)]),
            ui.note("Ваш личный ключ при этом остаётся на месте: команда дописывает "
                    "строку, а не заменяет файл."),
        )

    def ask_field(self, key: str) -> None:
        self.awaiting = key
        current = self.secrets.get(key)
        now = f"\n\nСейчас: {masked(current) if is_secret(key) else current}" if current else ""
        optional = any(key == k for k, _, _ in OPTIONAL_KEYS)
        hint = "\n\n/skip — пропустить · /cancel — выйти" if optional else "\n\n/cancel — выйти"
        self.send(f"{FIELD_PROMPTS.get(key, f'Пришлите значение {key}.')}{now}{hint}")

    def on_setup_value(self, message: dict[str, Any], text: str) -> None:
        key = self.awaiting
        value = text.strip()

        # Расписка уходит ДО любых проверок и обращений к API: что бы дальше ни
        # случилось, пользователь видит, что сообщение дошло.
        receipt = self.send(f"Принял {len(value)} символов для {key}. Проверяю…")

        problem = VALIDATORS.get(key, lambda _v: "")(value)
        if problem:
            # awaiting НЕ сбрасываем: можно просто прислать значение заново.
            if is_secret(key):
                self.delete(message["chat"]["id"], message["message_id"])
            return self.edit(
                receipt,
                f"❌ Не принял: {preview(value)}\n\n{problem}\n\n"
                "Пришлите значение ещё раз, или /skip · /cancel.",
                [[{"text": "❓ Где взять токены", "callback_data": "guide:where"}]],
            )

        self.awaiting = ""
        if self.cfg.get("telegram.delete_secret_messages", True) and is_secret(key):
            self.delete(message["chat"]["id"], message["message_id"])
        if key == "SSH_PRIVATE_KEY":
            return self.install_private_key(value, receipt)
        if key == "AWG_CLIENT_NAME":
            self.edit(receipt, ui.joined(ui.title("Принято", ui.YES), ui.esc(value)))
            return self.awg_issue(value)
        if key == "VLESS_CLIENT_NAME":
            self.edit(receipt, ui.joined(ui.title("Принято", ui.YES), ui.esc(value)))
            return self.vless_issue_one(value)
        if key == "VLESS_PAIR_NAME":
            self.edit(receipt, ui.joined(ui.title("Принято", ui.YES), ui.esc(value)))
            return self.vless_ask_mode(value)
        self.secrets.set(key, value)
        shown = masked(value) if is_secret(key) else value
        self.edit(receipt, f"✅ {key.replace('_', ' ').lower()}: {shown}")
        self.after_field_set(key)

    def cmd_wizard_control(self, command: str) -> None:
        if not self.awaiting:
            return self.send("Мастер не запущен. /setup — начать.")
        key, self.awaiting = self.awaiting, ""
        if command == "/cancel":
            return self.send("Мастер закрыт. /setup — вернуться.")
        if command == "/skip":
            self.secrets.unset(key)
            self.send(f"Пропущено: {key}")
            return self.after_field_set(key)
        if command == "/auto":
            if key == "SSH_PUBKEY":
                return self.autodiscover_pubkey()
            return self.autodiscover_record(key)

    def after_field_set(self, key: str) -> None:
        """После каждого значения — сразу следующий шаг, чтобы не искать команду."""
        if key == "UPCLOUD_TOKEN":
            try:
                account = self.engine.uc.account(timeout=UI_TIMEOUT)
                self.send(f"Токен принят, аккаунт {account.get('username', '?')}.")
            except Exception as exc:                           # noqa: BLE001
                return self.send(
                    f"⚠️ токен сохранён, но UpCloud его не принял: {exc}",
                    [[{"text": "Ввести заново", "callback_data": "set:UPCLOUD_TOKEN"}]],
                )
        if key == "CF_TOKEN":
            try:
                self.engine.cf.verify_token(timeout=UI_TIMEOUT)
                self.send("Токен Cloudflare принят.")
            except Exception as exc:                           # noqa: BLE001
                return self.send(
                    f"⚠️ токен сохранён, но Cloudflare его не принял: {exc}",
                    [[{"text": "Ввести заново", "callback_data": "set:CF_TOKEN"}]],
                )
        if any(key == k for k, _, _ in OPTIONAL_KEYS):
            return self.optional_menu()
        self.wizard_next()

    def autodiscover_pubkey(self) -> None:
        """Публичный ключ почти всегда лежит рядом с приватным: <путь>.pub."""
        found = modes.resolve_pubkey(self.secrets)
        if not found:
            path = self.secrets.get("SSH_KEY_PATH")
            return self.send(ui.joined(
                ui.title("Не нашёл", ui.NO),
                ui.esc(f"Рядом с {path or '(ключ не задан)'} файла .pub нет. "
                       "Пришлите строку ключа сообщением или сгенерируйте пару:"),
                ui.block(['ssh-keygen -t ed25519 -f /etc/vpn-rotator/id_vpn -N ""']),
            ))
        self.secrets.set("SSH_PUBKEY", found)
        self.send(ui.joined(ui.title("Ключ найден", ui.YES),
                            ui.block([found[:60] + "…"])))
        self.after_field_set("SSH_PUBKEY")

    def autodiscover_record(self, key: str) -> None:
        rtype = "AAAA" if "AAAA" in key else "A"
        zone_id = self.secrets.get("CF_ZONE_ID")
        domain = domain_of(self.cfg, self.secrets)
        if not zone_id:
            return self.send("Сначала выберите зону: /setup")
        try:
            record = self.engine.cf.find_record(zone_id, domain, rtype)
        except Exception as exc:                               # noqa: BLE001
            return self.send(f"❌ не нашёл запись: {exc}")
        if not record:
            return self.send(f"Записи {rtype} для {domain} в зоне нет — создайте её в панели Cloudflare.")
        self.secrets.set(key, record["id"])
        self.send(f"✅ {rtype} {record['name']} → {record['content']} (TTL {record.get('ttl')})")
        self.after_field_set(key)

    def offer_chat(self, chat_id: str, chat: dict[str, Any]) -> None:
        """Написали из неразрешённого чата — предложить владельцу его добавить.

        Частая ситуация: в TG_ADMIN_ID вписан ID группы, а человек пишет в личку.
        Молча игнорировать такое — верный способ потерять полчаса.
        """
        if not chat_id or chat_id in self._unknown_chats_seen:
            return
        self._unknown_chats_seen.add(chat_id)
        kind = "личный чат" if chat.get("type") == "private" else f"чат типа {chat.get('type')}"
        who = chat.get("username") or chat.get("first_name") or chat.get("title") or "—"
        self.send(
            f"⚠️ Пришло сообщение из чата, которого нет в списке разрешённых.\n\n"
            f"ID: {chat_id}  ({kind}, {who})\n"
            f"Сейчас разрешены: {', '.join(self.admins)}\n\n"
            "Если это вы — добавьте чат кнопкой ниже, и пишите оттуда.",
            [[{"text": f"➕ Разрешить чат {chat_id}", "callback_data": f"addchat:{chat_id}"}]],
        )

    def add_admin_chat(self, chat_id: str) -> None:
        if chat_id in self.admins:
            return self.send("Этот чат уже разрешён.")
        self.admins.append(chat_id)
        self.secrets.set("TG_ADMIN_ID", ",".join(self.admins))
        self.send(
            f"✅ Чат {chat_id} разрешён. Теперь можно работать оттуда.\n\n"
            "Разрешены: " + ", ".join(self.admins),
            [[{"text": "⚙️ К настройке", "callback_data": "wiz:board"}]],
        )

    def publish_commands(self) -> None:
        """Отдать список команд Telegram — тогда они появляются в меню чата.

        Раньше это приходилось вбивать руками через @BotFather /setcommands.
        """
        result = self.api("setMyCommands", {
            "commands": [{"command": name, "description": text} for name, text in COMMANDS]
        })
        logger.info("меню команд %s", "опубликовано" if result else "опубликовать не удалось")

    def warn_about_privacy(self, me: dict[str, Any]) -> None:
        """Классическая ловушка: в группе бот видит только команды.

        Telegram по умолчанию включает боту privacy mode, и в группу ему
        доставляются только команды и ответы на его сообщения. Обычный текст —
        например присланный токен — не приходит вовсе, без следа в журнале.
        """
        groups = [a for a in self.admins if a.startswith("-")]
        if not groups or me.get("can_read_all_group_messages"):
            return
        logger.warning("privacy mode включён, а среди разрешённых чатов есть группа %s", groups)
        self.send(
            "⚠️ Бот настроен на работу в группе, но у него включён режим приватности Telegram.\n\n"
            "В группах такой бот получает ТОЛЬКО команды (/check, /setup и т.п.). "
            "Обычный текст ему не доставляется вообще — поэтому присланный токен "
            "пропадает без следа, хотя команды работают.\n\n"
            "Два выхода:\n\n"
            "1) Проще — настраивать в личном чате. Напишите мне в личку любое сообщение, "
            "я предложу разрешить этот чат кнопкой.\n\n"
            "2) Либо отключите приватность: @BotFather → /setprivacy → выберите бота → "
            "Disable. После этого ОБЯЗАТЕЛЬНО удалите бота из группы и добавьте заново — "
            "иначе настройка не применится."
        )

    def cmd_diag(self) -> None:
        """Что бот о себе знает — первое, что стоит спросить, когда он «молчит»."""
        import os
        import platform

        from . import __version__

        state = self.engine.state
        filled = [k for k in ("UPCLOUD_TOKEN", "SERVER_UUID", "CF_TOKEN", "CF_ZONE_ID",
                              "CF_A_RECORD_ID", "CF_AAAA_RECORD_ID", "UPCLOUD_ADMIN_TOKEN",
                              "SSH_KEY_PATH") if self.secrets.get(k)]
        lines = [
            f"Версия:   {__version__}",
            f"PID:      {os.getpid()} на {platform.node()}",
            f"Потоков:  {threading.active_count()}",
            "",
            f"Разрешённые чаты: {', '.join(self.admins) or '—'}",
            f"Жду поле: {self.awaiting or '— (текст пойдёт как команда)'}",
            f"Offset:   {self.offset}",
            f"Заполнено: {', '.join(filled) or 'ничего'}",
            f"Файл секретов: {self.secrets.path}",
            f"Файл состояния: {state.path}",
            "",
            "Каналы:",
        ]
        for url, status in self.relay.health().items():
            lines.append(f"  {'✅' if status == 'ok' else '❌'} {url} — {status}")

        me = self.api("getMe") or {}
        reads_all = me.get("can_read_all_group_messages")
        lines += ["", f"Видит весь текст в группах: {'да' if reads_all else 'НЕТ (privacy mode)'}"]
        if not reads_all and any(a.startswith("-") for a in self.admins):
            lines.append("  ⚠️ в группе дойдут только команды — обычный текст не доставляется")

        lines += ["", "Журнал (последние строки):"] + [f"  {line}" for line in log.tail(8)]
        lines += [
            "",
            "Если сообщения теряются через одно — проверьте на сервере, "
            "что процесс один: pgrep -af 'rotator run'",
        ]
        self.send("\n".join(lines))

    # --- проверка доступов --------------------------------------------------

    def cmd_check(self) -> None:
        message_id = self.send(f"{ui.WAIT} Проверяю доступы…")
        sections: list[str] = []
        problems: list[str] = []

        # Связь
        rows = [(url.replace("https://", ""), f"{ui.mark(status == 'ok')} {status}")
                for url, status in self.relay.health().items()]
        telegram_ok = bool(self.api("getMe"))
        rows.append(("telegram", ui.mark(telegram_ok)))
        if not telegram_ok:
            problems.append("Telegram не отвечает")
        sections.append(ui.joined(ui.title("Связь"), ui.table(rows)))

        # UpCloud
        rows = []
        if not self.secrets.get("UPCLOUD_TOKEN"):
            rows.append(("токен", f"{ui.NO} не задан"))
            problems.append("нет токена UpCloud")
        else:
            try:
                rows.append(("аккаунт", f"{ui.YES} {self.engine.uc.account(timeout=UI_TIMEOUT).get('username', '?')}"))
            except Exception as exc:                           # noqa: BLE001
                rows.append(("аккаунт", f"{ui.NO} {exc}"))
                problems.append("токен UpCloud не принят")
        if not self.secrets.get("SERVER_UUID"):
            rows.append(("сервер", f"{ui.NO} не выбран"))
            problems.append("сервер не выбран")
        else:
            try:
                info = self.engine.refresh()
                rows += [("сервер", f"{ui.YES} {info['hostname']}"),
                         ("состояние", info["state"]),
                         ("адрес", info["ipv4"]),
                         ("зона", f"{info['zone']} · {info['plan']}")]
                if not info["mac"]:
                    problems.append("MAC публичного интерфейса не определился — floating не сработает")
                if not info["storage_uuid"]:
                    problems.append("системный диск не определился — recreate не сработает")
            except Exception as exc:                           # noqa: BLE001
                rows.append(("сервер", f"{ui.NO} {exc}"))
                problems.append("сервер недоступен через API")
        sections.append(ui.joined(ui.title("UpCloud"), ui.table(rows)))

        # Cloudflare
        rows = []
        zone_id = self.secrets.get("CF_ZONE_ID")
        if not self.secrets.get("CF_TOKEN"):
            rows.append(("токен", f"{ui.NO} не задан"))
            problems.append("нет токена Cloudflare")
        else:
            try:
                self.engine.cf.verify_token(timeout=UI_TIMEOUT)
                rows.append(("токен", f"{ui.YES} действителен"))
            except Exception as exc:                           # noqa: BLE001
                rows.append(("токен", f"{ui.NO} {exc}"))
                problems.append("токен Cloudflare не принят")
        record_id = self.secrets.get("CF_A_RECORD_ID")
        if zone_id and record_id:
            try:
                record = self.engine.cf.get_record(zone_id, record_id)
                rows += [("A-запись", f"{ui.YES} {record.get('name')}"),
                         ("указывает на", record.get("content")),
                         ("TTL", f"{record.get('ttl')} с")]
                ttl = record.get("ttl")
                if isinstance(ttl, int) and ttl > 120:
                    problems.append(f"TTL {ttl} с — поставьте 60, иначе клиенты долго видят старый адрес")
                if record.get("proxied"):
                    problems.append("A-запись проксируется — через оранжевое облако VPN не работает")
            except Exception as exc:                           # noqa: BLE001
                rows.append(("A-запись", f"{ui.NO} {exc}"))
        else:
            rows.append(("A-запись", f"{ui.NO} не выбрана"))
            problems.append("DNS-запись не выбрана")
        sections.append(ui.joined(ui.title("Cloudflare"), ui.table(rows)))

        # Режимы
        ssh = bool(self.secrets.get("SSH_KEY_PATH"))
        admin = bool(self.secrets.get("UPCLOUD_ADMIN_TOKEN"))
        sub = bool(self.secrets.get("UPCLOUD_SUBACCOUNT"))
        sections.append(ui.joined(ui.title("Доступные режимы"), ui.table([
            ("копия здесь", ui.YES if (admin or not sub) else f"{ui.WARN} после неё нужны права вручную"),
            ("переезд", ui.YES if (admin or not sub) else f"{ui.WARN} после неё нужны права вручную"),
            ("плавающий адрес", ui.YES if ssh else f"{ui.SKIP} нет SSH-ключа"),
        ])))
        if not modes.resolve_pubkey(self.secrets):
            problems.append("публичный SSH-ключ не задан: новый сервер получит доступ "
                            "только тем ключом, что запечён в шаблоне")
        if sub and not admin:
            problems.append("субаккаунт без админ-токена: после recreate ротация упрётся в 403")
        if self.cfg.get("dry_run"):
            problems.append("dry_run включён — ротации только имитируются")

        head = ui.title("Проверка доступов", ui.YES if not problems else ui.WARN)
        tail = ui.joined(ui.title("На что обратить внимание"), ui.block(problems)) if problems \
            else ui.note("всё в порядке")

        keyboard = [[{"text": "📋 Что сделает каждый режим", "callback_data": "cmd:plan"}],
                    [{"text": "📖 Проверки до боя", "callback_data": "guide:checklist"}]]
        if problems:
            keyboard.insert(0, [{"text": "⚙️ Донастроить", "callback_data": "wiz:board"}])
        self.edit(message_id, ui.joined(head, *sections, tail), keyboard)

    # --- инлайн-кнопки ------------------------------------------------------

    def on_callback(self, callback: dict[str, Any]) -> None:
        chat_id = str(((callback.get("message") or {}).get("chat") or {}).get("id", ""))
        if chat_id not in self.admins:
            return
        data = callback.get("data", "")
        logger.info("нажата кнопка %s", data)
        # Ответить Telegram надо в первые секунды, иначе «query is too old».
        threading.Thread(
            target=self.answer_callback, args=(callback["id"],), daemon=True
        ).start()

        # Имя ключа из кнопки уходит в команду на VPN-сервере. Кнопки рисует сам
        # бот, но callback_data присылает клиент Telegram, и подделать её можно.
        # Поэтому имя проверяется тем же правилом, что и при вводе.
        named = re.match(r"^(vless:(?:del|link|sub|file|unbind|two|one|go:[a-z]*)|awg:(?:revoke|send)"
                         r"|guard:unblock):(.*)$", data)
        if named and _check_client_name(named.group(2)):
            logger.warning("кнопка с недопустимым именем отклонена: %r", data[:60])
            return self.send(f"{ui.NO} Недопустимое имя в кнопке — действие отменено.")

        if data == "noop":
            return                                      # «2 / 5» и пустые места в ряду листания
        if data.startswith("pg:"):
            return self.turn_page(data, (callback.get("message") or {}).get("message_id", 0))

        if data == "cancel":
            self.awaiting = ""
            return self.send("Отменено. /setup — вернуться к настройке.")
        if data == "guide:menu":
            return self.cmd_guide("/guide")
        if data.startswith("guide:"):
            return self.show_guide(data.split(":", 1)[1])
        if data == "wiz:board":
            return self.setup_board()
        if data == "wiz:next":
            return self.wizard_next()
        if data == "wiz:opt":
            return self.optional_menu()
        if data == "wiz:check":
            return self.cmd_check()
        if data == "wiz:unstick":
            self.engine.state.clear_pending()
            return self.send(
                ui.joined(ui.title("Отметка снята", ui.YES),
                          ui.esc("Незавершённая ротация забыта, бот снова свободен.")),
                [[{"text": "🔄 Сменить адрес", "callback_data": "cmd:rotate"}],
                 [{"text": "🖥 Управление сервером", "callback_data": "srv:menu"}]])
        if data == "srv:menu":
            return self.server_menu()
        if data in ("srv:storage", "srv:backups"):
            return self.storage_menu()
        if data == "cmd:settings":
            return self.settings_menu()
        if data == "set:auto":
            return self.automation_menu()
        if data == "auto:toggle":
            self.engine.state["paused"] = not self.engine.state["paused"]
            return self.automation_menu()
        if data.startswith("policy:"):
            return self.apply_policy(data.split(":", 1)[1])
        if data == "srv:restore":
            return self.restore_menu()
        if data.startswith("srv:ask:restore:"):
            backup = data.split(":", 3)[3]
            return self.send(
                ui.joined(ui.title("Восстановить диск из снимка", ui.WARN),
                          ui.esc("Данные снимка будут записаны поверх текущего диска. "
                                 "Всё, что появилось после снятия снимка, пропадёт. "
                                 "Сервер остановится и запустится обратно, адрес не изменится.")),
                [[{"text": "↩️ Да, восстановить", "callback_data": f"srv:go:restore:{backup}"}],
                 [{"text": "◀️ Отмена", "callback_data": "srv:storage"}]])
        if data.startswith("srv:go:restore:"):
            return self.server_action("restore:" + data.split(":", 3)[3])
        if data == "vless:menu":
            return self.vless_menu()
        if data == "vless:sync":
            return self.vless_sync()
        if data in ("vless:new", "vless:newpair"):
            self.awaiting = ("VLESS_PAIR_NAME" if data.endswith("pair")
                             else "VLESS_CLIENT_NAME")
            return self.send(ui.joined(
                ui.title("Имя для нового клиента", "🎁"),
                ui.esc("Пришлите короткое имя — одно на человека и устройство. "
                       "Оно попадёт и в список панели, и в название файла "
                       "AmneziaWG.\n\nНапример: oleg-iphone, masha-android"),
                ui.esc("/cancel — выйти"),
            ))
        if data.startswith("vless:go:"):
            _, _, mode, client = data.split(":", 3)
            return self.vless_issue(client, mode)
        if data == "vless:devices":
            return self.vless_devices()
        if data.startswith("guard:unblock:"):
            return self.guard_unblock(data.split(":", 2)[2])
        if data == "admin:reset":
            return self.send(ui.joined(
                ui.title("Выпустить новый секрет?", ui.WARN),
                ui.esc("Старая запись в Google Authenticator перестанет подходить, "
                       "все открытые сессии админки продолжат жить до 12 часов."),
            ), [[{"text": "🔄 Да, выпустить", "callback_data": "admin:reset:go"}],
                [{"text": "◀️ Отмена", "callback_data": "admin:menu"}]])
        if data == "admin:reset:go":
            self.secrets.unset("ADMIN_TOTP_SECRET")
            return self.cmd_admin()
        if data == "admin:menu":
            return self.cmd_admin()
        if data.startswith("vless:unbind:"):
            return self.vless_unbind(data.split(":", 2)[2])
        if data.startswith("vless:two:"):
            return self.vless_limit(data.split(":", 2)[2], 2)
        if data.startswith("vless:one:"):
            return self.vless_limit(data.split(":", 2)[2], 1)
        if data in ("vless:link", "vless:del", "vless:sub", "vless:file",
                    "vless:unbind", "vless:two", "vless:one"):
            return self.vless_pick(data.split(":", 1)[1])
        if data.startswith("vless:link:"):
            return self.vless_link(data.split(":", 2)[2])
        if data.startswith("vless:del:"):
            return self.vless_del(data.split(":", 2)[2])
        if data.startswith("vless:sub:"):
            return self.vless_sub(data.split(":", 2)[2])
        if data.startswith("vless:file:"):
            return self.vless_file(data.split(":", 2)[2])
        if data == "awg:menu":
            return self.awg_menu()
        if data == "awg:new":
            self.awaiting = "AWG_CLIENT_NAME"
            return self.send(ui.joined(
                ui.title("Имя для нового конфига", "🔐"),
                ui.esc("Пришлите короткое имя — оно попадёт в название файла и в список.\n\n"
                       "Например: keenetic-home, keenetic-office, iphone-oleg"),
                ui.esc("/cancel — выйти"),
            ))
        if data in ("awg:revoke", "awg:send"):
            return self.awg_pick(data.split(":", 1)[1])
        if data.startswith("awg:revoke:"):
            return self.awg_revoke(data.split(":", 2)[2])
        if data.startswith("awg:send:"):
            return self.awg_send(data.split(":", 2)[2])
        if data == "srv:docker":
            return self.docker_menu()
        if data == "srv:new":
            return self.server_new()
        if data.startswith("srv:ask:"):
            return self.server_confirm(data.split(":", 2)[2])
        if data.startswith("srv:go:"):
            return self.server_action(data.split(":", 2)[2])
        if data.startswith("srv:create:"):
            return self.server_action("create", data.split(":", 2)[2])
        if data == "costs:prune":
            return self.prune_templates()
        if data.startswith("plan:"):
            return self.cmd_plan(data.split(":", 1)[1])
        if data.startswith("cmd:"):
            return self.on_command("/" + data.split(":", 1)[1])
        if data.startswith("addchat:"):
            return self.add_admin_chat(data.split(":", 1)[1])
        if data.startswith("ssh:"):
            return self.ssh_action(data.split(":", 1)[1])
        if data.startswith("set:"):
            field = data.split(":", 1)[1]
            if field == "SSH_KEY_PATH":
                return self.ssh_menu()
            return self.ask_field(field)
        if data.startswith("pick:"):
            return self.on_pick(data)
        if data.startswith("mode:"):
            choice = data.split(":", 1)[1]
            self.engine.state["mode"] = "" if choice == "auto" else choice
            return self.send(f"Режим автоматики: {choice}")
        if data == "rot:move":
            return self.ask_zone()
        if data.startswith("rot:"):
            parts = data.split(":")
            return self.ask_confirm(parts[1], parts[2] if len(parts) > 2 else "")
        if data.startswith("go:"):
            _, mode, zone = (data.split(":") + [""])[:3]
            return self.start_rotation(mode, zone)

    # Что листается: вид списка → как его показать на странице n.
    VLESS_PICKS = ("del", "link", "sub", "file", "unbind", "two", "one")
    AWG_PICKS = ("revoke", "send")

    def turn_page(self, data: str, message_id: int) -> None:
        """pg:<вид>:<страница> — та же клавиатура, другая страница, в том же сообщении."""
        m = re.fullmatch(r"pg:([a-z]+)(?:\.([a-z]+))?:(-?\d{1,4})", data)
        if not m:
            return
        kind, action, page = m.group(1), m.group(2) or "", int(m.group(3))
        self._turn_msg = message_id
        try:
            if kind == "vm":
                return self.vless_menu(page)
            if kind == "vd":
                return self.vless_devices(page)
            if kind == "am":
                return self.awg_menu(page)
            if kind == "vp" and action in self.VLESS_PICKS:
                return self.vless_pick(action, page)
            if kind == "ap" and action in self.AWG_PICKS:
                return self.awg_pick(action, page)
        finally:
            self._turn_msg = 0

    def on_pick(self, data: str) -> None:
        _, kind, index = data.split(":", 2)
        options = self._picks.get(kind) or []
        try:
            chosen = options[int(index)]
        except (ValueError, IndexError):
            return self.send("Список устарел — откройте /setup заново.")

        if kind == "server":
            self.secrets.set("SERVER_UUID", chosen["uuid"])
            self.send(f"✅ сервер: {chosen.get('hostname')} ({chosen.get('zone')})")
            try:
                info = self.engine.refresh()
                self.send(f"Адрес {info['ipv4']}, план {info['plan']}, состояние {info['state']}.")
            except Exception as exc:                           # noqa: BLE001
                self.send(f"⚠️ сервер выбран, но детали не читаются: {exc}")
            return self.wizard_next()

        if kind == "zone":
            self.secrets.set("CF_ZONE_ID", chosen["id"])
            self.send(f"✅ зона: {chosen.get('name')}")
            return self.wizard_next()

        if kind == "rec":
            self.secrets.set("CF_A_RECORD_ID", chosen["id"])
            self.secrets.set("VPN_DOMAIN", chosen["name"])
            ttl = chosen.get("ttl")
            note = "\n⚠️ TTL больше 120 — поставьте 60, иначе клиенты будут долго видеть старый адрес." \
                if isinstance(ttl, int) and ttl > 120 else ""
            self.send(f"✅ запись: {chosen['name']} → {chosen['content']} (TTL {ttl}){note}")
            # AAAA подбирается автоматически: IPv6 у UpCloud бесплатный.
            try:
                aaaa = self.engine.cf.find_record(self.secrets.get("CF_ZONE_ID"), chosen["name"], "AAAA")
                if aaaa:
                    self.secrets.set("CF_AAAA_RECORD_ID", aaaa["id"])
                    self.send(f"✅ заодно нашёл AAAA: {aaaa['name']} → {aaaa['content']}")
            except Exception:                                  # noqa: BLE001
                logger.debug("AAAA не найдена", exc_info=True)
            return self.wizard_next()


def _verdict_emoji(verdict: str) -> str:
    return {
        probes.OK: "🟢",
        probes.IP_BLOCKED: "🔴",
        probes.PORT_BLOCKED: "🟠",
        probes.FINGERPRINT_BLOCKED: "🟠",
        probes.SERVER_DOWN: "🟠",
        probes.OWN_NET_DOWN: "⚪️",
    }.get(verdict, "⚪️")


def _describe(update: dict[str, Any]) -> str:
    """Короткая сводка по апдейту для журнала — без текста, там бывают токены."""
    uid = update.get("update_id")
    if "callback_query" in update:
        return f"#{uid} кнопка {update['callback_query'].get('data')}"
    message = update.get("message") or {}
    chat = (message.get("chat") or {}).get("id")
    if "text" in message:
        return f"#{uid} текст {len(message['text'])} симв. от {chat}"
    kinds = [k for k in ("photo", "document", "voice", "sticker", "video", "caption") if k in message]
    return f"#{uid} сообщение без текста ({', '.join(kinds) or 'неизвестный тип'}) от {chat}"


def _probe_line(probe: dict[str, Any]) -> str:
    if not probe:
        return "проб ещё не было"
    if not probe.get("ip"):
        return "адрес сервера неизвестен"

    def mark(value: Any) -> str:
        return "✅" if value is True else "❌" if value is False else "➖"

    return (
        f"{probe.get('ip')} · канал {mark(probe.get('sanity'))} · "
        f"рабочий {mark(probe.get('work_port'))} · контрольный {mark(probe.get('control_port'))}"
    )
