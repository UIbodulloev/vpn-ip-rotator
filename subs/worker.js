/**
 * Генератор подписок sing-box и страница инструкции.
 *
 * Почему Worker, а не скрипт на VPN-сервере: подписка живёт на edge Cloudflare,
 * поэтому доступна из России даже когда IP сервера заблокирован, и не раскрывает
 * этот IP. На сервере при этом не нужен ни веб-сервер, ни место на диске.
 *
 * Состояния не хранит: UUID в ссылке и есть ключ доступа. Угадавший UUID получит
 * конфиг, но подключиться по нему не сможет — пускает панель, а не Worker.
 *
 *   GET /                 страница с инструкцией для пользователя
 *   GET /sub/<uuid>       конфиг sing-box с белыми списками
 *   GET /vless/<uuid>     410: VLESS выключен 23.11.2026
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Списки российских сервисов. Раньше их качал сам телефон с raw.githubusercontent
// в виде rule-set — и это была главная причина поломок: в России этот адрес
// заблокирован, поэтому скачивать приходилось через туннель, а туннель на старте
// ещё не поднят. Не скачалось — служба не запускается вовсе. Теперь списки
// подставляются прямо в конфиг, и телефону качать нечего.
//
// Источник ведёт сообщество, руками списки не правим:
//   https://russia.iplist.opencck.org/
const IPLIST = "https://russia.iplist.opencck.org/";

// Целые российские зоны закрываются одним суффиксом каждая — держать их
// в списке доменов незачем.
const RU_TLDS = [".ru", ".su", ".рф", ".xn--p1ai", ".москва", ".tatar", ".дети"];

// На случай, если источник недоступен: крупные российские сервисы вне зоны .ru.
// Деградация честная — домены по-прежнему пойдут мимо VPN, а вот подключения
// прямо по IP-адресу уйдут в туннель.
const FALLBACK_DOMAINS = [
  "2gis.com",
  "adjust.com",
  "auto.yandex",
  "avito.st",
  "bitrix24.com",
  "bitrix24.net",
  "cdek.shopping",
  "clstorage.net",
  "dbankcloud.com",
  "detmir.st",
  "eda.yandex",
  "habr.com",
  "habrastorage.org",
  "metrika.yandex",
  "mradx.net",
  "mvk.com",
  "mycdn.me",
  "naydex.net",
  "ozon.com",
  "ozon.kz",
  "ozon.travel",
  "paywb.com",
  "sbis.link",
  "static-storage.net",
  "tamtam.chat",
  "userapi.com",
  "vk-apps.com",
  "vk-cdn.me",
  "vk-cdn.net",
  "vk-portal.net",
  "vk.cc",
  "vk.com",
  "vk.me",
  "vkcache.com",
  "vkuser.net",
  "vkuseraudio.net",
  "vkuservideo.net",
  "webvisor.com",
  "x5static.net",
  "yads.tech",
  "yandex.by",
  "yandex.cloud",
  "yandex.com",
  "yandex.com.tr",
  "yandex.kz",
  "yandex.net",
  "yandex.st",
  "yandexadexchange.net",
  "yandexcloud.net",
  "yastatic.net",
  "zen.me"
];

// Android-приложения российских сервисов, которые идут мимо VPN целиком: см.
// exclude_package в tun и правило package_name в route. Такое приложение не
// может узнать адрес сервера и сдать его — оно его просто не видит.
//
// Имена пакетов только проверенные: по странице приложения в RuStore или
// Google Play (декабрь 2026). Выдуманное имя не опасно — sing-box пропускает
// отсутствующие пакеты, — но создаёт ложное чувство, что приложение закрыто.
// Браузеров здесь нет и быть не должно: через них открывают заблокированное.
// Оговорка: ссылку, открытую внутри такого приложения (ВК, Почта), встроенный
// просмотрщик тоже откроет мимо VPN; заблокированный сайт — в браузере.
const BYPASS_APPS_LIST = [
  // банки и деньги
  ["ru.sberbankmobile", "СберБанк Онлайн"],
  ["ru.sberbank.sberbankid", "Сбер ID (нет в магазинах)"],
  ["com.idamob.tinkoff.android", "Т-Банк"],
  ["ru.vtb24.mobilebanking.android", "ВТБ Онлайн"],
  ["ru.alfabank.mobile.android", "Альфа-Банк"],
  ["ru.raiffeisennews", "Райффайзен Онлайн"],
  ["ru.gazprombank.android.mobilebank.app", "Газпромбанк"],
  ["ru.psbank.online", "ПСБ (старое имя)"],
  ["logo.com.mbanking", "ПСБ"],
  ["ru.rosbank.android", "Росбанк (нет в магазинах)"],
  ["ru.mkb.mobile", "МКБ Онлайн"],
  ["ru.sovcombank.halvacard", "Халва (старое имя)"],
  ["ru.sovcomcard.halva.v1", "Халва – Совкомбанк"],
  ["com.openbank", "Открытие (нет в магазинах)"],
  ["ru.pochta.bank", "Почта Банк (нет в магазинах)"],
  ["com.yandex.bank", "Яндекс Пэй"],
  ["ru.ozon.fintech.finance", "Ozon Банк"],
  ["ru.nspk.mirpay", "Mir Pay"],
  ["ru.otpbank.mobile", "ОТП Банк"],
  ["ru.yoo.money", "ЮMoney"],
  ["ru.tinkoff.investing", "Т-Банк Инвестиции"],
  ["ru.rshb.dbo", "Россельхозбанк"],
  ["ru.bankuralsib.mb.android", "Уралсиб Онлайн"],
  ["ru.simpls.brs2.mobbank", "Русский Стандарт"],
  ["ru.zhuck.webapp", "Точка"],
  ["com.bank.domrf.v2", "Банк ДОМ.РФ"],
  ["ru.yoo.kassa", "ЮKassa"],
  ["ru.zenmoney.androidsub", "Дзен-мани"],
  // государство и город
  ["ru.rostel", "Госуслуги"],
  ["ru.gosuslugi.goskey", "Госключ"],
  ["ru.nalog.www", "Налог (нет в магазинах)"],
  ["ru.fns.lkfl", "Налоги ФЛ"],
  ["ru.mos.app", "Моя Москва"],
  ["ru.mosmetro.metro", "Метро Москвы"],
  ["ru.rzd.pass", "РЖД Пассажирам"],
  ["com.programmisty.emiasapp", "ЕМИАС.ИНФО"],
  ["com.carshering", "Делимобиль"],
  ["youdrive.today", "YouDrive"],
  ["com.punicapp.whoosh", "Whoosh"],
  ["ru.urentbike.app", "Юрент"],
  ["ru.usetech.velobike.v2", "Велобайк"],
  // маркетплейсы, магазины, доставка
  ["ru.ozon.app.android", "Ozon"],
  ["com.wildberries.ru", "Wildberries"],
  ["com.avito.android", "Авито"],
  ["ru.yandex.market", "Яндекс Маркет (старое имя)"],
  ["ru.beru.android", "Яндекс Маркет"],
  ["ru.megamarket.marketplace", "Мегамаркет"],
  ["ru.instamart", "Купер"],
  ["ru.detmir.dmbonus", "Детский мир"],
  ["ru.dns.shop.android", "DNS"],
  ["ru.citilink", "Ситилинк"],
  ["ru.perekrestok.app", "Перекрёсток"],
  ["ru.pyaterochka.app.browser", "Пятёрочка"],
  ["ru.tander.magnit", "Магнит"],
  ["ru.lenta.lentochka", "Лента Онлайн"],
  ["ru.vkusvill", "ВкусВилл"],
  ["ru.foodfox.client", "Яндекс Еда"],
  ["ru.dodopizza.app", "Додо Пицца"],
  ["com.octopod.russianpost.client.android", "Почта России"],
  ["ru.vk.store", "RuStore"],
  ["ru.aliexpress.buyer", "AliExpress Россия"],
  ["ru.sbcs.store", "Самокат"],
  ["com.deliveryclub", "Маркет Деливери"],
  ["ru.myauchan.droid", "Ашан"],
  ["ru.globus.app", "Глобус"],
  ["com.ru.dixy", "Дикси"],
  ["ru.bestprice.fixprice", "Fix Price"],
  ["ru.sportmaster.app", "Спортмастер"],
  ["ru.leroymerlin.mobile", "Лемана ПРО"],
  ["ru.letu", "Лэтуаль"],
  ["ru.burgerking", "Бургер Кинг"],
  ["ru.kfc.kfc_delivery", "Rostic's"],
  ["com.apegroup.mcdonaldsrussia", "Вкусно — и точка"],
  // Яндекс (без браузера и без приложения «Яндекс» — в нём браузер)
  ["ru.yandex.taxi", "Яндекс Go"],
  ["ru.yandex.yandexmaps", "Яндекс Карты"],
  ["ru.yandex.yandexnavi", "Яндекс Навигатор"],
  ["ru.yandex.metro", "Яндекс Метро"],
  ["ru.yandex.mail", "Яндекс Почта"],
  ["ru.yandex.disk", "Яндекс Диск"],
  ["ru.yandex.music", "Яндекс Музыка"],
  ["ru.kinopoisk", "Кинопоиск"],
  ["ru.auto.ara", "Авто.ру"],
  ["com.yandex.mobile.drive", "Яндекс Драйв"],
  ["com.yandex.iot", "Дом с Алисой"],
  // VK, мессенджеры, соцсети, видео
  ["ru.oneme.app", "MAX"],
  ["com.vkontakte.android", "ВКонтакте"],
  ["com.vk.im", "VK Мессенджер"],
  ["com.vk.vkvideo", "VK Видео"],
  ["ru.ok.android", "Одноклассники"],
  ["ru.mail.mailapp", "Почта Mail"],
  ["ru.zen.android", "Дзен"],
  ["ru.rutube.app", "Rutube"],
  ["ru.ivi.client", "Иви"],
  ["ru.more.play", "Okko"],
  ["ru.rt.video.app.mobile", "Wink"],
  ["ru.mts.mtstv", "Кион"],
  // карты, работа, недвижимость
  ["ru.dublgis.dgismobile", "2ГИС"],
  ["ru.hh.android", "hh.ru"],
  ["ru.cian.main", "Циан"],
  // операторы связи
  ["ru.mts.mymts", "Мой МТС"],
  ["ru.megafon.mlk", "МегаФон"],
  ["ru.beeline.services", "билайн"],
  ["ru.tele2.mytele2", "t2"],
  ["ru.tinkoff.mvno", "Т-Мобайл"],
  ["ru.yota.android", "Yota"],
];
const BYPASS_APPS = BYPASS_APPS_LIST.map(([name]) => name);

// Сервисы «какой у меня адрес». Их спрашивают приложения и сайты, в том числе
// российские, — и если вопрос ушёл через VPN, ответом будет адрес сервера: так
// он и попадает в списки на блокировку. Напрямую сервис видит настоящий
// российский адрес человека, а сервер не засвечивается. Работает и на iPhone,
// где исключить приложение из VPN нельзя. Цена: на таком сайте человек увидит
// свой обычный адрес, хотя VPN работает. Каждая строка — домен вместе с
// поддоменами, поэтому широкие зоны (amazonaws.com) сюда нельзя, только точный хост.
const IP_CHECK_DOMAINS = [
  "2ip.io", "browserleaks.com", "checkip.amazonaws.com", "checkip.dyndns.org",
  "db-ip.com", "icanhazip.com", "ident.me", "ifconfig.co", "ifconfig.io", "ifconfig.me",
  "ip-api.com", "ip.sb", "ip2location.com", "ip2location.io", "ipapi.co", "ipapi.com",
  "ipapi.is", "ipdata.co", "ipecho.net", "ipgeolocation.io", "ipify.org", "ipinfo.io",
  "iplocation.net", "ipregistry.co", "ipstack.com", "ipwho.is", "ipwhois.app", "ipwhois.io",
  "myexternalip.com", "myip.com", "seeip.org", "tnedi.me", "whatismyipaddress.com",
  "whoer.net", "wtfismyip.com",
];

// «com.am» и подобное — это не домен, а публичный суффикс: такой фильтр увёл бы
// мимо VPN всю зону целиком.
const PUBLIC_SUFFIX_HEADS = new Set(["com", "net", "org", "co", "gov", "edu"]);

function cleanDomains(text) {
  const out = new Set();
  for (let line of text.split("\n")) {
    line = line.trim().toLowerCase().replace(/^\*\./, "").replace(/^\.+|\.+$/g, "");
    // В источнике попадается мусор вида «yandex.net:443» — такое правило
    // sing-box просто не поймёт.
    if (!line || /[^a-z0-9.\-\u0080-\uffff]/.test(line) || !line.includes(".")) continue;
    const parts = line.split(".");
    if (parts.length === 2 && PUBLIC_SUFFIX_HEADS.has(parts[0])) continue;
    if (RU_TLDS.some((t) => line.endsWith(t))) continue;   // уже покрыто суффиксом зоны
    out.add(line);
  }
  return [...out].sort();
}

function cleanCidr(text) {
  const out = new Set();
  for (const line of text.split("\n")) {
    const v = line.trim();
    if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(v)) out.add(v);
  }
  return [...out].sort();
}

// Заблокированное в России. Без этого российский сайт, который сам заблокирован
// РКН (новостные, торренты, аниме — в .ru/.su таких десятки), попадал под
// правило «российское напрямую» и просто не открывался. Берём два курируемых
// списка популярных заблокированных доменов (не весь реестр на 1,8 млн строк)
// и оставляем из них только те, что иначе ушли бы напрямую: остальное и так
// идёт через VPN по умолчанию.
// Качает их сам воркер на Cloudflare, а не телефон: в конфиг списки попадают
// уже готовыми, как и российские (тест test_подписка_ничего_не_качает_на_старте).
const BLOCKED_SOURCES = [
  "https://cdn.jsdelivr.net/gh/itdoginfo/allow-domains@main/Russia/inside-raw.lst",
  "https://community.antifilter.download/list/domains.lst",
];

function cleanBlocked(text) {
  const out = new Set();
  for (let line of text.split("\n")) {
    line = line.trim().toLowerCase().replace(/^\*\./, "").replace(/^\.+|\.+$/g, "");
    if (!line || /[^a-z0-9.\-]/.test(line) || !line.includes(".")) continue;
    out.add(line);
  }
  return [...out];
}

/** Из заблокированных — только то, что попало бы под «российское напрямую». */
function blockedInRu(blocked, ruDomains) {
  const ru = new Set(ruDomains);
  const zones = RU_TLDS.concat([".xn--p1ai"]);
  const out = new Set();
  for (const d of blocked) {
    let direct = zones.some((z) => d.endsWith(z));
    for (let s = d; !direct && s.includes("."); s = s.slice(s.indexOf(".") + 1)) {
      if (ru.has(s)) direct = true;
    }
    if (direct) out.add(d);
  }
  return [...out].sort();
}

// --- Источники и синхронизация ----------------------------------------------
//
// Списки качает сам воркер: по расписанию (SYNC_CRON) и по кнопке в админке.
// Скачанное лежит в хранилище KV (биндинг LISTS), и подписка берёт готовое, а
// не качает источники на каждый запрос. Плохой ответ источника — ошибка,
// пустота, мусор, резкое сокращение — рабочий список не затирает: остаётся
// последняя хорошая версия, ошибка видна в /health и в админке, а сторож на
// VPN-сервере сообщает о ней в бот.
//
// Нет хранилища или LISTS_MODE=builtin — прежний путь: источники качаются
// прямо на запрос с кэшем Cloudflare на сутки. Это же и откат одной переменной.

const SYNC_CRON = "23 */6 * * *";          // deploy.sh ставит расписание отсюда
const SYNC_EVERY = "каждые 6 часов";
// Насколько список может сократиться за одну синхронизацию, прежде чем мы
// заподозрим сбой источника, а не настоящую чистку.
const MAX_SHRINK = 0.5;

// list: "direct" — мимо VPN, "proxy" — через VPN. format: "domains" — домен
// вместе с поддоменами, "cidr" — IPv4-сети. min — меньше строк источник не
// отдаёт никогда; меньше — значит, отдал не то.
const DEFAULT_SOURCES = [
  { id: "opencck-domains", title: "opencck — российские домены", list: "direct", format: "domains",
    url: IPLIST + "?format=text&data=domains&wildcard=1", min: 20, enabled: true },
  { id: "opencck-cidr", title: "opencck — российские IP-сети", list: "direct", format: "cidr",
    url: IPLIST + "?format=text&data=cidr4", min: 20, enabled: true },
  { id: "itdoginfo", title: "itdoginfo — заблокированное в России", list: "proxy", format: "domains",
    url: BLOCKED_SOURCES[0], min: 5, enabled: true },
  { id: "antifilter", title: "antifilter community — заблокированное в России", list: "proxy", format: "domains",
    url: BLOCKED_SOURCES[1], min: 5, enabled: true },
];

function cleanerFor(src) {
  if (src.format === "cidr") return cleanCidr;
  return src.list === "direct" ? cleanDomains : (text) => cleanBlocked(text).sort();
}

const errorText = (err) => String((err && err.message) || err);

/** Скачать и почистить один источник. Бросает ошибку, если ответ негоден. */
async function pullSource(src, { cacheTtl, timeout }) {
  const answer = await fetch(src.url, {
    cf: { cacheTtl, cacheEverything: true },
    headers: { "user-agent": "vpn-subscriptions/1.0" },
    signal: AbortSignal.timeout(timeout),
  });
  if (!answer.ok) throw new Error(`источник ответил HTTP ${answer.status}`);
  const items = cleanerFor(src)(await answer.text());
  if (items.length < (src.min || 1)) {
    throw new Error(`список подозрительно короткий: ${items.length} строк при минимуме ${src.min || 1}`);
  }
  return items;
}

/** Из всех источников — то, что уходит в конфиг. */
function compile(sources, itemsById) {
  const pick = (list, format) => {
    const out = new Set();
    for (const s of sources) {
      if (s.enabled !== false && s.list === list && s.format === format) {
        for (const v of itemsById[s.id] || []) out.add(v);
      }
    }
    return [...out].sort();
  };
  let domains = pick("direct", "domains");
  // Ни одного российского домена — значит, все источники молчат с самого
  // начала. Тогда запасной список: деградация честная, VPN не ломается.
  const fallback = domains.length === 0;
  if (fallback) domains = FALLBACK_DOMAINS.slice();
  return {
    domains,
    cidr: pick("direct", "cidr"),
    blocked: blockedInRu(pick("proxy", "domains"), domains),
    blocked_cidr: pick("proxy", "cidr"),
    fallback,
  };
}

async function sourceList(env) {
  const stored = env.LISTS ? await env.LISTS.get("sources", { type: "json" }) : null;
  return Array.isArray(stored) && stored.length ? stored : DEFAULT_SOURCES;
}

const useStore = (env) => Boolean(env.LISTS) && env.LISTS_MODE !== "builtin";

/** Прежний путь, без хранилища: всё качается на запрос, кэш Cloudflare — сутки. */
async function liveLists(env) {
  const sources = await sourceList(env);
  const itemsById = {};
  const status = await Promise.all(sources.map(async (s) => {
    const base = { id: s.id, title: s.title, url: s.url, list: s.list, format: s.format, enabled: s.enabled !== false };
    if (s.enabled === false) return { ...base, state: "off", count: 0 };
    try {
      itemsById[s.id] = await pullSource(s, { cacheTtl: 86400, timeout: 5000 });
      return { ...base, state: "live", count: itemsById[s.id].length };
    } catch (err) {
      return { ...base, state: "fallback", count: 0, error: errorText(err) };
    }
  }));
  return { ...compile(sources, itemsById), mode: "live", sources: status };
}

/** Синхронизация: скачать источники (все или выбранные), принять годное,
 *  собрать итог и сохранить. Возвращает, что изменилось по каждому. */
async function syncLists(env, ids, trigger) {
  const sources = await sourceList(env);
  const now = Math.floor(Date.now() / 1000);
  const chosen = sources.filter((s) => s.enabled !== false && (!ids || ids.includes(s.id)));
  const results = await Promise.all(chosen.map(async (s) => {
    const prev = (await env.LISTS.get("src:" + s.id, { type: "json" })) || null;
    const record = { ...(prev || {}), tried_at: now };
    try {
      const items = await pullSource(s, { cacheTtl: 300, timeout: 15000 });
      const was = prev && prev.items ? prev.items : [];
      if (was.length && items.length < was.length * MAX_SHRINK) {
        throw new Error(`список сократился с ${was.length} до ${items.length} строк — похоже на сбой источника`);
      }
      const old = new Set(was), fresh = new Set(items);
      Object.assign(record, {
        items, count: items.length, state: "live", error: "", ok_at: now,
        added: items.filter((v) => !old.has(v)).length,
        removed: was.filter((v) => !fresh.has(v)).length,
      });
    } catch (err) {
      // Последняя хорошая версия остаётся как была.
      Object.assign(record, { state: prev && prev.items ? "kept" : "failed", error: errorText(err),
                              added: 0, removed: 0 });
    }
    await env.LISTS.put("src:" + s.id, JSON.stringify(record));
    return { id: s.id, title: s.title, state: record.state, count: record.count || 0,
             added: record.added, removed: record.removed, error: record.error };
  }));
  const itemsById = {};
  for (const s of sources) {
    const rec = await env.LISTS.get("src:" + s.id, { type: "json" });
    if (rec && rec.items) itemsById[s.id] = rec.items;
  }
  const compiled = { ...compile(sources, itemsById), at: now };
  await env.LISTS.put("compiled", JSON.stringify(compiled));
  const run = { at: now, trigger, results };
  await env.LISTS.put("sync:last", JSON.stringify(run));
  return run;
}

/** Состояние источников без самих списков — для /health и админки. */
async function sourceStatus(env) {
  const sources = await sourceList(env);
  return Promise.all(sources.map(async (s) => {
    const rec = (await env.LISTS.get("src:" + s.id, { type: "json" })) || {};
    return { id: s.id, title: s.title, url: s.url, list: s.list, format: s.format, enabled: s.enabled !== false,
             state: s.enabled === false ? "off" : (rec.state || "never"), count: rec.count || 0,
             error: rec.error || "", ok_at: rec.ok_at || 0, tried_at: rec.tried_at || 0,
             added: rec.added || 0, removed: rec.removed || 0 };
  }));
}

/** Списки для подписки: из хранилища, а пока его не наполнили — по-старому. */
async function ruLists(env) {
  if (useStore(env)) {
    const compiled = await env.LISTS.get("compiled", { type: "json", cacheTtl: 60 });
    if (compiled && compiled.domains) return { ...compiled, mode: "kv" };
  }
  return liveLists(env);
}

/** /health: годится ли то, что раздаётся. Старые поля (domains, cidr,
 *  blocked_ru) читают vpnctl status и сторож — их форма не меняется. */
async function health(env) {
  const ru = await ruLists(env);
  const sources = ru.mode === "kv" ? await sourceStatus(env) : ru.sources;
  const stale = (s) => ru.mode === "kv" && s.ok_at && Date.now() / 1000 - s.ok_at > 2 * 86400;
  const bad = sources.filter((s) => s.enabled && (s.state !== "live" || stale(s)));
  return {
    ok: bad.length === 0 && !ru.fallback,
    mode: ru.mode,
    synced_at: ru.at || 0,
    schedule: SYNC_CRON,
    blocked_ru: ru.blocked.length,
    domains: { count: ru.domains.length, source: ru.fallback ? "fallback" : "live" },
    cidr: { count: ru.cidr.length },
    sources,
    problems: bad.map((s) => ({ id: s.id, title: s.title, state: s.state,
                                error: s.error || (stale(s) ? "не обновлялся больше двух суток" : "") })),
  };
}

// --- Админка ----------------------------------------------------------------
//
// Админка живёт на medbot, а запросы сюда подписывает помощник на VPN-сервере
// (panel/lists-admin.py): общий ключ ADMIN_KEY есть только у него и у воркера,
// на medbot его нет. Подпись — HMAC-SHA256 от времени, метода, пути и хеша
// тела; время не старше 5 минут. Без ключа раздела /admin просто нет.

const enc = (s) => new TextEncoder().encode(s);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function adminAllowed(request, env, body) {
  if (!env.ADMIN_KEY) return false;
  const time = request.headers.get("x-admin-time") || "";
  const sign = request.headers.get("x-admin-sign") || "";
  if (!/^\d{10}$/.test(time) || Math.abs(Date.now() / 1000 - Number(time)) > 300) return false;
  const url = new URL(request.url);
  const message = `${time}\n${request.method}\n${url.pathname}\n${hex(await crypto.subtle.digest("SHA-256", enc(body)))}`;
  const key = await crypto.subtle.importKey("raw", enc(env.ADMIN_KEY), { name: "HMAC", hash: "SHA-256" },
                                            false, ["sign"]);
  const want = hex(await crypto.subtle.sign("HMAC", key, enc(message)));
  if (want.length !== sign.length) return false;
  let diff = 0;
  for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ sign.charCodeAt(i);
  return diff === 0;
}

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
});

async function admin(request, env, path) {
  const body = request.method === "POST" ? await request.text() : "";
  if (!(await adminAllowed(request, env, body))) return new Response("not found\n", { status: 404 });
  if (!env.LISTS) return json({ error: "у воркера нет хранилища LISTS" }, 503);

  if (request.method === "GET" && path === "state") {
    return json({
      mode: useStore(env) ? "kv" : "builtin",
      schedule: { cron: SYNC_CRON, text: SYNC_EVERY },
      sources: await sourceStatus(env),
      compiled: await (async () => {
        const c = await env.LISTS.get("compiled", { type: "json" });
        return c ? { at: c.at, domains: c.domains.length, cidr: c.cidr.length, blocked: c.blocked.length,
                     blocked_cidr: (c.blocked_cidr || []).length, fallback: c.fallback } : null;
      })(),
      last_sync: await env.LISTS.get("sync:last", { type: "json" }),
      apps: BYPASS_APPS_LIST,
      builtin: { ru_tlds: RU_TLDS, fallback_domains: FALLBACK_DOMAINS.length, ip_check: IP_CHECK_DOMAINS },
    });
  }
  if (request.method === "GET" && path === "entries") {
    const sources = await sourceList(env);
    const items = {};
    for (const s of sources) {
      const rec = await env.LISTS.get("src:" + s.id, { type: "json" });
      items[s.id] = rec && rec.items ? rec.items : [];
    }
    const compiled = (await env.LISTS.get("compiled", { type: "json" })) || {};
    return json({ sources: sources.map(({ id, title, list, format }) => ({ id, title, list, format })),
                  items, blocked_effective: compiled.blocked || [], domains_effective: compiled.domains || [],
                  builtin: { ru_tlds: RU_TLDS, fallback_domains: FALLBACK_DOMAINS, ip_check: IP_CHECK_DOMAINS },
                  apps: BYPASS_APPS_LIST });
  }
  if (request.method === "POST" && path === "sync") {
    let ids = null;
    try {
      const asked = JSON.parse(body || "{}").ids;
      if (Array.isArray(asked) && asked.length) ids = asked.map(String);
    } catch (err) {
      return json({ error: "тело — JSON вида {\"ids\": [...]}" }, 400);
    }
    return json(await syncLists(env, ids, "admin"));
  }
  return json({ error: "нет такого действия" }, 404);
}

/** Исходящие: только Hysteria2 по UDP.
 *
 *  У мобильных операторов в России душат длинные TCP-соединения к иностранным
 *  адресам, а РКН блокировал TCP к адресу сервера целиком, пока UDP проходил.
 *  Hysteria2 с обфускацией salamander выглядит как бесформенный UDP и идёт на
 *  полной скорости. VLESS по TCP 443 был запасным каналом — выключен 23.11.2026
 *  решением владельца: открытый TCP-порт и был тем, за что резали адрес.
 *  Где UDP не проходит совсем — AmneziaWG 3.1 отдельным профилем.
 */
function proxies(uuid, env) {
  if (!env.VPN_HY2_PORT || !env.VPN_HY2_OBFS) {
    throw new Error("не заданы VPN_HY2_PORT/VPN_HY2_OBFS — без Hysteria2 подписке нечего отдать");
  }
  const hy2 = {
    type: "hysteria2",
    tag: "proxy",
    server: env.VPN_HOST,
    server_port: Number(env.VPN_HY2_PORT),
    password: uuid,
    obfs: { type: "salamander", password: env.VPN_HY2_OBFS },
    tls: { enabled: true, server_name: env.VPN_HOST },
  };
  // Объявленная полоса включает на сервере Brutal: он держит скорость, не
  // отступая при потерях. Выключено по умолчанию — цифра одна на все сети,
  // а у телефона их две, и правильного значения для обеих не существует.
  // Перескок портов: клиент шлёт по всему диапазону, сервер сводит их на один.
  if (env.VPN_HY2_PORTS) {
    hy2.server_ports = [env.VPN_HY2_PORTS];
  }
  if (env.VPN_HY2_UP && env.VPN_HY2_DOWN) {
    hy2.up_mbps = Number(env.VPN_HY2_UP);
    hy2.down_mbps = Number(env.VPN_HY2_DOWN);
  }
  return [hy2, { type: "direct", tag: "direct" }];
}

function singboxConfig(uuid, env, ru) {
  // domain ловит само имя, domain_suffix — поддомены. Поля внутри одного
  // правила объединяются по «или», поэтому всё помещается в одно правило.
  const ruDomain = ru.domains;
  const ruSuffix = RU_TLDS.concat(ru.domains.map((d) => "." + d));
  // Российское, но заблокированное в России: эти правила стоят раньше
  // «российского напрямую» и отправляют такие сайты через VPN. Пустой список —
  // пустые правила sing-box считает ошибкой, поэтому тогда их нет вовсе.
  const blocked = ru.blocked || [];
  const blockedMatch = { domain: blocked, domain_suffix: blocked.map((d) => "." + d) };
  const blockedDns = blocked.length ? [
    // Имя — через fake-IP, как всё заграничное: настоящий адрес найдёт сервер.
    // Российский DNS для таких сайтов часто отдаёт заглушку провайдера.
    { ...blockedMatch, query_type: ["A", "AAAA"], action: "route", server: "dns-fake" },
    { ...blockedMatch, action: "route", server: "dns-proxy" },
  ] : [];
  // Отдельные IP-сети «через VPN» — только в маршрутах: в DNS-правилах ip_cidr
  // значит другое (адрес в ответе), там им делать нечего.
  const blockedCidr = ru.blocked_cidr || [];
  const blockedRoute = blocked.length || blockedCidr.length ? [{
    ...(blocked.length ? blockedMatch : {}), ...(blockedCidr.length ? { ip_cidr: blockedCidr } : {}),
    action: "route", outbound: "proxy",
  }] : [];
  // Сервисы «какой у меня адрес» — напрямую, и имя резолвим по-настоящему.
  const ipCheck = { domain: IP_CHECK_DOMAINS, domain_suffix: IP_CHECK_DOMAINS.map((d) => "." + d) };

  return {
    log: { level: "warn" },

    dns: {
      // Русские домены резолвим напрямую у российского резолвера: иначе получим
      // ответы для европейской локации и медленный доступ к местным сервисам.
      servers: [
        { type: "udp", tag: "dns-proxy", server: "1.1.1.1", detour: "proxy" },
        // Fake-IP: на запрос имени телефон получает ответ мгновенно, из
        // служебного диапазона, и сразу открывает соединение. Настоящее имя
        // достаётся из самого соединения и по нему принимается решение. Иначе
        // перед каждым новым хостом уходит лишний обход до сервера и обратно —
        // на мобильной сети это те самые 90 мс паузы перед картинкой.
        { type: "fakeip", tag: "dns-fake", inet4_range: "198.18.0.0/15", inet6_range: "fc00::/18" },
        // Без detour. В новом формате DNS-сервер набирает соединение сам, как
        // outbound, и detour на пустой direct ядро считает бессмыслицей —
        // отказывается стартовать: «start dns/udp[dns-direct]». Поведение по
        // умолчанию и так прямое, поле было лишним.
        { type: "udp", tag: "dns-direct", server: "77.88.8.8" },
      ],
      rules: [
        // Российские приложения, если всё-таки оказались в туннеле (см.
        // правило package_name в route), получают настоящие адреса, а не
        // fake-IP: их трафик пойдёт напрямую, и выдуманный адрес там не нужен.
        { package_name: BYPASS_APPS, action: "route", server: "dns-direct" },
        ...blockedDns,
        { ...ipCheck, action: "route", server: "dns-direct" },
        // Российское резолвим по-настоящему: его адреса нужны правилу по IP.
        { domain: ruDomain, domain_suffix: ruSuffix, action: "route", server: "dns-direct" },
        { query_type: ["A", "AAAA"], action: "route", server: "dns-fake" },
      ],
      final: "dns-proxy",
      strategy: "ipv4_only",
    },

    inbounds: [
      {
        type: "tun",
        tag: "tun-in",
        address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        // MTU интерфейса tun — это размер пакета между приложением и самим
        // sing-box на телефоне, а не размер пакета в сети. TCP sing-box
        // завершает у себя и к серверу открывает обычное соединение, которое
        // само узнаёт MTU пути. UDP Hysteria2 режет на датаграммы сама, VLESS
        // везёт внутри TCP. Поэтому опасение «пакет не влезет в туннель
        // роутера» к tun не относится, а маленький MTU только множит пакеты:
        // при 1280 телефон на тех же 50 Мбит/с перекладывает их в семь раз
        // больше, чем при 9000, и упирается в процессор. 9000 — значение
        // по умолчанию в самом sing-box.
        mtu: 9000,
        auto_route: true,
        strict_route: true,
        // Банки, Госуслуги, маркетплейсы и операторы — мимо VPN целиком
        // (только Android). Такие приложения ходят к серверам по IP, проверяют
        // страну адреса и замечают VPN по самому интерфейсу; список доменов
        // им не помогает, а исключение помогает всегда. Человеку ничего не
        // нужно настраивать руками. Отсутствующие на телефоне пакеты sing-box
        // просто пропускает.
        exclude_package: BYPASS_APPS,
      },
    ],

    outbounds: proxies(uuid, env),

    route: {
      rules: [
        { action: "sniff" },
        { protocol: "dns", action: "hijack-dns" },
        // Второй рубеж для российских приложений. Первый — exclude_package:
        // приложение вообще не попадает в туннель. Но если человек включил в
        // sing-box «Прокси для отдельных приложений», телефон берёт список
        // оттуда, а не из профиля, и приложение оказывается внутри. Тогда это
        // правило всё равно выпускает его напрямую — адрес сервера оно не
        // увидит. Стоит до отказа QUIC: напрямую QUIC никому не мешает.
        // На iPhone приложений не различить — правило там просто не срабатывает.
        { package_name: BYPASS_APPS, action: "route", outbound: "direct" },
        // QUIC в отказ. YouTube и Google ходят по HTTP/3 поверх UDP, и внутри
        // туннеля это ведёт себя заметно хуже, чем обычный HTTPS: своя
        // подстройка под потери поверх чужой, свой подбор размера пакета
        // поверх чужого. Получив отказ, приложение само переходит на TCP —
        // ровно то, с чем прокси справляется хорошо.
        //
        // no_drop обязателен. Без него sing-box после 50 отказов за 30 секунд
        // перестаёт отвечать и молча роняет пакеты, а YouTube и Instagram
        // набирают полсотни попыток QUIC за пару секунд. Дальше каждое новое
        // соединение ждёт таймаута, прежде чем уйти на TCP: превью грузятся
        // рывками, ролики переключаются с паузой. С Amnezia такого нет — там
        // QUIC просто идёт. С no_drop отказ всегда мгновенный (ICMP), и
        // приложение переходит на TCP сразу.
        { protocol: "quic", action: "reject", no_drop: true },
        // Локальная сеть — мимо туннеля, иначе отвалится доступ к роутеру и принтеру.
        { ip_is_private: true, action: "route", outbound: "direct" },
        // Заблокированное в России — через VPN, даже если оно в .ru.
        ...blockedRoute,
        // «Какой у меня адрес» — напрямую: такой сервис не должен увидеть адрес сервера.
        { ...ipCheck, action: "route", outbound: "direct" },
        // Банки, Госуслуги и прочее российское — напрямую, без VPN.
        {
          domain: ruDomain,
          domain_suffix: ruSuffix,
          ip_cidr: ru.cidr,
          action: "route",
          outbound: "direct",
        },
      ],
      final: "proxy",
      auto_detect_interface: true,
      // Адрес сервера у нас домен, а не IP, и его надо разрешить ДО туннеля.
      // С sing-box 1.14 это обязательное поле, если DNS-серверов больше одного:
      // без него профиль не запускается вовсе.
      default_domain_resolver: "dns-direct",
    },

    experimental: {
      // store_fakeip: иначе после перезапуска соответствия имя-адрес теряются
      // и первые обращения к уже открытым приложениям срываются.
      cache_file: { enabled: true, store_fakeip: true },
    },
  };
}

// Метка версии кода: её ставит deploy.sh, и по ней он ждёт, пока Cloudflare
// начнёт отдавать новую версию, — только потом сбрасывает кэш зеркала. Иначе
// зеркало успевало закэшировать на час ещё старую подписку.
const versionHeaders = (env) => (env.WORKER_VERSION ? { "x-worker-version": env.WORKER_VERSION } : {});

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter(Boolean);

    if (parts.length === 0) {
      return new Response(instructionPage(url.host), {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", ...versionHeaders(env) },
      });
    }

    // Состояние списков: откуда взялись, когда обновлялись, где ошибка. Его
    // раз в несколько часов проверяет сторож на VPN-сервере (panel/watchdog.py)
    // и сообщает в бот о сбое источника. Ключей здесь нет.
    if (parts.length === 1 && parts[0] === "health") {
      return new Response(JSON.stringify(await health(env), null, 2), {
        headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
                   ...versionHeaders(env) },
      });
    }

    if (parts.length === 2 && parts[0] === "admin") {
      return admin(request, env, parts[1]);
    }

    const [kind, uuid] = parts;
    if (!UUID_RE.test(uuid || "")) {
      return new Response("not found\n", { status: 404 });
    }

    if (kind === "sub") {
      const ru = await ruLists(env);
      const body = JSON.stringify(singboxConfig(uuid.toLowerCase(), env, ru), null, 2);
      return new Response(body, {
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
          // Имя профиля в приложении и интервал обновления подписки.
          "profile-title": "VPN",
          "profile-update-interval": "24",
          "x-lists": `mode=${ru.mode} domains=${ru.domains.length}${ru.fallback ? ":fallback" : ""} ` +
                     `cidr=${ru.cidr.length} blocked_ru=${ru.blocked.length}`,
          ...versionHeaders(env),
        },
      });
    }

    if (kind === "vless") {
      // VLESS выключен 23.11.2026. Старые ссылки получают понятный ответ.
      return new Response("VLESS отключён. Используйте подписку sing-box (Hysteria2) или AmneziaWG.\n", {
        status: 410,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }

    return new Response("not found\n", { status: 404 });
  },

  // Расписание (SYNC_CRON): синхронизация всех источников.
  async scheduled(event, env, ctx) {
    if (env.LISTS) ctx.waitUntil(syncLists(env, null, "cron"));
  },
};

/**
 * Страница для пользователя. Самодостаточная: ни внешних стилей, ни шрифтов,
 * ни скриптов, ни картинок по сети — чтобы открывалась и там, где половина
 * интернета недоступна. Рисунки экранов — inline SVG: это схемы, а не снимки,
 * зато они весят килобайты и читаются в тёмной теме.
 */
function instructionPage(host) {
  return `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Настройка VPN</title>
<style>
  :root{
    --bg:#f6f7f9; --card:#fff; --ink:#15181d; --dim:#5c6370;
    --line:#e3e6ea; --accent:#1d6fe0; --okbg:#eaf6ec; --okink:#1d6b32;
    --soft:#eef2f7; --warn:#fdf3e3; --warnink:#7a5218;
  }
  @media (prefers-color-scheme:dark){
    :root{ --bg:#14171c; --card:#1c2026; --ink:#e8eaed; --dim:#9aa2ae;
           --line:#2b313a; --accent:#6aa9f5; --okbg:#182a1d; --okink:#8fd3a0;
           --soft:#23282f; --warn:#2a2316; --warnink:#e0c38a; }
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);
       font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
       padding:24px 16px 56px}
  main{max-width:620px;margin:0 auto}
  h1{font-size:26px;line-height:1.25;margin:0 0 6px}
  h2{font-size:20px;line-height:1.3;margin:36px 0 4px}
  .lead{color:var(--dim);margin:0 0 24px}
  .sub{color:var(--dim);margin:0 0 16px;font-size:15px}

  /* Что прислали */
  .got{background:var(--card);border:1px solid var(--line);border-radius:14px;
       padding:16px 18px;margin-bottom:10px;display:flex;gap:14px;align-items:flex-start}
  .got .ico{flex:0 0 38px}
  /* Заголовок карточки — только первый <b>, а не любое выделение в тексте:
     иначе каждое жирное слово в абзаце уезжало на отдельную строку. */
  .got div > b:first-child{display:block;margin-bottom:2px}
  .got p{margin:0;color:var(--dim);font-size:15px}

  /* Шаги */
  ol{list-style:none;counter-reset:s;padding:0;margin:0}
  li{counter-increment:s;background:var(--card);border:1px solid var(--line);
     border-radius:14px;padding:18px 18px 18px 60px;margin-bottom:12px;position:relative}
  li::before{content:counter(s);position:absolute;left:18px;top:17px;
     width:28px;height:28px;border-radius:50%;background:var(--accent);color:#fff;
     font-weight:600;font-size:15px;display:flex;align-items:center;justify-content:center}
  li > b{display:block;margin-bottom:4px}
  li p{margin:0;color:var(--dim);font-size:15px}
  li p+p{margin-top:8px}

  figure{margin:14px 0 0;text-align:center}
  figure svg{width:100%;max-width:270px;height:auto;
     border-radius:12px;background:var(--soft)}
  figcaption{color:var(--dim);font-size:13px;margin-top:6px}

  .apps{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
  .apps a{flex:1 1 130px;text-align:center;text-decoration:none;
     background:var(--accent);color:#fff;padding:11px 14px;border-radius:10px;
     font-weight:600;font-size:15px}
  code{background:var(--bg);border:1px solid var(--line);border-radius:6px;
     padding:2px 6px;font-size:14px;word-break:break-all}
  .note{background:var(--okbg);color:var(--okink);border-radius:14px;
     padding:16px 18px;margin-top:16px;font-size:15px}
  .note > b{display:block;margin-bottom:4px}
  .plain{background:transparent;color:var(--dim);border:1px solid var(--line)}
  .warn{background:var(--warn);color:var(--warnink)}
  details{background:var(--card);border:1px solid var(--line);border-radius:14px;
     padding:14px 18px;margin-top:10px}
  details summary{cursor:pointer;font-weight:600}
  details p{color:var(--dim);font-size:15px;margin:10px 0 0}
  footer{color:var(--dim);font-size:13px;margin-top:34px;text-align:center}
</style>
</head>
<body>
<main>
  <h1>Как включить VPN</h1>
  <p class="lead">Три минуты, один раз. Дальше всё работает и обновляется само.</p>

  <div class="note">
    <b>Что вы получите</b>
    YouTube, Instagram, ChatGPT и всё заблокированное открываются быстро.
    Банки, Госуслуги, маркетплейсы и другие российские сервисы работают
    напрямую, как без VPN — выключать его не нужно.
  </div>

  <h2>Что вам прислали</h2>
  <p class="sub">Главное — <b>ссылка</b>. Файл прилагают не всем: он запасной.</p>

  <div class="got">
    <svg class="ico" viewBox="0 0 38 38" aria-hidden="true">
      <rect x="1" y="9" width="36" height="20" rx="10" fill="none"
            stroke="var(--accent)" stroke-width="2"/>
      <path d="M12 19h14" stroke="var(--accent)" stroke-width="2" stroke-linecap="round"/>
      <circle cx="12" cy="19" r="3.2" fill="var(--accent)"/>
      <circle cx="26" cy="19" r="3.2" fill="var(--accent)"/>
    </svg>
    <div>
      <b>Ссылка вида https://…/sub/…</b>
      <p>Это ваш личный ключ. Приложение скачивает по нему настройки и само
         их обновляет: если сервер переедет или что-то улучшат — у вас всё
         продолжит работать без единого действия.</p>
    </div>
  </div>

  <div class="got">
    <svg class="ico" viewBox="0 0 38 38" aria-hidden="true">
      <path d="M9 3h13l8 8v24H9z" fill="none" stroke="var(--dim)" stroke-width="2"/>
      <path d="M22 3v8h8" fill="none" stroke="var(--dim)" stroke-width="2"/>
      <path d="M14 20h10M14 26h10" stroke="var(--dim)" stroke-width="2" stroke-linecap="round"/>
    </svg>
    <div>
      <b>Файл имя.conf — если прислали</b>
      <p>Запасной канал на другой технологии (AmneziaWG) и единственный
         способ для роутера. Нет файла — он вам не нужен.</p>
    </div>
  </div>

  <h2>Способ 1 · Телефон или планшет</h2>
  <p class="sub">Подходит и для Android, и для iPhone. Начните с него.</p>

  <ol>
    <li>
      <b>Установите приложение sing-box</b>
      <p>Оно бесплатное, значок чёрно-белый. На iPhone в App Store оно
         называется <b>sing-box VT</b>.</p>
      <div class="apps">
        <a href="https://play.google.com/store/apps/details?id=io.nekohasekai.sfa">Android</a>
        <a href="https://apps.apple.com/app/sing-box-vt/id6673731168">iPhone и iPad</a>
      </div>
    </li>

    <li>
      <b>Скопируйте свою ссылку</b>
      <p>Задержите палец на ссылке в сообщении и выберите <b>Копировать</b>.
         Открывать её в браузере не нужно.</p>
      <figure>
        <svg viewBox="0 0 270 150" role="img" aria-label="Сообщение со ссылкой и меню копирования">
          <rect x="14" y="16" width="200" height="46" rx="12" fill="var(--card)"
                stroke="var(--line)"/>
          <text x="28" y="36" font-size="11" fill="var(--dim)">Ваш личный VPN</text>
          <text x="28" y="52" font-size="11" fill="var(--accent)">https://…/sub/a1b2…</text>
          <rect x="60" y="74" width="150" height="60" rx="12" fill="var(--card)"
                stroke="var(--accent)" stroke-width="2"/>
          <rect x="68" y="82" width="134" height="24" rx="7" fill="var(--accent)" opacity="0.14"/>
          <text x="80" y="98" font-size="12" font-weight="600" fill="var(--ink)">Копировать</text>
          <text x="80" y="124" font-size="12" fill="var(--dim)">Открыть</text>
        </svg>
        <figcaption>Длинное нажатие на ссылку → Копировать</figcaption>
      </figure>
    </li>

    <li>
      <b>Добавьте профиль</b>
      <p>Откройте sing-box. На главном экране в блоке <b>Профили</b> нажмите
         <b>+</b> и выберите <b>Создать вручную</b>.</p>
      <p>Имя — любое, например <b>VPN</b>. Тип — <b>Удалённый</b>.
         В поле <b>URL</b> вставьте ссылку. Нажмите <b>Создать</b>.</p>
      <figure>
        <svg viewBox="0 0 270 210" role="img" aria-label="Форма нового профиля: имя, тип Удалённый, URL">
          <rect x="35" y="8" width="200" height="194" rx="16" fill="var(--card)"
                stroke="var(--line)"/>
          <text x="52" y="34" font-size="13" font-weight="600" fill="var(--ink)">Новый профиль</text>
          <rect x="52" y="46" width="166" height="28" rx="8" fill="var(--soft)"/>
          <text x="62" y="64" font-size="11" fill="var(--dim)">Имя: VPN</text>
          <rect x="52" y="82" width="80" height="26" rx="8" fill="var(--soft)"/>
          <text x="62" y="99" font-size="11" fill="var(--dim)">Локальный</text>
          <rect x="138" y="82" width="80" height="26" rx="8" fill="var(--accent)"/>
          <text x="148" y="99" font-size="11" font-weight="600" fill="#fff">Удалённый</text>
          <rect x="52" y="116" width="166" height="28" rx="8" fill="var(--bg)"
                stroke="var(--accent)" stroke-width="1.5"/>
          <text x="62" y="134" font-size="11" fill="var(--accent)">URL: https://…/sub/a1b2…</text>
          <rect x="138" y="160" width="80" height="28" rx="9" fill="var(--accent)"/>
          <text x="178" y="178" font-size="11" font-weight="600" text-anchor="middle"
                fill="#fff">Создать</text>
        </svg>
        <figcaption>Тип «Удалённый», ссылка — в поле URL</figcaption>
      </figure>
    </li>

    <li>
      <b>Включите</b>
      <p>Вернитесь на главный экран и нажмите круглую кнопку запуска внизу
         справа. Телефон один раз спросит разрешение на VPN — согласитесь.
         Вверху появится значок <b>VPN</b> или ключика.</p>
    </li>

    <li>
      <b>Проверьте</b>
      <p>Откройте YouTube. Видео играет — готово. Приложение sing-box можно
         закрыть: VPN останется включённым и после перезагрузки телефона
         включится, когда вы снова нажмёте кнопку.</p>
    </li>
  </ol>

  <h2>Что работает само</h2>
  <div class="got">
    <div>
      <b>Российское — напрямую</b>
      <p>Сайты в зонах .ru и .рф, ВКонтакте, Яндекс, маркетплейсы и
         российские адреса идут мимо VPN. На Android российские приложения —
         банки, Госуслуги, Ozon, Wildberries, Авито, MAX, ВКонтакте, Яндекс,
         операторы связи и другие — вообще не видят VPN, им ничего не мешает.</p>
    </div>
  </div>
  <div class="got">
    <div>
      <b>Быстрый канал Hysteria2</b>
      <p>Устойчив на мобильном интернете: оператору трудно его распознать и
         задушить. Если в какой-то сети он не подключается совсем, попросите
         запасной профиль AmneziaWG у того, кто дал ссылку.</p>
    </div>
  </div>
  <div class="got">
    <div>
      <b>Настройки обновляются раз в сутки</b>
      <p>Улучшения и новые списки сайтов приходят сами. Обновить сразу:
         в блоке <b>Профили</b> нажмите на стрелочку обновления у профиля.</p>
    </div>
  </div>

  <div class="note warn">
    <b>Одна ссылка — одно устройство</b>
    Ссылка привязывается к первому телефону, на который её поставили.
    Если ею одновременно пользуются на двух устройствах, сервер это видит и
    отключает то, что подключилось позже, на 30 минут. Смена Wi-Fi на
    мобильный интернет за второе устройство не считается.
    Нужно ещё одно устройство — попросите отдельную ссылку, это бесплатно.
  </div>

  <h2>Способ 2 · Файл AmneziaWG</h2>
  <p class="sub">Только если файл прислали: для роутера или если первый способ
     не заработал.</p>

  <ol>
    <li>
      <b>Установите приложение AmneziaWG</b>
      <p>Именно <b>AmneziaWG</b>, а не <b>Amnezia VPN</b> — это разные приложения.</p>
      <div class="apps">
        <a href="https://play.google.com/store/apps/details?id=org.amnezia.awg">Android</a>
        <a href="https://apps.apple.com/app/amneziawg/id6478942365">iPhone и iPad</a>
      </div>
    </li>
    <li>
      <b>Откройте файл в приложении</b>
      <p>Нажмите на файл в сообщении → <b>Открыть в AmneziaWG</b>. Если
         такого пункта нет: сохраните файл, в AmneziaWG нажмите <b>+</b> →
         <b>Импорт из файла</b>.</p>
    </li>
    <li>
      <b>Включите переключатель</b>
      <p>Сдвиньте переключатель у появившегося подключения и разрешите VPN.</p>
    </li>
  </ol>

  <div class="note plain">
    <b>Чем файл хуже ссылки</b>
    Он не обновляется сам: если сервер переедет, файл придётся попросить
    заново. И через него идёт весь трафик, включая российский.
  </div>

  <h2>Если что-то не так</h2>

  <details>
    <summary>VPN включён, но сайты не открываются или всё медленно</summary>
    <p>Выключите и включите VPN, затем обновите профиль стрелочкой. Попробуйте
       другую сеть (Wi-Fi вместо мобильного или наоборот): некоторые сети не
       пропускают Hysteria2 — тогда поможет запасной профиль AmneziaWG. Если и это не помогло, напишите тому, кто дал ссылку.</p>
  </details>

  <details>
    <summary>Работало, а потом отключилось и полчаса не подключается</summary>
    <p>Скорее всего, вашей ссылкой пользуется кто-то ещё — на другом
       устройстве. Сервер отключает лишнее на 30 минут. Если вы никому
       ссылку не давали, напишите тому, кто её выдал: её заменят.</p>
  </details>

  <details>
    <summary>Ссылка не добавляется, профиль не скачивается</summary>
    <p>Проверьте, что скопировали ссылку целиком. Попробуйте через Wi-Fi:
       профиль скачается один раз и дальше будет работать в любой сети.</p>
    <p>Ошибка про <b>другое устройство</b> означает, что ссылку уже
       поставили на другой телефон. Сменили телефон — попросите снять
       привязку, и та же ссылка встанет на новый.</p>
  </details>

  <details>
    <summary>Банк или Госуслуги капризничают</summary>
    <p>На Android банки, госсервисы, маркетплейсы и другие российские
       приложения уже идут мимо VPN. Если капризничает приложение не из
       списка — напишите его название тому, кто дал ссылку: его добавят для
       всех, и настройки обновятся сами.</p>
    <p>Если раньше вы включали в sing-box <b>Параметры → Перезапись профиля →
       Прокси для отдельных приложений</b> — выключите: с ней телефон берёт
       список приложений оттуда, а не из наших настроек.
       На iPhone такой настройки нет — выключите VPN на минуту.</p>
  </details>

  <details>
    <summary>sing-box не запускается или пишет ошибку</summary>
    <p>Обновите приложение в магазине — старые версии не понимают новые
       настройки. Не помогло — поставьте <b>Hiddify</b>: оно понимает ту же
       ссылку (+ → <b>Добавить из буфера обмена</b>). Текст ошибки пришлите
       тому, кто дал ссылку.</p>
  </details>

  <div class="note warn">
    <b>Ссылка — это ключ</b>
    Не публикуйте и не пересылайте её. Если ею воспользуется кто-то ещё,
    VPN начнёт отключаться у вас обоих.
  </div>

  <footer>Личный VPN · настройки обновляются автоматически</footer>
</main>
</body>
</html>`;
}
