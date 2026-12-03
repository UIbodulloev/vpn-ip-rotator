"""Дизайн-система админки: стили, иконки, компоненты, графики.

Никаких внешних файлов, шрифтов и скриптов: всё рисуется на сервере, графики —
встроенный SVG. Страница открывается и там, где половина интернета недоступна,
и не зависит ни от одного CDN. Тема — светлая или тёмная по настройке системы.
"""
from __future__ import annotations

import html
import re
import time
from typing import Any, Iterable

MSK = 3 * 3600


# --- Форматирование -----------------------------------------------------------

def esc(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def size(n: float) -> str:
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if n < 1024 or unit == "ТБ":
            return f"{n:.0f} {unit}" if unit in ("Б", "КБ") else f"{n:.1f} {unit}".replace(".", ",")
        n /= 1024
    return f"{n:.1f} ТБ"


def clock(ts: float) -> str:
    return time.strftime("%H:%M", time.gmtime(ts + MSK))


def when(ts: float | None) -> str:
    return time.strftime("%d.%m.%Y %H:%M", time.gmtime(ts + MSK)) if ts else "—"


def day(ts: float) -> str:
    return time.strftime("%d.%m", time.gmtime(ts + MSK))


def span(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    seconds = int(max(seconds, 0))
    d, h, m = seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60
    if d:
        return f"{d} д {h} ч"
    if h:
        return f"{h} ч {m} мин"
    return f"{m} мин"


def ago(ts: float | None, now: float) -> str:
    if not ts:
        return "никогда"
    return "только что" if now - ts < 90 else span(now - ts) + " назад"


def change(cur: float, prev: float) -> str:
    """Изменение к прошлому периоду: «▲ 12%» зелёным, «▼» приглушённо."""
    if not prev:
        return '<span class="delta">новое</span>' if cur else ""
    pct = (cur - prev) / prev * 100
    arrow, cls = ("▲", "up") if pct >= 0 else ("▼", "down")
    return f'<span class="delta {cls}">{arrow} {abs(pct):.0f}%</span>'


# --- Иконки (контурные, 24×24) ------------------------------------------------

_ICONS = {
    "overview": '<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z"/>',
    "people": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/>'
              '<path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
    "globe": '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/>',
    "server": '<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/>'
              '<path d="M6 7h.01M6 17h.01"/>',
    "pulse": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "jobs": '<path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4'
            'M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83"/>',
    "route": '<path d="M16 3h5v5M4 20L21 3M21 16v5h-5M15 15l6 6M4 4l5 5"/>',
    "grip": '<circle cx="9" cy="6" r="1.4"/><circle cx="15" cy="6" r="1.4"/><circle cx="9" cy="12" r="1.4"/>'
            '<circle cx="15" cy="12" r="1.4"/><circle cx="9" cy="18" r="1.4"/><circle cx="15" cy="18" r="1.4"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "out": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    "back": '<path d="M15 18l-6-6 6-6"/>',
    "send": '<path d="M22 2L11 13M22 2l-7 20-4-9-9-4z"/>',
    "trash": '<path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/>',
    "download": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
    "refresh": '<path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>',
    "power": '<path d="M18.36 6.64a9 9 0 1 1-12.73 0M12 2v10"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "unlock": '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
    "alert": '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>'
             '<path d="M12 9v4M12 17h.01"/>',
    "check": '<path d="M20 6L9 17l-5-5"/>',
    "pause": '<path d="M6 4h4v16H6zM14 4h4v16h-4z"/>',
    "play": '<path d="M5 3l14 9-14 9z"/>',
    "disk": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>',
    "copy": '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
}


def icon(name: str, cls: str = "i") -> str:
    return (f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{_ICONS[name]}</svg>')


# --- Стили --------------------------------------------------------------------

CSS = """
:root{
 --bg:#f6f7f9;--surface:#fff;--surface-2:#f1f3f6;--ink:#0f1720;--ink-2:#4b5563;--ink-3:#8a94a3;
 --line:#e6e9ee;--accent:#4f5bd5;--accent-ink:#fff;--accent-soft:#eef0fd;
 --ok:#15803d;--ok-soft:#e8f6ee;--warn:#b45309;--warn-soft:#fdf3e4;--bad:#c53030;--bad-soft:#fdecec;
 --p-vless:#257de0;--p-hy2:#00b894;--p-awg:#f47230;--viz-grid:#eceef2;--viz-axis:#c9ced6;
 --shadow:0 1px 2px rgba(16,24,40,.04),0 1px 3px rgba(16,24,40,.06);
 --r:14px;--side:232px;
}
@media (prefers-color-scheme:dark){:root{
 --bg:#0d0f13;--surface:#15181e;--surface-2:#1c2028;--ink:#e8ebf0;--ink-2:#b4bcc8;--ink-3:#7d8796;
 --line:#262b34;--accent:#8b93f5;--accent-ink:#0d0f13;--accent-soft:#1f2340;
 --ok:#4ade80;--ok-soft:#13281c;--warn:#fbbf24;--warn-soft:#2b2312;--bad:#f87171;--bad-soft:#2d1717;
 --p-vless:#338ced;--p-hy2:#00a888;--p-awg:#e76624;--viz-grid:#232831;--viz-axis:#3a414d;
 --shadow:none;}}
*{box-sizing:border-box}
[hidden]{display:none!important}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",
 Inter,Roboto,"Helvetica Neue",sans-serif;-webkit-font-smoothing:antialiased}
a{color:inherit;text-decoration:none}
.num{font-variant-numeric:tabular-nums}
.i{width:18px;height:18px;flex:none}

/* Каркас */
.side{position:fixed;inset:0 auto 0 0;width:var(--side);background:var(--surface);border-right:1px solid var(--line);
 display:flex;flex-direction:column;padding:20px 14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;font-size:16px;padding:4px 10px 22px}
.mark{width:28px;height:28px;border-radius:8px;background:linear-gradient(135deg,var(--accent),#22c1a3);
 display:grid;place-items:center;color:#fff}
.mark .i{width:16px;height:16px}
.nav a{display:flex;align-items:center;gap:12px;padding:9px 10px;border-radius:10px;color:var(--ink-2);
 font-weight:500;margin-bottom:2px}
.nav a:hover{background:var(--surface-2);color:var(--ink)}
.nav a.on{background:var(--accent-soft);color:var(--accent)}
.side .foot{margin-top:auto}
.side .foot form button{width:100%;justify-content:flex-start;color:var(--ink-3)}
.main{margin-left:var(--side);min-height:100vh}
.wrap{max-width:1180px;margin:0 auto;padding:28px 32px 64px}
.top{display:none}
.tabs{display:none}

/* Заголовок страницы */
.head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:22px;flex-wrap:wrap}
.head h1{font-size:24px;line-height:1.2;margin:0;font-weight:650;letter-spacing:-.01em}
.head p{margin:4px 0 0;color:var(--ink-3);font-size:14px}
.crumb{display:inline-flex;align-items:center;gap:4px;color:var(--ink-3);font-size:14px;margin-bottom:6px}
.crumb:hover{color:var(--ink)}
.actions{display:flex;gap:8px;flex-wrap:wrap}

/* Кнопки */
.btn{display:inline-flex;align-items:center;gap:8px;font:inherit;font-weight:550;font-size:14px;cursor:pointer;
 border-radius:10px;border:1px solid var(--line);background:var(--surface);color:var(--ink);padding:8px 14px;
 box-shadow:var(--shadow);white-space:nowrap}
.btn:hover{background:var(--surface-2)}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
.btn.primary:hover{filter:brightness(1.07)}
.btn.danger{color:var(--bad)}
.btn.danger.solid{background:var(--bad);border-color:var(--bad);color:#fff}
.btn.ghost{border-color:transparent;box-shadow:none;background:transparent}
.btn.sm{padding:5px 10px;font-size:13px;border-radius:8px}
.btn[disabled]{opacity:.5;cursor:not-allowed}
form.inline{display:inline}

/* Карточки и сетки */
.grid{display:grid;gap:14px}
.g4{grid-template-columns:repeat(4,minmax(0,1fr))}.g3{grid-template-columns:repeat(3,minmax(0,1fr))}
.g2{grid-template-columns:repeat(2,minmax(0,1fr))}.g21{grid-template-columns:2fr 1fr}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);padding:18px;box-shadow:var(--shadow);
 min-width:0}
.card h2{font-size:15px;font-weight:600;margin:0 0 4px}
.card .sub{color:var(--ink-3);font-size:13px;margin:0 0 14px}
.card-head{display:flex;justify-content:space-between;align-items:flex-start;gap:8px 12px;flex-wrap:wrap;margin-bottom:4px}
.sec{margin-top:26px}
.sec>h2{font-size:16px;font-weight:600;margin:0 0 12px;display:flex;align-items:center;gap:8px}
.sec>h2 .count{color:var(--ink-3);font-weight:500}

/* Показатели */
.kpi .label{color:var(--ink-3);font-size:13px;display:flex;align-items:center;gap:6px}
.kpi .value{font-size:26px;font-weight:650;letter-spacing:-.02em;margin:6px 0 2px;font-variant-numeric:tabular-nums}
.kpi .meta{color:var(--ink-3);font-size:13px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.delta{font-size:12px;font-weight:600;padding:1px 6px;border-radius:99px;background:var(--surface-2);color:var(--ink-2)}
.delta.up{color:var(--ok);background:var(--ok-soft)}.delta.down{color:var(--ink-2)}

/* Метки и статусы */
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;background:var(--ink-3);flex:none}
.dot.on{background:var(--ok);box-shadow:0 0 0 3px var(--ok-soft)}.dot.bad{background:var(--bad)}.dot.warn{background:var(--warn)}
.badge{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:550;padding:2px 8px;border-radius:99px;
 background:var(--surface-2);color:var(--ink-2);white-space:nowrap}
.badge.vless::before,.badge.hy2::before,.badge.awg::before{content:"";width:7px;height:7px;border-radius:50%;flex:none}
.badge.vless::before{background:var(--p-vless)}.badge.hy2::before{background:var(--p-hy2)}
.badge.awg::before{background:var(--p-awg)}
.badge.ok{color:var(--ok);background:var(--ok-soft)}.badge.bad{color:var(--bad);background:var(--bad-soft)}
.badge.warn{color:var(--warn);background:var(--warn-soft)}
.muted{color:var(--ink-3)}.small{font-size:13px}

/* Списки (вместо таблиц — одинаково хорошо на телефоне и ноутбуке) */
.list{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);overflow:hidden}
.row{display:grid;grid-template-columns:minmax(0,2.2fr) minmax(0,1.3fr) minmax(0,1fr) minmax(0,1fr) 20px;gap:14px;
 align-items:center;padding:13px 18px;border-bottom:1px solid var(--line)}
.row:last-child{border-bottom:0}
a.row:hover{background:var(--surface-2)}
.row.headrow{color:var(--ink-3);font-size:12px;font-weight:550;text-transform:uppercase;letter-spacing:.04em;padding:10px 18px}
.who{display:flex;align-items:center;gap:12px;min-width:0}
.ava{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;font-weight:650;font-size:14px;flex:none;
 background:var(--surface-2);color:var(--ink-2)}
.who b{display:block;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.who span{color:var(--ink-3);font-size:13px}
.r{text-align:right}
.inl{display:inline-flex;align-items:center;gap:6px}
.m-only{display:none}.who .m-only .dot{width:7px;height:7px;box-shadow:none;margin-right:2px;vertical-align:1px}
.chev{color:var(--ink-3)}
.meter{height:6px;border-radius:99px;background:var(--surface-2);overflow:hidden;margin-top:6px}
.meter i{display:block;height:100%;border-radius:99px;background:var(--accent)}
.kv{display:grid;grid-template-columns:auto 1fr;gap:8px 18px;font-size:14px}
.kv dt{color:var(--ink-3)}.kv dd{margin:0;text-align:right;font-variant-numeric:tabular-nums;min-width:0;overflow-wrap:anywhere}

.row.r4{grid-template-columns:minmax(0,2fr) minmax(0,1fr) minmax(0,1.3fr) minmax(0,1.2fr)}
.row.r2{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}
.who .mono{display:block}
.pager{display:flex;gap:10px;align-items:center;justify-content:center;margin-top:12px}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:12px}
.filters .search{flex:1}
.filters select{font:inherit;padding:8px 10px;border-radius:10px;border:1px solid var(--line);
 background:var(--surface);color:var(--ink);max-width:100%}

/* Фильтры */
.seg{display:inline-flex;background:var(--surface-2);border-radius:10px;padding:3px;gap:2px;max-width:100%;
 overflow-x:auto;scrollbar-width:none}
.seg a{padding:5px 12px;border-radius:8px;font-size:13px;font-weight:550;color:var(--ink-2);white-space:nowrap}
.seg a.on{background:var(--surface);color:var(--ink);box-shadow:var(--shadow)}
.toolbar{display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;margin-bottom:12px}
.search{display:flex;align-items:center;gap:8px;background:var(--surface);border:1px solid var(--line);border-radius:10px;
 padding:0 12px;min-width:220px}
.search input{border:0;background:transparent;font:inherit;color:var(--ink);padding:8px 0;outline:none;width:100%}

/* Графики — одна система: сетка, столбики, линия, подсказка, таблица */
.legend{display:flex;gap:6px 16px;flex-wrap:wrap;font-size:13px;color:var(--ink-2);margin-bottom:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}.legend i{width:10px;height:10px;border-radius:3px;flex:none}
.viz{padding-top:6px}
.viz-plot{position:relative;height:var(--h,180px);margin-left:58px}
.gl{position:absolute;left:0;right:0;height:1px;background:var(--viz-grid)}
.gl.base{background:var(--viz-axis)}
.gl span{position:absolute;right:calc(100% + 8px);top:-9px;font-size:12px;line-height:18px;color:var(--ink-3);
 white-space:nowrap;font-variant-numeric:tabular-nums}
.viz-cols{position:absolute;inset:0;display:flex;align-items:flex-end}
.vc,.vp{flex:1;min-width:0;height:100%;position:relative;outline:0}
.vc{display:flex;align-items:flex-end;justify-content:center}
.vc:hover,.vc:focus{background:color-mix(in srgb,var(--ink) 5%,transparent)}
.vb{width:min(24px,74%);min-width:2px;display:flex;flex-direction:column-reverse;gap:2px}
.vb i{display:block;min-height:1px}
.vb i:last-child{border-radius:4px 4px 0 0}
.vb.one i{background:var(--accent)}
.vc:hover .vb,.vc:focus .vb{filter:brightness(1.08)}
.viz-line{position:absolute;inset:0;width:100%;height:100%;overflow:visible}
.viz-line .ln{fill:none;stroke:var(--accent);stroke-width:2;vector-effect:non-scaling-stroke;stroke-linejoin:round;
 stroke-linecap:round}
.viz-line .wash{fill:var(--accent);opacity:.1}
.vp:hover::before,.vp:focus::before{content:"";position:absolute;left:50%;top:0;bottom:0;width:1px;background:var(--viz-axis)}
.vp .pt{display:none;position:absolute;left:50%;bottom:var(--v);width:8px;height:8px;margin:0 0 -4px -4px;
 border-radius:50%;background:var(--accent);box-shadow:0 0 0 2px var(--surface)}
.vp:hover .pt,.vp:focus .pt,.vp.end .pt{display:block}
.tip{display:none;position:absolute;z-index:8;left:50%;transform:translateX(-50%);bottom:calc(var(--v,100%) + 10px);
 background:var(--surface);border:1px solid var(--line);border-radius:10px;box-shadow:0 6px 20px rgba(16,24,40,.14);
 padding:8px 10px;font-size:13px;font-weight:400;line-height:1.5;white-space:nowrap;pointer-events:none;
 text-align:left;color:var(--ink)}
.tip.tl{left:0;transform:none}.tip.tr{left:auto;right:0;transform:none}
.vc:hover .tip,.vc:focus .tip,.vp:hover .tip,.vp:focus .tip,.tseg:hover .tip,.tseg:focus .tip{display:block}
.tip em{display:block;font-style:normal;color:var(--ink-3);font-size:12px;margin-bottom:2px}
.tip strong{display:block;font-size:14px;font-weight:650;font-variant-numeric:tabular-nums}
.tip .pr{padding-left:10px;font-size:12px}
.tip span{display:flex;align-items:center;gap:6px;color:var(--ink-2)}
.tip span i{width:10px;height:3px;border-radius:2px;flex:none}
.tip span b{margin-left:auto;padding-left:14px;color:var(--ink);font-variant-numeric:tabular-nums}
.tip .sum{border-top:1px solid var(--line);margin-top:4px;padding-top:4px}
.viz-x{display:flex;margin-left:58px;height:26px}
.viz-x span{flex:1;min-width:0;position:relative}
.viz-x b{position:absolute;left:50%;transform:translateX(-50%);top:7px;font-size:12px;font-weight:400;color:var(--ink-3);
 white-space:nowrap;font-variant-numeric:tabular-nums}
.viz-x span:last-child b{left:auto;right:0;transform:none}
.viz-table{margin-top:8px;font-size:13px}
.viz-table summary{cursor:pointer;color:var(--ink-3);width:max-content;padding:2px 0}
.viz-table summary:hover{color:var(--ink)}
.viz-table .scroll{max-height:260px;overflow:auto;margin-top:8px;border:1px solid var(--line);border-radius:10px}
.viz-table table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
.viz-table th,.viz-table td{padding:6px 12px;text-align:right;border-bottom:1px solid var(--line);white-space:nowrap}
.viz-table th:first-child,.viz-table td:first-child{text-align:left}
.viz-table th{position:sticky;top:0;background:var(--surface);color:var(--ink-3);font-weight:550}
.viz-table tr:last-child td{border-bottom:0}
.stat-row{display:flex;gap:8px 28px;flex-wrap:wrap;margin-bottom:10px}
.stat-row span{display:block;color:var(--ink-3);font-size:12px}
.stat-row b{font-size:17px;font-weight:650;letter-spacing:-.01em}
.share{display:flex;gap:2px;height:8px;margin:6px 0 14px}
.share i{border-radius:99px;min-width:3px}
.share-list{list-style:none;margin:0;padding:0;display:grid;gap:10px;font-size:14px}
.share-list li{display:grid;grid-template-columns:10px minmax(0,1fr) auto 38px;gap:10px;align-items:center}
.share-list .sw{width:10px;height:10px;border-radius:3px}
.share-list em{font-style:normal;color:var(--ink-3);text-align:right}
.bars-list{display:grid;gap:12px}
.bars-list .bl{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;font-size:14px}
.bars-list .bl span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.bars-list .bl small{color:var(--ink-3);font-size:12px;margin-left:8px}
.bars-list .bl .meter{grid-column:1/-1;margin:0}
.bars-list .bl:hover .meter i{filter:brightness(1.1)}
.tl-strip{display:flex;gap:2px;height:36px;margin-top:6px;min-width:0}
.tl-x{display:flex;justify-content:space-between;font-size:12px;color:var(--ink-3);margin-top:6px;
 font-variant-numeric:tabular-nums}
.tseg{position:relative;min-width:2px;border-radius:4px;outline:0;display:flex;align-items:center;
 font-size:12px;font-weight:600;color:#fff;--v:100%}
.tseg>span{white-space:nowrap;padding:0 8px}
.tseg.blocked,.sw.blocked{background:var(--bad)}.tseg.now,.sw.now{background:var(--ok)}
.tseg.manual,.sw.manual{background:color-mix(in srgb,var(--ink-3) 55%,var(--surface))}
.tseg.manual{color:var(--ink)}
.tseg:hover,.tseg:focus{box-shadow:inset 0 0 0 2px color-mix(in srgb,var(--surface) 65%,transparent)}
.legend.status .sw{width:10px;height:10px;border-radius:3px}
.legend.status{margin:10px 0 0}
.h2{font-size:16px;font-weight:600;margin:0}.toolbar .h2{margin-right:auto}
.h3{font-size:14px;font-weight:600;margin:22px 0 10px}
.grp{border:1px solid var(--line);border-radius:var(--r);background:var(--surface);box-shadow:var(--shadow);
 margin-bottom:10px;overflow:hidden}
.grp>summary{display:flex;gap:4px 12px;align-items:baseline;flex-wrap:wrap;padding:12px 16px;cursor:pointer;
 list-style:none}
.grp>summary::-webkit-details-marker{display:none}
.grp>summary::before{content:"";width:7px;height:7px;border-right:2px solid var(--ink-3);border-bottom:2px solid var(--ink-3);
 transform:rotate(-45deg);margin-right:4px;align-self:center;flex:none;transition:transform .12s}
.grp[open]>summary::before{transform:rotate(45deg)}
.grp>summary:hover{background:var(--surface-2)}
.grp>summary b{font-weight:600}
.grp>summary .muted{font-size:13px}
.grp[open]>summary{border-bottom:1px solid var(--line)}
.grp .list{border:0;border-radius:0;box-shadow:none}
.grp .row{padding:10px 16px}
.grp.flat{box-shadow:none;margin-bottom:6px;border-radius:10px}
.grp.flat>summary{padding:8px 12px}
.grp.flat .feed{padding:0 12px}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
.chips a{font-size:13px;font-weight:550;padding:4px 10px;border-radius:99px;background:var(--surface-2);color:var(--ink-2)}
.chips a.on{background:var(--accent-soft);color:var(--accent)}
.chips a span{color:var(--ink-3);font-weight:400;margin-left:4px}
.group{display:flex;gap:2px 12px;align-items:baseline;flex-wrap:wrap;margin:20px 0 8px}
.toolbar+.group{margin-top:0}
.row.r6{grid-template-columns:minmax(0,2.2fr) minmax(0,1.1fr) minmax(0,.9fr) minmax(0,1.2fr) minmax(0,.8fr) minmax(0,1.2fr);
 align-items:start}
.meter.blocked i{background:var(--bad)}.meter.now i{background:var(--ok)}
.meter.manual i{background:color-mix(in srgb,var(--ink-3) 55%,var(--surface))}
.more{grid-column:1/-1;font-size:13px}.more summary{cursor:pointer;color:var(--ink-3);width:max-content}
.more summary:hover{color:var(--ink)}.more .kv{margin-top:10px;font-size:13px}
.i.xs{width:12px;height:12px}
.badge.hl{color:var(--accent);background:var(--accent-soft);font-size:13px;font-weight:650;padding:3px 10px}
.row.ord{grid-template-columns:36px minmax(0,1fr) auto;align-items:center;background:var(--surface)}
.grip{display:none;border:0;background:transparent;color:var(--ink-3);padding:8px 6px;border-radius:8px;cursor:grab;
 touch-action:none}
.grip:hover,.grip:focus-visible{background:var(--surface-2);color:var(--ink)}
.js .grip{display:grid;place-items:center}
.row.ord.drag{position:relative;z-index:3;box-shadow:0 8px 24px rgba(16,24,40,.18);border-radius:10px}
.row.ord.drag .grip{cursor:grabbing}
.only-js{display:none}.js .only-js{display:block}.js .no-js{display:none}
.pos{font:inherit;width:72px;padding:7px 8px;border-radius:9px;border:1px solid var(--line);background:var(--surface);
 color:var(--ink);text-align:center;font-variant-numeric:tabular-nums}
.toolbar .seg+.seg{margin-right:auto}
.m-only-b{display:none}
.row.r6 .who span{display:block}.row.r6 .who .m-only{display:none}

/* Лента событий и таймлайн */
.feed{display:grid}
.ev{display:grid;grid-template-columns:28px 1fr auto;gap:12px;padding:12px 0;border-bottom:1px solid var(--line);align-items:start}
.ev:last-child{border-bottom:0}
.ev.tight{padding:7px 0;align-items:center}
.card>.flash{margin-bottom:12px}
.day-head{font-size:12px;font-weight:600;color:var(--ink-3);letter-spacing:.04em;padding:12px 0 2px;
 border-bottom:1px solid var(--line)}
.day-head:first-child{padding-top:0}
.ev .ic{width:28px;height:28px;border-radius:8px;display:grid;place-items:center;background:var(--surface-2);color:var(--ink-2)}
.ev .ic.ok{background:var(--ok-soft);color:var(--ok)}.ev .ic.bad{background:var(--bad-soft);color:var(--bad)}
.ev .ic.warn{background:var(--warn-soft);color:var(--warn)}
.ev .ic .i{width:15px;height:15px}
.ev p{margin:0;font-size:14px}.ev time{color:var(--ink-3);font-size:12px;white-space:nowrap}
.tl{position:relative;padding-left:22px}
.tl:before{content:"";position:absolute;left:6px;top:6px;bottom:6px;width:2px;background:var(--line)}
.tl .st{position:relative;padding:0 0 18px}
.tl .st:before{content:"";position:absolute;left:-20px;top:5px;width:10px;height:10px;border-radius:50%;
 background:var(--surface);border:2px solid var(--ink-3)}
.tl .st.now:before{border-color:var(--ok);background:var(--ok)}
.tl .st.auto:before{border-color:var(--warn)}
.tl .st b{font-variant-numeric:tabular-nums}
.tl .st .muted{font-size:13px}

/* Формы */
.field{display:grid;gap:6px;margin-bottom:14px}
.field label{font-size:13px;font-weight:550;color:var(--ink-2)}
.field input[type=text],.field select{font:inherit;padding:10px 12px;border-radius:10px;border:1px solid var(--line);
 background:var(--surface);color:var(--ink);width:100%}
.field .hint{font-size:12px;color:var(--ink-3)}
.choices{display:grid;gap:8px}
.choice{display:flex;gap:12px;align-items:flex-start;padding:12px 14px;border:1px solid var(--line);border-radius:12px;cursor:pointer}
.choice:has(input:checked){border-color:var(--accent);background:var(--accent-soft)}
.choice input{margin-top:3px;accent-color:var(--accent)}
.choice b{display:block;font-weight:600;font-size:14px}.choice span{color:var(--ink-3);font-size:13px}
.copy{display:flex;gap:8px;align-items:center;background:var(--surface-2);border-radius:10px;padding:10px 12px;
 font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}
.copy code{flex:1;min-width:0;user-select:all}

/* Сообщения */
.flash{display:flex;gap:10px;align-items:flex-start;padding:12px 14px;border-radius:12px;margin-bottom:18px;font-size:14px}
.flash.ok{background:var(--ok-soft);color:var(--ok)}.flash.bad{background:var(--bad-soft);color:var(--bad)}
.flash.warn{background:var(--warn-soft);color:var(--warn)}
.flash .i{margin-top:1px}
.danger-zone{border-color:color-mix(in srgb,var(--bad) 35%,var(--line))}
.log{background:var(--surface-2);border-radius:10px;padding:12px 14px;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;
 white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px;overflow:auto}
.empty{padding:28px;text-align:center;color:var(--ink-3)}

/* Вход */
.login{min-height:100vh;display:grid;place-items:center;padding:20px}
.login .card{width:100%;max-width:360px;padding:28px;text-align:center}
.login .mark{width:44px;height:44px;border-radius:12px;margin:0 auto 14px}
.login .mark .i{width:22px;height:22px}
.login h1{font-size:20px;margin:0 0 4px}
.login input{font:600 26px/1 ui-monospace,monospace;letter-spacing:.35em;text-align:center;width:100%;padding:14px;
 border-radius:12px;border:1px solid var(--line);background:var(--surface-2);color:var(--ink);margin:18px 0 6px}
.login .btn{width:100%;justify-content:center;padding:12px}
.err{color:var(--bad);font-size:13px;min-height:20px;margin-bottom:8px}
/* Код входа: без скрипта — обычное поле; со скриптом — шесть ячеек по три, поле невидимо лежит поверх */
.otp{position:relative;margin:18px 0 6px}.otp input{margin:0}
.cells{display:none}
.js .otp input{position:absolute;inset:0;width:100%;height:100%;opacity:0;padding:0;border:0;letter-spacing:0}
.js .cells{display:flex;align-items:center;justify-content:center;gap:6px}
.cells i{width:38px;height:52px;border-radius:12px;border:1px solid var(--line);background:var(--surface-2);
 display:grid;place-items:center;font-size:24px;font-weight:650;font-style:normal;line-height:1;color:var(--ink);
 font-variant-numeric:tabular-nums}
.cells i.cur{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.cells b{width:12px;height:2px;border-radius:2px;background:var(--ink-3);margin:0 3px;font-size:0}

/* Телефон */
@media (max-width:900px){
 .side{display:none}.main{margin-left:0}
 .top{display:flex;align-items:center;justify-content:space-between;position:sticky;top:0;z-index:5;
  background:color-mix(in srgb,var(--bg) 86%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
  padding:12px 16px;border-bottom:1px solid var(--line)}
 .top .brand{padding:0;font-size:15px}
 .wrap{padding:18px 16px calc(96px + env(safe-area-inset-bottom))}
 .tabs{display:grid;grid-template-columns:repeat(6,1fr);position:fixed;inset:auto 0 0 0;z-index:5;
  background:color-mix(in srgb,var(--surface) 92%,transparent);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
  border-top:1px solid var(--line);padding:6px 4px calc(6px + env(safe-area-inset-bottom))}
 .tabs a{display:flex;flex-direction:column;align-items:center;gap:3px;font-size:11px;color:var(--ink-3);padding:4px 0;font-weight:550}
 .tabs a.on{color:var(--accent)}
 .tabs .i{width:22px;height:22px}
 .g4{grid-template-columns:repeat(2,minmax(0,1fr))}.g3,.g2,.g21{grid-template-columns:1fr}
 .head h1{font-size:21px}
 .kpi .value{font-size:22px}
 .row{grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;padding:12px 14px}
 .row .hide-m{display:none}
 .who .d-only{display:none}.who .m-only{display:inline}
 .row.headrow{display:none}
 .card{padding:16px}
 .viz-plot,.viz-x{margin-left:54px}.viz-x b.alt{display:none}
 .row.r6{grid-template-columns:minmax(0,1fr) 92px}
 .m-only-b{display:block;grid-column:1/-1}
 .tseg>span{display:none}.row.r6 .who .m-only{display:block}
 .gl span{font-size:11px}.stat-row{gap:8px 20px}
 .toolbar{flex-direction:column;align-items:stretch}.toolbar .search{min-width:0}
 .filters{flex-direction:column;align-items:stretch}.filters .search{min-width:0}
 .row.r4,.row.r2{grid-template-columns:minmax(0,1fr) auto}
 .row.ord{grid-template-columns:36px minmax(0,1fr) auto}
 .tabs a span{font-size:10px}
 .head .actions{width:100%}
 .head .actions .btn{flex:1;justify-content:center}
}
"""


# --- Каркас страницы ----------------------------------------------------------

NAV = [("/", "overview", "Обзор"), ("/people", "people", "Люди"), ("/addresses", "globe", "Адреса"),
       ("/routing", "route", "Маршруты"), ("/server", "server", "Сервер"), ("/health", "pulse", "Здоровье")]


def document(title: str, body: str) -> bytes:
    return (f'<!doctype html><html lang="ru"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
            f'<meta name="robots" content="noindex,nofollow"><meta name="color-scheme" content="light dark">'
            f'<title>{esc(title)} · mos8 VPN</title><style>{CSS}</style></head><body>{body}</body></html>').encode()


def shell(active: str, title: str, content: str, csrf: str, refresh: int = 0) -> bytes:
    """Боковое меню на ноутбуке, нижние вкладки на телефоне."""
    def links(cls: str) -> str:
        return "".join(f'<a href="{href}" class="{"on" if href == active else ""}">{icon(ic)}<span>{label}</span></a>'
                       for href, ic, label in NAV)
    logout = (f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(csrf)}">'
              f'<button class="btn ghost">{icon("out")}Выйти</button></form>')
    meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
    brand = f'<div class="brand"><span class="mark">{icon("shield")}</span>mos8 VPN</div>'
    body = (f'{meta}<aside class="side">{brand}<nav class="nav">{links("nav")}'
            f'<a href="/devices" class="{"on" if active == "/devices" else ""}">{icon("shield")}<span>Устройства</span></a>'
            f'<a href="/jobs" class="{"on" if active == "/jobs" else ""}">{icon("jobs")}<span>Задачи</span></a></nav>'
            f'<div class="foot">{logout}</div></aside>'
            f'<header class="top">{brand}<div class="actions"><a class="btn sm ghost" href="/jobs">{icon("jobs")}</a>'
            f'{logout.replace("btn ghost", "btn sm ghost").replace(">Выйти<", "><")}</div></header>'
            f'<main class="main"><div class="wrap">{content}</div></main>'
            f'<nav class="tabs">{links("tabs")}</nav>')
    return document(title, body)


def head(title: str, subtitle: str = "", actions: str = "", back: tuple[str, str] | None = None) -> str:
    crumb = f'<a class="crumb" href="{back[0]}">{icon("back")}{esc(back[1])}</a>' if back else ""
    return (f'<div class="head"><div>{crumb}<h1>{esc(title)}</h1>'
            f'{f"<p>{subtitle}</p>" if subtitle else ""}</div>'
            f'{f"<div class=actions>{actions}</div>" if actions else ""}</div>')


def flash(kind: str, text: str) -> str:
    ic = {"ok": "check", "bad": "alert", "warn": "alert"}.get(kind, "check")
    return f'<div class="flash {kind}">{icon(ic)}<div>{text}</div></div>'


def kpi(label: str, value: str, meta: str = "", ic: str = "") -> str:
    return (f'<div class="card kpi"><div class="label">{icon(ic) if ic else ""}{esc(label)}</div>'
            f'<div class="value">{value}</div><div class="meta">{meta}</div></div>')


def badge(text: str, cls: str = "") -> str:
    return f'<span class="badge {cls}">{esc(text)}</span>'


def avatar(name: str, proto: str = "") -> str:
    words = re.findall(r"[^\W_]+", str(name))           # только буквы и цифры, без скобок
    letters = "".join(w[0] for w in words[:2]).upper() or "?"
    color = {"vless": "var(--p-vless)", "hy2": "var(--p-hy2)", "awg": "var(--p-awg)"}.get(proto, "")
    # Цвет протокола — только фоном: буквы остаются обычными чернилами и читаются в обеих темах.
    style = f' style="background:color-mix(in srgb,{color} 18%,transparent)"' if color else ""
    return f'<span class="ava"{style}>{esc(letters[:2])}</span>'


def button(action: str, label: str, csrf: str, fields: dict | None = None, cls: str = "btn",
           ic: str = "") -> str:
    """Кнопка-действие: POST /do с токеном CSRF. Опасные действия /do сначала
    переспросит на отдельной странице."""
    hidden = "".join(f'<input type="hidden" name="{esc(k)}" value="{esc(v)}">' for k, v in (fields or {}).items())
    return (f'<form method="post" action="/do" class="inline"><input type="hidden" name="csrf" value="{esc(csrf)}">'
            f'<input type="hidden" name="action" value="{esc(action)}">{hidden}'
            f'<button class="{cls}">{icon(ic) if ic else ""}{esc(label)}</button></form>')


def seg(options: Iterable[tuple[str, str]], current: str) -> str:
    return '<div class="seg">' + "".join(
        f'<a href="{href}" class="{"on" if key == current else ""}">{esc(label)}</a>'
        for key, href, label in options) + "</div>"


def kv(rows: Iterable[tuple[str, str]]) -> str:
    return '<dl class="kv">' + "".join(f"<dt>{esc(k)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


# --- Графики ------------------------------------------------------------------
#
# Одна система на всю админку. Геометрию рисуют HTML и CSS, а не растянутая
# картинка: подписи везде 12 px, высота задана в пикселях и на телефоне не
# сплющивается. Значение видно по наведению и по нажатию (подсказка на чистом
# CSS — скриптов на страницах по-прежнему нет), а под графиком есть таблица с
# теми же числами. Цвет несёт только то, что различает ряды: протоколы — своей
# проверенной тройкой (--p-*), всё остальное — одним акцентом; текст всегда
# обычными чернилами, цвет стоит рядом меткой.

PROTO_COLOR = {"vless": "var(--p-vless)", "hy2": "var(--p-hy2)", "awg": "var(--p-awg)"}
PROTO_NAME = {"vless": "VLESS", "hy2": "Hysteria2", "awg": "AmneziaWG"}
PROTO_ORDER = ("hy2", "vless", "awg")


def legend(protos: Iterable[str] = PROTO_ORDER) -> str:
    return '<div class="legend">' + "".join(
        f'<span><i style="background:{PROTO_COLOR[p]}"></i>{PROTO_NAME[p]}</span>' for p in protos) + "</div>"


def axis(n: float) -> str:
    """Короткая подпись оси: «375 МБ», «1,5 ГБ» — без лишних знаков."""
    n = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if n < 1024 or unit == "ТБ":
            text = f"{n:.0f}" if n >= 10 or n == int(n) else f"{n:.1f}".replace(".", ",")
            return f"{text} {unit}"
        n /= 1024
    return f"{n:.0f} ТБ"


def mbps(v: float) -> str:
    """Скорость: «31 Мбит/с», «3,1 Мбит/с», «850 Кбит/с»; круглые — без дробной части."""
    v = float(v or 0)
    if v == 0:
        return "0"
    if v >= 10 or (v >= 1 and abs(v - round(v)) < 0.05):
        return f"{v:.0f} Мбит/с"
    if v >= 1:
        return f"{v:.1f}".replace(".", ",") + " Мбит/с"
    return f"{v * 1000:.0f} Кбит/с"


def plain(v: float) -> str:
    return str(int(round(v)))


def _x_labels(n: int, want: int = 7) -> set[int]:
    """Какие отсчёты подписывать: примерно want подписей, последняя всегда,
    и ни одна не наезжает на последнюю."""
    step = max(1, round(n / want))
    marks = {i for i in range(0, n, step) if n - 1 - i >= step * 0.8}
    return marks | {n - 1}


def _nice_top(v: float, base: int = 1024) -> float:
    """Круглый верх шкалы. base=1024 — для байт (чтобы деления были «25 ГБ»,
    а не «23,3 ГБ»), base=1000 — для обычных чисел и скорости."""
    if v <= 0:
        return 1
    import math
    if base == 1024:
        mag = 1024 ** max(0, min(4, int(math.log(v, 1024))))
        steps = (1, 2, 4, 8, 10, 20, 40, 80, 100, 200, 400, 800, 1000)
    else:
        mag = 10 ** math.floor(math.log10(v))
        steps = (1, 2, 4, 5, 8, 10)
    for step in steps:
        if v <= step * mag:
            return step * mag
    return v


def _grid(top: float, fmt, lines: int = 4) -> str:
    """Горизонтальные линии с подписями слева. Нижняя — ось, она чуть темнее."""
    out = []
    for k in range(lines + 1):
        out.append(f'<div class="gl{" base" if k == 0 else ""}" style="bottom:{100 * k / lines:.2f}%">'
                   f'<span>{esc(fmt(top * k / lines))}</span></div>')
    return "".join(out)


def _tip_side(i: int, n: int) -> str:
    """Подсказка у края графика не должна вылезать за карточку."""
    return " tl" if i < n * 0.22 else " tr" if i > n * 0.78 else ""


def _x_axis(labels: list[str]) -> str:
    """Подписи под графиком. Через одну (считая от последней) помечаются как
    необязательные: на телефоне они прячутся, чтобы соседние не слипались."""
    shown = [i for i, t in enumerate(labels) if t]
    spare = set(shown[-2::-2])
    return '<div class="viz-x">' + "".join(
        f"<span>{(f'<b class=alt>{esc(t)}</b>' if i in spare else f'<b>{esc(t)}</b>') if t else ''}</span>"
        for i, t in enumerate(labels)) + "</div>"


def table_view(headers: list[str], rows: list[list[str]], title: str = "Таблица") -> str:
    """Те же числа таблицей — для точного чтения и для тех, кому график неудобен."""
    if not rows:
        return ""
    head_ = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return (f'<details class="viz-table"><summary>{esc(title)}</summary><div class="scroll"><table>'
            f'<thead><tr>{head_}</tr></thead><tbody>{body}</tbody></table></div></details>')


def stacked_bars(series: list[tuple[int, dict[str, int]]], height: int = 180, table: bool = True,
                 upto: float | None = None) -> str:
    """Столбики по дням, сложенные по протоколам. Один ряд — тоже сюда."""
    if not series or not any(sum(v.values()) for _, v in series):
        return '<div class="empty">трафика за этот период не было</div>'
    top = _nice_top(max(sum(v.values()) for _, v in series))
    n = len(series)
    marks = _x_labels(n)
    used = [p for p in PROTO_ORDER if any(v.get(p) for _, v in series)]
    cols, rows = [], []
    for i, (d, values) in enumerate(series):
        total = sum(values.values())
        stack = [(p, values.get(p, 0)) for p in PROTO_ORDER if values.get(p)]
        segs = "".join(f'<i style="flex:{v};background:{PROTO_COLOR[p]}"></i>' for p, v in stack)
        tip = f'<div class="tip{_tip_side(i, n)}"><em>{day(d)}</em>' + "".join(
            f'<span><i style="background:{PROTO_COLOR[p]}"></i>{PROTO_NAME[p]}<b>{size(v)}</b></span>'
            for p, v in reversed(stack))
        if len(stack) != 1:
            tip += f'<span class="sum">всего<b>{size(total)}</b></span>'
        pct = total / top * 100
        cols.append(f'<div class="vc" tabindex="0" style="--v:{pct:.2f}%"><div class="vb" style="height:{pct:.2f}%">'
                    f'{segs}</div>{tip}</div></div>')
        if upto is None or d <= upto:                  # дни, которые ещё не наступили, в таблице не нужны
            rows.append([day(d)] + [size(values.get(p, 0)) for p in used] + ([size(total)] if len(used) > 1 else []))
    out = (f'<div class="viz"><div class="viz-plot" style="--h:{height}px">{_grid(top, axis)}'
           f'<div class="viz-cols">{"".join(cols)}</div></div>'
           + _x_axis([day(d) if i in marks else "" for i, (d, _) in enumerate(series)]) + "</div>")
    if table:
        out += table_view(["День"] + [PROTO_NAME[p] for p in used] + (["Всего"] if len(used) > 1 else []),
                          list(reversed(rows)))
    return out


def bars(items: list[tuple[str, float, str]], fmt=axis, height: int = 150, every: int = 1,
         head_: str = "", base: int = 1024) -> str:
    """Столбики одного ряда: [(подпись, значение, заголовок подсказки)]. Один
    ряд — один цвет (акцент). every — подписывать каждый N-й столбик."""
    if not items or not any(v for _, v, _ in items):
        return '<div class="empty">трафика за этот период не было</div>'
    top = _nice_top(max(v for _, v, _ in items), base)
    total = sum(v for _, v, _ in items) or 1
    n = len(items)
    cols = []
    for i, (_label, v, title) in enumerate(items):
        pct = v / top * 100
        cols.append(f'<div class="vc" tabindex="0" style="--v:{pct:.2f}%"><div class="vb one" style="height:{pct:.2f}%">'
                    f'<i style="flex:1"></i></div><div class="tip{_tip_side(i, n)}"><em>{esc(title)}</em>'
                    f'<span>{esc(fmt(v))}<b>{v / total * 100:.0f}%</b></span></div></div>')
    labels = [label if i % every == 0 else "" for i, (label, _, _) in enumerate(items)]
    return (f'<div class="viz"><div class="viz-plot" style="--h:{height}px">{_grid(top, fmt, 2 if height < 160 else 4)}'
            f'<div class="viz-cols">{"".join(cols)}</div></div>'
            + '<div class="viz-x">' + "".join(f"<span>{f'<b>{esc(t)}</b>' if t else ''}</span>" for t in labels)
            + "</div></div>"
            + table_view([head_ or "Столбик", "Значение", "Доля"],
                         [[esc(t), esc(fmt(v)), f"{v / total * 100:.0f}%"] for _, v, t in items]))


def line_chart(points: list[tuple[int, float]], fmt=axis, height: int = 160, label: str = "", x_fmt=None,
               base: int = 1000, slots: int = 96, table: bool = True, tip_fmt=None, whole: bool = False) -> str:
    """Линия с лёгкой заливкой — один ряд во времени: скорость, подключения.

    Точек может быть сотни; в график идёт не больше slots отсчётов (среднее
    по каждому), чтобы линия читалась, а подсказка попадала под палец."""
    if len(points) < 2:
        return '<div class="empty">данных пока мало — график появится через час-другой</div>'
    x_fmt = x_fmt or clock
    tip_fmt = tip_fmt or x_fmt                       # в подсказке время можно писать подробнее, чем на оси
    step = max(1, -(-len(points) // slots))
    pts = []
    for i in range(0, len(points), step):
        chunk = points[i:i + step]
        pts.append((chunk[0][0], sum(v for _, v in chunk) / len(chunk)))
    n = len(pts)
    top = _nice_top(max(v for _, v in pts), base)
    lines = 2 if height < 150 else 4
    if whole:                                    # счёт штуками: деления шкалы — целые числа
        top = max(lines, -(-int(top) // lines) * lines)
    xy = [((i + 0.5) / n * 100, 100 - v / top * 100) for i, (_, v) in enumerate(pts)]
    path = " ".join(f"{'M' if i == 0 else 'L'}{x:.2f},{y:.2f}" for i, (x, y) in enumerate(xy))
    wash = f"{path} L{xy[-1][0]:.2f},100 L{xy[0][0]:.2f},100 Z"
    cols = []
    for i, (t, v) in enumerate(pts):
        cols.append(f'<div class="vp{" end" if i == n - 1 else ""}" tabindex="0" style="--v:{v / top * 100:.2f}%">'
                    f'<i class="pt"></i><div class="tip{_tip_side(i, n)}"><em>{esc(tip_fmt(t))}</em>'
                    f'<span>{esc(label)}<b>{esc(fmt(v))}</b></span></div></div>')
    marks = _x_labels(n, 5)
    out = (f'<div class="viz"><div class="viz-plot" style="--h:{height}px">{_grid(top, fmt, lines)}'
           f'<svg class="viz-line" viewBox="0 0 100 100" preserveAspectRatio="none" role="img" '
           f'aria-label="{esc(label)}"><path class="wash" d="{wash}"/><path class="ln" d="{path}"/></svg>'
           f'<div class="viz-cols">{"".join(cols)}</div></div>'
           + _x_axis([x_fmt(t) if i in marks else "" for i, (t, _) in enumerate(pts)]) + "</div>")
    if table:
        out += table_view(["Время", label or "Значение"], [[esc(tip_fmt(t)), esc(fmt(v))] for t, v in reversed(pts)])
    return out


def stat_row(items: list[tuple[str, str]]) -> str:
    """Несколько чисел в строку над графиком: максимум, среднее, сейчас."""
    return '<div class="stat-row">' + "".join(
        f"<div><span>{esc(k)}</span><b>{v}</b></div>" for k, v in items) + "</div>"


def share(parts: dict[str, int]) -> str:
    """Доли протоколов: тонкая полоска и список с числами под ней. Круговая
    диаграмма для трёх близких по смыслу чисел читается хуже, чем сами числа."""
    total = sum(parts.values())
    if not total:
        return '<div class="empty">трафика за этот период не было</div>'
    bar = "".join(f'<i style="flex:{parts[p]};background:{PROTO_COLOR[p]}"></i>'
                  for p in PROTO_ORDER if parts.get(p))
    rows = "".join(
        f'<li><i class="sw" style="background:{PROTO_COLOR[p]}"></i><span>{PROTO_NAME[p]}</span>'
        f'<b class="num">{size(parts.get(p, 0))}</b><em class="num">{parts.get(p, 0) / total * 100:.0f}%</em></li>'
        for p in PROTO_ORDER)
    return f'<div class="share" role="img" aria-label="Доли протоколов">{bar}</div><ul class="share-list">{rows}</ul>'


def bar_list(items: list[tuple[str, str, int, str]], empty: str = "пока пусто") -> str:
    """[(подпись, ссылка, значение, протокол)] — рейтинг по трафику. Цвет
    полоски — протокол человека (так попросил владелец: сразу видно, кто на
    чём сидит); легенда сверху называет цвета, сам протокол подписан у имени."""
    if not items:
        return f'<div class="empty">{esc(empty)}</div>'
    top = max(v for _, _, v, _ in items) or 1
    rows = []
    for label, href, v, proto in items:
        color = f' style="width:{max(v / top * 100, 1):.1f}%;background:{PROTO_COLOR[proto]}"' if proto in PROTO_COLOR \
            else f' style="width:{max(v / top * 100, 1):.1f}%"'
        rows.append(f'<a class="bl" href="{href}"><span>{esc(label)}<small>{PROTO_NAME.get(proto, "")}</small></span>'
                    f'<b class="num">{size(v)}</b><div class="meter"><i{color}></i></div></a>')
    used = [p for p in PROTO_ORDER if any(proto == p for _, _, _, proto in items)]
    return (legend(used) if len(used) > 1 else "") + '<div class="bars-list">' + "".join(rows) + "</div>"


# Чем кончился адрес: (подпись, класс). Цвет — состояние, поэтому всегда с подписью.
END_TITLES = {"blocked": "заблокирован", "manual": "сменён вручную", "now": "работает сейчас"}


def timeline(periods: list[dict], start: float, now: float, end: float) -> str:
    """Лента адресов во времени: каждый адрес — отрезок, цвет — чем он кончился.

    Шкала — от start до end; нынешний адрес тянется до now, остаток пуст.
    periods — от старых к новым: {"ip", "start", "end", "kind", "tip": [(подпись, значение, цвет или "")]}.
    В подсказке — всё про адрес; строка с цветом — доля протокола (метка-штрих рядом)."""
    total = max(end - start, 1)
    segs = []
    shown = [p for p in periods if (p["end"] or now) > start]
    for i, p in enumerate(shown):
        a, b = max(p["start"] or start, start), min(p["end"] or now, now)
        frac = max(b - a, 0) / total
        # Срок внутри отрезка — только когда он заведомо помещается (на телефоне подписи скрыты).
        text = f"<span>{esc(span(b - a))}</span>" if frac >= 0.1 else ""
        rows = "".join(
            f'<span{" class=pr" if color else ""}>{f"<i style=background:{color}></i>" if color else ""}'
            f'{esc(k)}<b>{esc(v)}</b></span>' for k, v, color in p.get("tip") or [])
        segs.append(f'<div class="tseg {p["kind"]}" tabindex="0" style="flex:{max(frac, 0.002):.4f}">{text}'
                    f'<div class="tip{_tip_side(i, len(shown))}"><strong>{esc(p["ip"])}</strong>'
                    f'<em>{END_TITLES[p["kind"]]}</em>{rows}</div></div>')
    if end > now:
        segs.append(f'<div style="flex:{(end - now) / total:.4f}"></div>')
    # Шкала дат: шесть отметок через равные промежутки.
    ticks = "".join(f"<span>{day(start + total * k / 5)}</span>" for k in range(6))
    keys = "".join(f'<span><i class="sw {k}"></i>{t}</span>' for k, t in END_TITLES.items())
    return (f'<div class="tl-strip">{"".join(segs)}</div><div class="tl-x">{ticks}</div>'
            f'<div class="legend status">{keys}</div>')

# --- Скрипты ------------------------------------------------------------------
#
# Их в админке два, оба крошечные, и каждый разрешён в CSP по хешу только на
# своей странице (rotator/admin.py): на остальных страницах скриптов нет вовсе.
# Без скрипта обе страницы работают: вход — кнопкой, порядок — номерами.

# Вход: шесть ячеек «три — три» поверх настоящего поля и отправка после шестой цифры.
LOGIN_JS = r"""(function(){var i=document.getElementById('code'),c=document.querySelectorAll('.cells i');
document.documentElement.className='js';
function draw(){var d=i.value.replace(/\D/g,'').slice(0,6);
for(var k=0;k<6;k++){c[k].textContent=d.charAt(k);
c[k].className=(document.activeElement===i&&k===Math.min(d.length,5))?'cur':''}
return d}
i.addEventListener('input',function(){if(draw().length===6){i.readOnly=true;i.form.submit()}});
i.addEventListener('focus',draw);i.addEventListener('blur',draw);draw()})();"""

# Порядок людей: перетаскивание строки за значок (мышью и пальцем — Pointer
# Events), стрелки вверх и вниз с клавиатуры. Номера в полях пересчитываются
# сами; сохраняет по-прежнему кнопка.
ORDER_JS = r"""(function(){var list=document.getElementById('order');if(!list)return;
document.documentElement.className='js';var drag=null;
function rows(){return Array.prototype.slice.call(list.querySelectorAll('.ord'))}
function renumber(){rows().forEach(function(r,n){r.querySelector('.pos').value=n+1});
var note=document.getElementById('order-note');if(note)note.hidden=false}
list.addEventListener('pointerdown',function(e){var h=e.target.closest('.grip');if(!h)return;
drag=h.closest('.ord');drag.classList.add('drag');h.setPointerCapture(e.pointerId);e.preventDefault()});
list.addEventListener('pointermove',function(e){if(!drag)return;var y=e.clientY,rs=rows();
for(var n=0;n<rs.length;n++){var r=rs[n];if(r===drag)continue;
var b=r.getBoundingClientRect(),mid=b.top+b.height/2,pos=r.compareDocumentPosition(drag);
if(y<mid&&(pos&4)){list.insertBefore(drag,r);break}
if(y>mid&&(pos&2)){list.insertBefore(drag,r.nextSibling)}}
if(y<70)window.scrollBy(0,-14);else if(y>window.innerHeight-70)window.scrollBy(0,14)});
function drop(){if(!drag)return;drag.classList.remove('drag');drag=null;renumber()}
list.addEventListener('pointerup',drop);list.addEventListener('pointercancel',drop);
list.addEventListener('keydown',function(e){var h=e.target.closest('.grip');if(!h)return;var r=h.closest('.ord');
if(e.key==='ArrowUp'&&r.previousElementSibling)list.insertBefore(r,r.previousElementSibling);
else if(e.key==='ArrowDown'&&r.nextElementSibling)list.insertBefore(r.nextElementSibling,r);
else return;e.preventDefault();renumber();h.focus()})})();"""
