"""Zero-JS CSP-hardened HTML sync audit report generator for pyclone."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Iterable, Mapping


def render_sync_report(
    items: Iterable[Mapping[str, object]],
    title: str = "pyclone 동기화 감사 보고서",
) -> str:
    """Render an offline zero-JS HTML sync plan/result report."""
    rows_list = list(items)
    counts = {"copy": 0, "skip": 0, "delete": 0}
    total_bytes = 0
    for it in rows_list:
        act = str(it.get("action", "skip")).lower()
        if act in counts:
            counts[act] += 1
        total_bytes += int(it.get("size", 0) or 0)

    tr_html = "".join(
        f"<tr class='a-{escape(str(it.get('action', 'skip')).lower())}'>"
        f"<td><span class='tag a-{escape(str(it.get('action', 'skip')).lower())}'>"
        f"{escape(str(it.get('action', 'skip')).upper())}</span></td>"
        f"<td class='mono'>{escape(str(it.get('path', '')))}</td>"
        f"<td class='mono'>{int(it.get('size', 0) or 0):,} B</td>"
        f"<td class='mono'>{escape(str(it.get('reason', '-')))}</td></tr>"
        for it in rows_list
    )

    return (
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>{escape(title)}</title><style>"
        ":root{--bg:#f4f7fb;--sf:#fff;--soft:#eef3fa;--ink:#111827;--mute:#5b6b88;--line:#d8e1ef;"
        "--ok:#16a34a;--acc:#2563eb;--bad:#dc2626}"
        "@media(prefers-color-scheme:dark){:root{--bg:#0b1020;--sf:#121a2e;--soft:#192440;"
        "--ink:#e8eefc;--mute:#94a3c4;--line:#253456;--ok:#22c55e;--acc:#4f8cff;--bad:#f87171}}"
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 system-ui,sans-serif}"
        "main{max-width:1060px;margin:0 auto;padding:28px 20px 64px}"
        ".hero,.panel{background:var(--sf);border:1px solid var(--line);border-radius:14px;padding:18px 22px;margin-bottom:16px}"
        "h1{margin:0;font-size:21px}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:14px}"
        ".kpi{background:var(--soft);border:1px solid var(--line);border-radius:10px;padding:10px 14px}"
        ".kpi span{display:block;font-size:12px;color:var(--mute)}.kpi b{font-size:20px}"
        ".fbox input{position:absolute;opacity:0;pointer-events:none}.fbar{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}"
        ".fbar label{cursor:pointer;padding:5px 12px;border-radius:999px;font-size:12.5px;font-weight:600;background:var(--soft);border:1px solid var(--line);color:var(--mute)}"
        "#fa:checked~.fbar label[for=fa],#fc:checked~.fbar label[for=fc],#fs:checked~.fbar label[for=fs],#fd:checked~.fbar label[for=fd]{background:var(--acc);color:#fff;border-color:var(--acc)}"
        "#fc:checked~table tbody tr:not(.a-copy),#fs:checked~table tbody tr:not(.a-skip),#fd:checked~table tbody tr:not(.a-delete){display:none}"
        "table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left}"
        "th{color:var(--mute);font-size:12px}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}"
        ".tag{padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}"
        ".tag.a-copy{background:rgba(37,99,235,.14);color:var(--acc)}.tag.a-skip{background:rgba(22,163,74,.14);color:var(--ok)}.tag.a-delete{background:rgba(220,38,38,.14);color:var(--bad)}"
        "</style></head><body><main>"
        f"<header class='hero'><h1>{escape(title)}</h1>"
        "<div class='kpis'>"
        f"<div class='kpi'><span>복사/갱신 (COPY)</span><b>{counts['copy']:,}</b></div>"
        f"<div class='kpi'><span>건너뜀 (SKIP)</span><b>{counts['skip']:,}</b></div>"
        f"<div class='kpi'><span>삭제 (DELETE)</span><b>{counts['delete']:,}</b></div>"
        f"<div class='kpi'><span>총 대상 용량</span><b>{total_bytes / (1024*1024):.2f} MB</b></div>"
        "</div></header>"
        "<section class='panel'><div class='fbox'>"
        "<input type='radio' name='sa' id='fa' checked><input type='radio' name='sa' id='fc'>"
        "<input type='radio' name='sa' id='fs'><input type='radio' name='sa' id='fd'>"
        "<div class='fbar'>"
        f"<label for='fa'>전체 ({len(rows_list)})</label><label for='fc'>COPY ({counts['copy']})</label>"
        f"<label for='fs'>SKIP ({counts['skip']})</label><label for='fd'>DELETE ({counts['delete']})</label>"
        "</div><table><thead><tr><th>동작</th><th>경로</th><th>크기</th><th>사유</th></tr></thead>"
        f"<tbody>{tr_html}</tbody></table></div></section></main></body></html>"
    )


def write_sync_report(items: Iterable[Mapping[str, object]], output: str | Path) -> Path:
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_sync_report(items), encoding="utf-8")
    return path
