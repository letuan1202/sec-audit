"""Xuất báo cáo ra Terminal (có màu), HTML tự chứa (không CDN) và JSON."""

from __future__ import annotations

import html
import json
import os
import platform
import re
import socket
from collections import Counter
from datetime import datetime
from pathlib import Path

from checks import Finding, SEVERITIES, SEVERITY_RANK, redact_text

GROUP_TITLES = {
    "live": "1. Tiến trình & Kết nối mạng đang sống",
    "persistence": "2. Điểm bám trụ, Tự khởi động & Cửa hậu",
    "tools": "3. Độ sạch App, CLI Tools, Extension & AI/MCP",
    "defenses": "4. Lá chắn Hệ điều hành, Quyền nhạy cảm & Vệ sinh tệp",
    "dev": "5. Thông tin đăng nhập và lịch sử Git tại máy",
    "github": "6. Tài khoản và repo GitHub",
}

ANSI = {
    "CRITICAL": "\033[1;97;41m",
    "HIGH": "\033[1;31m",
    "WARN": "\033[1;33m",
    "INFO": "\033[36m",
    "OK": "\033[32m",
    "SKIP": "\033[90m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "RESET": "\033[0m",
}


def build_metadata() -> dict:
    return {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": redact_text(socket.gethostname()),
        "os": redact_text(f"{platform.system()} {platform.release()} ({platform.machine()})"),
        "python": platform.python_version(),
    }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK.get(f.severity, 99), f.group, f.id))


def print_terminal(
    findings: list[Finding],
    meta: dict,
    use_color: bool = True,
    verbose: bool = False,
    max_term_details: int = 6,
) -> None:
    def c(code: str, text: str) -> str:
        if not use_color:
            return text
        return f"{ANSI.get(code, '')}{text}{ANSI['RESET']}"

    counts = Counter(f.severity for f in findings)
    print()
    print(c("BOLD", "=== SEC-AUDIT — KIỂM TRA BẢO MẬT ==="))
    print(c("DIM", f"Máy: {meta['hostname']} | Hệ điều hành: {meta['os']} | Thời gian: {meta['generated_at']}"))
    bar = "  ".join(f"{c(sev, sev)}: {counts.get(sev, 0)}" for sev in SEVERITIES)
    print(f"Tổng hợp: {bar}")
    if counts["SKIP"]:
        print("Có mục chưa kiểm tra được. Xem các dòng SKIP để biết phạm vi đã bỏ qua.")
    print("-" * 78)

    by_group: dict[str, list[Finding]] = {}
    for f in sort_findings(findings):
        by_group.setdefault(f.group, []).append(f)

    for group_key in GROUP_TITLES:
        items = by_group.get(group_key)
        if not items:
            continue
        print()
        print(c("BOLD", GROUP_TITLES.get(group_key, group_key)))
        for f in items:
            tag = c(f.severity, f"[{f.severity:<8}]")
            print(f"  {tag} {c('BOLD', f.title)}")
            print(f"             {f.summary}")
            show_details = f.severity in ("CRITICAL", "HIGH", "WARN", "SKIP") or verbose or f.id in ("gh.visibility", "gh.manual")
            if show_details and f.details:
                shown = f.details if verbose or f.id == "gh.manual" else f.details[:max_term_details]
                for line in shown:
                    print(c("DIM", f"               • {line}"))
                hidden = len(f.details) - len(shown)
                if hidden > 0:
                    print(c("DIM", f"               ... (+{hidden} mục nữa — xem đầy đủ trong báo cáo HTML hoặc chạy --verbose)"))
            if f.severity in ("CRITICAL", "HIGH", "WARN", "SKIP") and f.how_to_check:
                print(f"             {c('DIM', 'Cách xử lý:')} {f.how_to_check}")
            if f.severity in ("CRITICAL", "HIGH", "WARN") and f.fix_cmds:
                for cmd in (f.fix_cmds if verbose else f.fix_cmds[:2]):
                    print(f"             {c('INFO', '$')} {cmd}")
    print()


def _detail_html(finding: Finding, detail: str) -> str:
    if finding.id == "gh.manual":
        label, sep, link = detail.partition(" · ")
        if sep and re.fullmatch(r"https://github\.com/settings/[a-z/-]+", link):
            return f'<a href="{link}" target="_blank" rel="noopener noreferrer">{html.escape(label)} ↗</a>'
    return f"<code>{html.escape(detail)}</code>"


def render_html(findings: list[Finding], meta: dict) -> str:
    """Sinh file HTML tự chứa hoàn toàn (escape toàn bộ nội dung để chống XSS, có nút Copy lệnh)."""
    counts = Counter(f.severity for f in findings)
    ordered = sort_findings(findings)
    e = html.escape

    cards_html: list[str] = []
    for f in ordered:
        details_html = ""
        if f.details:
            li = "".join(f"<li>{_detail_html(f, d)}</li>" for d in f.details)
            ul = f'<ul class="details">{li}</ul>'
            # Thu gọn sẵn mục INFO/OK hoặc danh sách dài (> 6 dòng) cho thoáng mắt
            if f.severity in ("INFO", "OK") or len(f.details) > 6:
                open_attr = " open" if f.severity in ("CRITICAL", "HIGH") else ""
                details_html = f'<details class="fold"{open_attr}><summary>Xem chi tiết ({len(f.details)} mục)</summary>{ul}</details>'
            else:
                details_html = ul

        why_html = f'<p class="meta"><b>Vì sao đáng chú ý:</b> {e(f.why)}</p>' if f.why else ""
        fix_html = f'<p class="meta"><b>Cách kiểm / xử lý:</b> {e(f.how_to_check)}</p>' if f.how_to_check else ""

        cmds_html = ""
        if f.fix_cmds:
            rows = []
            for cmd in f.fix_cmds:
                rows.append(
                    f'<div class="cmd-row">'
                    f'<code class="cmd-text">{e(cmd)}</code>'
                    f'<button type="button" class="copy-btn" data-cmd="{e(cmd, quote=True)}">Copy</button>'
                    f'</div>'
                )
            cmds_html = f'<div class="cmd-box"><div class="cmd-label">Lệnh gợi ý (copy chạy thủ công, tool không tự sửa máy):</div>{"".join(rows)}</div>'

        cards_html.append(
            f'<article class="card sev-{e(f.severity)}" data-sev="{e(f.severity)}" data-group="{e(f.group)}">'
            f'<div class="card-head">'
            f'<span class="badge {e(f.severity)}">{e(f.severity)}</span>'
            f'<span class="grp">{e(GROUP_TITLES.get(f.group, f.group))}</span>'
            f'</div>'
            f'<h3>{e(f.title)}</h3>'
            f'<p class="summary">{e(f.summary)}</p>'
            f'{details_html}{why_html}{fix_html}{cmds_html}'
            f'</article>'
        )

    pills = "".join(
        f'<button type="button" class="pill {sev}" data-filter="{sev}">{sev} ({counts.get(sev, 0)})</button>'
        for sev in SEVERITIES
    )

    return f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sec-Audit Report — {e(meta['hostname'])}</title>
<style>
  :root {{
    --bg:#0d1117; --card:#161b22; --line:#2a313c; --text:#e6edf3; --muted:#8b949e;
    --crit:#ff4d4f; --high:#ff7875; --warn:#f2b84b; --info:#58a6ff; --ok:#3fb950; --skip:#6e7681;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
  .wrap {{ max-width:1040px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; font-size:20px; }}
  .sub {{ color:var(--muted); margin-bottom:18px; font-size:13px; }}
  .toolbar {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:18px; }}
  .pill {{ border:1px solid var(--line); background:var(--card); color:var(--text); padding:6px 12px; border-radius:999px; cursor:pointer; font-size:12px; font-weight:600; }}
  .pill.active {{ border-color:#58a6ff; background:#1f2d3d; }}
  .search {{ margin-left:auto; min-width:220px; padding:7px 12px; border-radius:8px; border:1px solid var(--line); background:var(--card); color:var(--text); }}
  .card {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:10px; padding:14px 16px; margin-bottom:12px; overflow-wrap:anywhere; }}
  .sev-CRITICAL {{ border-left-color:var(--crit); }}
  .sev-HIGH {{ border-left-color:var(--high); }}
  .sev-WARN {{ border-left-color:var(--warn); }}
  .sev-INFO {{ border-left-color:var(--info); }}
  .sev-OK {{ border-left-color:var(--ok); }}
  .sev-SKIP {{ border-left-color:var(--skip); }}
  .card-head {{ display:flex; align-items:center; gap:10px; margin-bottom:6px; }}
  .badge {{ padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; color:#0d1117; }}
  .badge.CRITICAL {{ background:var(--crit); color:#fff; }}
  .badge.HIGH {{ background:var(--high); }}
  .badge.WARN {{ background:var(--warn); }}
  .badge.INFO {{ background:var(--info); }}
  .badge.OK {{ background:var(--ok); }}
  .badge.SKIP {{ background:var(--skip); color:#fff; }}
  .grp {{ color:var(--muted); font-size:12px; }}
  h3 {{ margin:0 0 6px; font-size:15px; }}
  .summary {{ margin:0 0 8px; }}
  .meta {{ margin:6px 0 0; color:var(--muted); font-size:13px; }}
  .meta b {{ color:var(--text); }}
  .fold {{ margin:8px 0; }}
  .fold summary {{ cursor:pointer; color:var(--info); font-size:13px; user-select:none; }}
  .details {{ margin:8px 0; padding-left:18px; }}
  .details a {{ color:var(--info); }}
  .details li {{ margin:3px 0; word-break:break-word; }}
  .cmd-box {{ margin-top:10px; padding:10px 12px; border-radius:8px; background:#0b0f14; border:1px solid var(--line); }}
  .cmd-label {{ font-size:12px; color:var(--muted); margin-bottom:6px; }}
  .cmd-row {{ display:flex; align-items:center; gap:10px; justify-content:space-between; padding:6px 8px; border-radius:6px; background:#121820; margin-top:6px; }}
  .cmd-text {{ word-break:break-all; color:#79c0ff; }}
  .copy-btn {{ flex:0 0 auto; border:1px solid var(--line); background:#21262d; color:var(--text); border-radius:6px; padding:4px 10px; font-size:12px; cursor:pointer; }}
  .copy-btn:hover {{ border-color:#58a6ff; }}
  .copy-btn.copied {{ border-color:var(--ok); color:var(--ok); }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; color:#c9d1d9; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Sec-Audit — Báo cáo Kiểm tra Bảo mật Máy tính</h1>
  <div class="sub">{e(meta['hostname'])} · {e(meta['os'])} · {e(meta['generated_at'])}<br>
  Báo cáo có thể chứa tên máy, tài khoản, địa chỉ mạng và đường dẫn. Kiểm tra kỹ trước khi chia sẻ.</div>
  <div class="toolbar">
    <button type="button" class="pill active" data-filter="ALL">Tất cả ({len(ordered)})</button>
    {pills}
    <input class="search" id="q" type="search" aria-label="Tìm trong báo cáo" placeholder="Lọc theo từ khoá…">
  </div>
  <div id="results" class="sub" role="status" aria-live="polite"></div>
  <div id="list">{''.join(cards_html)}</div>
</div>
<script>
  const pills = [...document.querySelectorAll('.pill')];
  const cards = [...document.querySelectorAll('.card')];
  const q = document.getElementById('q');
  const results = document.getElementById('results');
  let active = 'ALL';
  function apply() {{
    const needle = q.value.trim().toLowerCase();
    let shown = 0;
    for (const c of cards) {{
      const sevOk = active === 'ALL' || c.dataset.sev === active;
      const textOk = !needle || c.textContent.toLowerCase().includes(needle);
      c.style.display = sevOk && textOk ? '' : 'none';
      if (sevOk && textOk) shown++;
    }}
    results.textContent = shown ? 'Hiển thị ' + shown + ' / ' + cards.length + ' mục' : 'Không có mục phù hợp. Hãy đổi bộ lọc hoặc từ khoá.';
    for (const p of pills) p.setAttribute('aria-pressed', String(p.dataset.filter === active));
  }}
  for (const p of pills) {{
    p.addEventListener('click', () => {{
      active = p.dataset.filter;
      pills.forEach(x => x.classList.toggle('active', x === p));
      apply();
    }});
  }}
  q.addEventListener('input', apply);
  apply();

  async function copyText(text) {{
    try {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        await navigator.clipboard.writeText(text);
        return true;
      }}
    }} catch (e) {{}}
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {{ ok = document.execCommand('copy'); }} catch (e) {{}}
    document.body.removeChild(ta);
    return ok;
  }}

  for (const btn of document.querySelectorAll('.copy-btn')) {{
    btn.addEventListener('click', async () => {{
      const ok = await copyText(btn.dataset.cmd || '');
      if (ok) {{
        btn.textContent = 'Đã copy ✓';
        btn.classList.add('copied');
        setTimeout(() => {{
          btn.textContent = 'Copy';
          btn.classList.remove('copied');
        }}, 1500);
      }}
    }});
  }}
</script>
</body>
</html>
"""


def _write_private_file(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Tạo độc quyền để không ghi đè báo cáo khác hoặc đi theo liên kết có sẵn.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)


def write_html_report(path: Path, findings: list[Finding], meta: dict) -> None:
    _write_private_file(path, render_html(findings, meta))


def write_json_report(path: Path, findings: list[Finding], meta: dict) -> None:
    payload = {
        "meta": meta,
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }
    _write_private_file(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
