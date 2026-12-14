"""Nhóm 3: Soi độ sạch của ứng dụng, CLI tools, extension trình duyệt/IDE, gói dev và cấu hình AI/MCP."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

from . import (
    Finding,
    HOME,
    IS_MAC,
    IS_WIN,
    limit_list,
    redact_text,
    run_cmd,
    run_powershell,
    safe_is_dir,
    safe_is_file,
    safe_iterdir,
    safe_read_text,
    safe_read_text_status,
    shorten_home,
)
from .persistence import SUSPICIOUS_CMD_PATTERNS

GROUP = "tools"

# Các Store chính chủ của trình duyệt
TRUSTED_UPDATE_HOSTS = (
    "clients2.google.com",
    "edge.microsoft.com",
    "go-updater.brave.com",
    "brave-core-ext.s3.brave.com",
)

BROAD_HOST_PATTERNS = ("<all_urls>", "*://*/*", "http://*/*", "https://*/*")
HIGH_RISK_PERMS = {"debugger", "nativeMessaging", "proxy"}
MED_RISK_PERMS = {"cookies", "webRequestBlocking", "clipboardRead", "management", "privacy"}


def classify_extension_manifest(manifest: dict) -> tuple[str, list[str]]:
    """Đánh giá mức rủi ro của 1 browser extension từ manifest.json (hàm thuần để test)."""
    perms = set(str(p) for p in (manifest.get("permissions") or []) if isinstance(p, str))
    host_perms = set(str(p) for p in (manifest.get("host_permissions") or []) if isinstance(p, str))
    all_hosts = perms | host_perms
    has_broad_host = any(h in all_hosts for h in BROAD_HOST_PATTERNS)

    reasons: list[str] = []
    sev = "OK"
    rank = {"OK": 0, "INFO": 1, "WARN": 2, "HIGH": 3}

    def bump(level: str, reason: str) -> None:
        nonlocal sev
        reasons.append(reason)
        if rank[level] > rank[sev]:
            sev = level

    update_url = str(manifest.get("update_url") or "")
    update_host = urllib.parse.urlparse(update_url).hostname or "" if update_url else ""
    sideloaded = not update_url or not any(update_host.endswith(h) for h in TRUSTED_UPDATE_HOSTS)
    if sideloaded:
        bump("WARN", "cài ngoài Store chính chủ" if not update_url else f"update_url lạ ({update_host})")

    hi = sorted(perms & HIGH_RISK_PERMS)
    if hi:
        bump("HIGH", f"quyền cấp cao: {', '.join(hi)}")

    med = sorted(perms & MED_RISK_PERMS)
    if med and has_broad_host:
        bump("HIGH" if sideloaded else "WARN", f"quyền nhạy cảm ({', '.join(med)}) trên mọi trang web")
    elif med:
        bump("INFO", f"quyền nhạy cảm: {', '.join(med)}")

    return sev, reasons


def _resolve_ext_name(ver_dir: Path, raw_name: str) -> str:
    if not raw_name.startswith("__MSG_") or not raw_name.endswith("__"):
        return raw_name
    key = raw_name[6:-2]
    for loc in ("en", "en_US", "vi"):
        msg_file = ver_dir / "_locales" / loc / "messages.json"
        text = safe_read_text(msg_file)
        if not text:
            continue
        try:
            data = json.loads(text)
            for k, v in data.items():
                if k.lower() == key.lower() and isinstance(v, dict) and v.get("message"):
                    return str(v["message"])
        except ValueError:
            pass
    return raw_name


def _browser_roots() -> list[tuple[str, Path]]:
    if IS_MAC:
        base = HOME / "Library" / "Application Support"
        return [
            ("Chrome", base / "Google" / "Chrome"),
            ("Edge", base / "Microsoft Edge"),
            ("Brave", base / "BraveSoftware" / "Brave-Browser"),
            ("Arc", base / "Arc" / "User Data"),
            ("Chromium", base / "Chromium"),
        ]
    if IS_WIN:
        local = Path(os.environ.get("LOCALAPPDATA", str(HOME / "AppData" / "Local")))
        return [
            ("Chrome", local / "Google" / "Chrome" / "User Data"),
            ("Edge", local / "Microsoft" / "Edge" / "User Data"),
            ("Brave", local / "BraveSoftware" / "Brave-Browser" / "User Data"),
            ("Chromium", local / "Chromium" / "User Data"),
        ]
    return []


def _check_browser_extensions() -> list[Finding]:
    risky_high: list[str] = []
    risky_warn: list[str] = []
    total = 0
    seen: set[tuple[str, str]] = set()
    permission_blocked = False

    for browser, root in _browser_roots():
        root_entries, blocked = safe_iterdir(root)
        if blocked:
            permission_blocked = True
            continue
        profiles = [p for p in root_entries if safe_is_dir(p) and (p.name == "Default" or p.name.startswith("Profile "))]

        for prof in profiles:
            ext_root = prof / "Extensions"
            ext_dirs, ext_blocked = safe_iterdir(ext_root)
            if ext_blocked:
                permission_blocked = True
                continue
            for ext_dir in ext_dirs:
                if not safe_is_dir(ext_dir) or ext_dir.name == "Temp":
                    continue
                if (browser, ext_dir.name) in seen:
                    continue
                # Lấy phiên bản mới nhất
                ver_entries, _ = safe_iterdir(ext_dir)
                versions = sorted([v for v in ver_entries if safe_is_dir(v)], key=lambda p: p.name, reverse=True)
                if not versions:
                    continue
                ver_dir = versions[0]
                manifest_text = safe_read_text(ver_dir / "manifest.json")
                if not manifest_text:
                    continue
                try:
                    manifest = json.loads(manifest_text)
                except ValueError:
                    continue

                seen.add((browser, ext_dir.name))
                total += 1
                name = _resolve_ext_name(ver_dir, str(manifest.get("name") or ext_dir.name))
                sev, reasons = classify_extension_manifest(manifest)
                row = f"[{browser}/{prof.name}] {name} ({ext_dir.name}) — {'; '.join(reasons)}"
                if sev == "HIGH":
                    risky_high.append(row)
                elif sev == "WARN":
                    risky_warn.append(row)

    if total == 0 and permission_blocked:
        return [Finding("tools.browser_ext", GROUP, "Extension trình duyệt", "SKIP", "Không có quyền đọc thư mục trình duyệt (chạy ngoài sandbox hoặc cấp quyền đọc).")]

    if risky_high:
        return [Finding(
            id="tools.browser_ext",
            group=GROUP,
            title="Extension trình duyệt có quyền rất cao hoặc cài ngoài Store",
            severity="HIGH",
            summary=f"Quét {total} extension: {len(risky_high)} mức CAO, {len(risky_warn)} mức CẢNH BÁO.",
            details=limit_list(risky_high + risky_warn, 25),
            why="Extension độc hại có quyền `debugger`/`cookies`/`<all_urls>`/`nativeMessaging` có thể đánh cắp toàn bộ phiên đăng nhập web (kể cả HttpOnly cookie qua debugger).",
            how_to_check="Mở `chrome://extensions` (hoặc `edge://extensions`), rà từng extension trong danh sách và gỡ bỏ ngay cái nào không nhận ra.",
        )]
    if risky_warn:
        return [Finding(
            id="tools.browser_ext",
            group=GROUP,
            title="Extension trình duyệt có quyền rộng / cài ngoài Store",
            severity="WARN",
            summary=f"Quét {total} extension: không có mức CAO, có {len(risky_warn)} mục cần rà lại.",
            details=limit_list(risky_warn, 25),
            why="Extension đọc cookie/clipboard trên mọi trang web dễ bị lợi dụng nếu tác giả bán lại extension cho bên thứ 3.",
            how_to_check="Mở `chrome://extensions` để giới hạn 'Site access' về 'On click' hoặc gỡ cái không dùng.",
        )]
    return [Finding("tools.browser_ext", GROUP, "Extension trình duyệt", "OK", f"Đã quét {total} extension trình duyệt: không thấy cái nào có quyền quá nhạy cảm hoặc cài ngoài Store.")]


def _check_ide_extensions() -> list[Finding]:
    ide_dirs = [
        ("VS Code", HOME / ".vscode" / "extensions"),
        ("Cursor", HOME / ".cursor" / "extensions"),
        ("Windsurf", HOME / ".windsurf" / "extensions"),
        ("Antigravity", HOME / ".antigravity" / "extensions"),
    ]
    sideloaded: list[str] = []
    blocked_ides: list[str] = []
    total = 0

    for ide_name, root in ide_dirs:
        raw_entries, blocked = safe_iterdir(root)
        if blocked:
            blocked_ides.append(ide_name)
            continue
        entries = [p for p in raw_entries if safe_is_dir(p) and not p.name.startswith(".")]
        for ext_dir in entries:
            pkg_text = safe_read_text(ext_dir / "package.json")
            if not pkg_text:
                continue
            try:
                pkg = json.loads(pkg_text)
            except ValueError:
                continue
            total += 1
            meta = pkg.get("__metadata")
            has_vsix = safe_is_file(ext_dir / ".vsixmanifest")
            if not isinstance(meta, dict) and not has_vsix:
                sideloaded.append(f"[{ide_name}] {pkg.get('name', ext_dir.name)} v{pkg.get('version', '?')} (không có metadata Marketplace — cài thủ công/sideload)")

    if total == 0 and blocked_ides:
        return [Finding("tools.ide_ext", GROUP, "Extension IDE (VS Code / Cursor / Windsurf / Antigravity)", "SKIP", f"Không có quyền đọc thư mục extension của: {', '.join(blocked_ides)}.")]

    if sideloaded:
        return [Finding(
            id="tools.ide_ext",
            group=GROUP,
            title="Extension IDE (VS Code / Cursor…) cài ngoài Marketplace",
            severity="WARN",
            summary=f"Quét {total} extension IDE: có {len(sideloaded)} extension không có metadata Marketplace.",
            details=limit_list(sideloaded, 20),
            why="Extension IDE chạy toàn quyền bằng tài khoản của bạn (đọc được mọi repo và biến môi trường).",
            how_to_check="Xác nhận extension đó do bạn tự build/cài; nếu không rõ nguồn gốc thì xoá khỏi thư mục extensions.",
        )]
    return [Finding("tools.ide_ext", GROUP, "Extension IDE (VS Code / Cursor / Windsurf / Antigravity)", "OK", f"Đã quét {total} extension IDE: không thấy extension cài lậu ngoài Marketplace.")]


def _check_apps_and_cli_mac(fast: bool) -> list[Finding]:
    findings: list[Finding] = []

    # 1. CLI binaries trong ~/.local/bin và /usr/local/bin
    cli_dirs = [HOME / ".local" / "bin", Path("/usr/local/bin")]
    cli_suspicious: list[str] = []
    cli_custom: list[str] = []
    cli_blocked: list[str] = []
    for folder in cli_dirs:
        raw_entries, blocked = safe_iterdir(folder)
        if blocked:
            cli_blocked.append(shorten_home(folder))
            continue
        entries = sorted(raw_entries)
        for p in entries:
            if p.name.startswith("."):
                continue
            try:
                is_link = p.is_symlink()
                target = str(os.readlink(p)) if is_link else ""
                if is_link and ("/opt/homebrew/" in target or "/usr/local/Cellar/" in target or "/Applications/" in target):
                    continue
                if p.is_file():
                    size = p.stat().st_size
                    label = f"{shorten_home(p)}" + (f" -> {shorten_home(target)}" if is_link else f" ({size // 1024} KB)")
                    cli_custom.append(label)
                    # Nếu là script nhỏ (<= 64KB), rà mẫu lệnh nguy hiểm
                    if size <= 65_536:
                        with p.open("rb") as f:
                            head = f.read(2)
                        if head == b"#!":
                            txt = safe_read_text(p, max_bytes=65_536) or ""
                            for pat_name, pat, _ in SUSPICIOUS_CMD_PATTERNS:
                                if pat.search(txt):
                                    cli_suspicious.append(f"{shorten_home(p)} (khớp {pat_name})")
                                    break
            except OSError:
                continue

    if cli_suspicious:
        findings.append(Finding(
            id="tools.cli_bins",
            group=GROUP,
            title="Script / tool trong ~/.local/bin hoặc /usr/local/bin có mẫu lệnh đáng ngờ",
            severity="HIGH",
            summary=f"Phát hiện {len(cli_suspicious)} script đáng ngờ trong PATH cá nhân.",
            details=limit_list(cli_suspicious, 20),
            why="File nằm trong PATH ưu tiên cao (`~/.local/bin`, `/usr/local/bin`) có thể giả mạo lệnh hệ thống như `git`, `ssh`, `sudo`.",
            how_to_check="Mở đọc nội dung từng file script được báo để kiểm tra nguồn gốc.",
        ))
    else:
        note = f" (chưa đọc được {', '.join(cli_blocked)})" if cli_blocked else ""
        findings.append(Finding(
            id="tools.cli_bins",
            group=GROUP,
            title="CLI tools trong ~/.local/bin & /usr/local/bin (ngoài Homebrew)",
            severity="INFO" if cli_custom else ("SKIP" if cli_blocked else "OK"),
            summary=f"Không thấy script chứa mẫu mã độc. Có {len(cli_custom)} tool cài riêng trong PATH{note}.",
            details=limit_list(cli_custom, 25),
            how_to_check="Lướt nhanh danh sách xem có binary lạ nào bạn không nhớ đã cài không.",
        ))

    # 2. Chữ ký số của ứng dụng .app (bỏ qua nếu --fast)
    if fast:
        findings.append(Finding("tools.app_codesign", GROUP, "Chữ ký số ứng dụng (/Applications)", "SKIP", "Đã bỏ qua do chạy chế độ --fast."))
        return findings

    app_dirs = [Path("/Applications"), HOME / "Applications"]
    bad_apps: list[str] = []
    adhoc_apps: list[str] = []
    checked = 0
    for adir in app_dirs:
        raw_apps, _ = safe_iterdir(adir)
        apps = sorted([p for p in raw_apps if p.suffix == ".app"])
        for app in apps:
            checked += 1
            code, _, err = run_cmd(["codesign", "-v", str(app)], timeout=8)
            if code != 0:
                reason = (err.strip().splitlines()[-1] if err.strip() else "invalid signature")[:120]
                bad_apps.append(f"{shorten_home(app)} — {reason}")
                continue
            code2, _, err2 = run_cmd(["codesign", "-dv", str(app)], timeout=5)
            if code2 == 0 and "Signature=adhoc" in err2:
                adhoc_apps.append(f"{shorten_home(app)} (chữ ký ad-hoc, không có chứng chỉ Developer ID)")

    if bad_apps:
        first_app = bad_apps[0].split(" — ", 1)[0]
        findings.append(Finding(
            id="tools.app_codesign",
            group=GROUP,
            title="Ứng dụng có chữ ký số bị lỗi / bị chỉnh sửa",
            severity="HIGH",
            summary=f"Kiểm tra {checked} app: {len(bad_apps)} app lỗi chữ ký số, {len(adhoc_apps)} app ký ad-hoc.",
            details=limit_list(bad_apps + adhoc_apps, 25),
            why="App bị hỏng chữ ký số có thể là bản crack/đã bị chỉnh sửa mã thực thi sau khi ký — nguồn lây infostealer phổ biến nhất trên macOS.",
            how_to_check="Kiểm chi tiết chữ ký từng app bên dưới; gỡ và tải lại từ trang chủ nếu không phải app tự build hoặc game tự cập nhật.",
            fix_cmds=[f'codesign -dv --verbose=2 "{first_app}"'],
        ))
    elif adhoc_apps:
        findings.append(Finding(
            id="tools.app_codesign",
            group=GROUP,
            title="Ứng dụng ký ad-hoc (không có Developer ID Apple)",
            severity="WARN",
            summary=f"Kiểm tra {checked} app: tất cả hợp lệ, có {len(adhoc_apps)} app ký ad-hoc (thường là app open-source hoặc tự build).",
            details=limit_list(adhoc_apps, 20),
            how_to_check="Xác nhận các app này là công cụ mã nguồn mở bạn chủ động cài (vd từ GitHub/Homebrew).",
        ))
    else:
        findings.append(Finding("tools.app_codesign", GROUP, "Chữ ký số ứng dụng (/Applications)", "OK", f"Toàn bộ {checked} ứng dụng đều có chữ ký số hợp lệ."))

    return findings


def _check_apps_win(fast: bool) -> list[Finding]:
    if fast:
        return [Finding("tools.win_signatures", GROUP, "Chữ ký số file thực thi đang chạy (Windows)", "SKIP", "Đã bỏ qua do chế độ --fast.")]
    ps = r"""
    $paths = Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -notlike 'C:\Windows\*' } |
      Select-Object -ExpandProperty ExecutablePath -Unique
    $res = foreach ($p in $paths) {
      if (Test-Path $p) {
        $sig = Get-AuthenticodeSignature $p -ErrorAction SilentlyContinue
        [PSCustomObject]@{ Path=$p; Status=[string]$sig.Status; Signer=[string]$sig.SignerCertificate.Subject }
      }
    }
    $res | ConvertTo-Json -Depth 3 -Compress
    """
    code, out, err = run_powershell(ps, timeout=30)
    if code != 0:
        return [Finding("tools.win_signatures", GROUP, "Chữ ký số tiến trình ngoài Windows", "SKIP", f"Không kiểm được Authenticode: {err.strip()}")]

    try:
        rows = json.loads(out) if out.strip() else []
        if isinstance(rows, dict):
            rows = [rows]
    except ValueError:
        return [Finding("tools.win_signatures", GROUP, "Chữ ký số tiến trình ngoài Windows", "SKIP", "Output không hợp lệ.")]

    unsigned = [f"{r.get('Path')} ({r.get('Status')})" for r in rows if r.get("Status") != "Valid"]
    if unsigned:
        first_file = str(next((r.get("Path") for r in rows if r.get("Status") != "Valid" and r.get("Path")), "<đường_dẫn_file>"))
        findings_out = [Finding(
            id="tools.win_signatures",
            group=GROUP,
            title="Tiến trình đang chạy KHÔNG có chữ ký số hợp lệ",
            severity="WARN",
            summary=f"Kiểm {len(rows)} tệp chạy ngoài C:\\Windows: có {len(unsigned)} tệp chưa ký hoặc sai chữ ký.",
            details=limit_list(unsigned, 25),
            why="Phần mềm chính thống trên Windows hầu hết đều có chữ ký số Authenticode; file chưa ký chạy ngầm (ngoài app open-source/dev) cần được xác minh kỹ.",
            how_to_check="Lấy mã hash SHA-256 bằng lệnh bên dưới và tra trên VirusTotal.",
            fix_cmds=[f'Get-FileHash "{first_file}" -Algorithm SHA256'],
        )]
        return findings_out
    return [Finding("tools.win_signatures", GROUP, "Chữ ký số tiến trình ngoài Windows", "OK", f"Toàn bộ {len(rows)} tệp thực thi ngoài Windows đều có chữ ký số hợp lệ.")]


def _check_npm_global() -> list[Finding]:
    code, out, _ = run_cmd(["npm", "root", "-g"], timeout=8)
    if code != 0 or not out.strip():
        return [Finding("tools.npm_global", GROUP, "Gói npm global", "SKIP", "Không tìm thấy npm trong PATH.")]

    root = Path(out.strip())
    root_entries, blocked = safe_iterdir(root)
    if blocked:
        return [Finding("tools.npm_global", GROUP, "Gói npm global", "SKIP", f"Không có quyền đọc {shorten_home(root)}")]
    if not safe_is_dir(root):
        return [Finding("tools.npm_global", GROUP, "Gói npm global", "OK", "Không có thư mục npm global.")]

    packages: list[Path] = []
    for entry in sorted(root_entries):
        if entry.name.startswith("."):
            continue
        if entry.name.startswith("@") and safe_is_dir(entry):
            sub_entries, _ = safe_iterdir(entry)
            for sub in sorted(sub_entries):
                if safe_is_dir(sub):
                    packages.append(sub)
        elif safe_is_dir(entry):
            packages.append(entry)

    sus_scripts: list[str] = []
    lifecycle_pkgs: list[str] = []
    for pkg_dir in packages:
        pkg_text = safe_read_text(pkg_dir / "package.json")
        if not pkg_text:
            continue
        try:
            pkg = json.loads(pkg_text)
        except ValueError:
            continue
        name = str(pkg.get("name") or pkg_dir.name)
        ver = str(pkg.get("version") or "?")
        scripts = pkg.get("scripts") or {}
        if not isinstance(scripts, dict):
            continue
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if not cmd or not isinstance(cmd, str):
                continue
            entry = f"{name}@{ver} [{hook}]: {redact_text(cmd[:120])}"
            lifecycle_pkgs.append(entry)
            if any(pat.search(cmd) for _, pat, _ in SUSPICIOUS_CMD_PATTERNS):
                sus_scripts.append(entry)

    if sus_scripts:
        return [Finding(
            id="tools.npm_global",
            group=GROUP,
            title="Gói npm global có install script nguy hiểm",
            severity="HIGH",
            summary=f"Quét {len(packages)} gói npm global: phát hiện {len(sus_scripts)} gói có script tải/thực thi đáng ngờ.",
            details=limit_list(sus_scripts, 20),
            why="Tấn công supply-chain trên npm thường chạy lệnh ẩn qua `postinstall` ngay khi cài đặt.",
            how_to_check="Kiểm tra nguồn gói trên npmjs.com và gỡ ngay nếu không dùng (`npm uninstall -g <tên>`).",
        )]
    return [Finding(
        id="tools.npm_global",
        group=GROUP,
        title="Gói npm global (kiểm tra install scripts)",
        severity="INFO" if lifecycle_pkgs else "OK",
        summary=f"Quét {len(packages)} gói npm global: không có install script chứa mẫu mã độc ({len(lifecycle_pkgs)} gói có postinstall/install thông thường).",
        details=limit_list(lifecycle_pkgs, 15),
    )]


def _sanitize_url_no_query(raw_url: str) -> str:
    """Chỉ giữ scheme://host:port/path, bỏ query/userinfo để không bao giờ lộ token."""
    try:
        u = urllib.parse.urlparse(raw_url)
        host = u.hostname or ""
        port = f":{u.port}" if u.port else ""
        return f"{u.scheme}://{host}{port}{u.path}"
    except ValueError:
        return "<invalid-url>"


def _check_ai_mcp_and_hooks() -> list[Finding]:
    """Rà cấu hình MCP & hooks AI — CHỈ lấy tên + command/URL (tuyệt đối KHÔNG đọc env/headers/token)."""
    items: list[str] = []
    suspicious: list[str] = []
    blocked_files: list[str] = []

    # 1. ~/.claude/settings.json (hooks)
    claude_settings = HOME / ".claude" / "settings.json"
    text, blocked = safe_read_text_status(claude_settings)
    if blocked:
        blocked_files.append(shorten_home(claude_settings))
    if text:
        try:
            data = json.loads(text)
            hooks = data.get("hooks") or {}
            if isinstance(hooks, dict):
                for event, entries in hooks.items():
                    for ent in (entries if isinstance(entries, list) else []):
                        for h in (ent.get("hooks") or [] if isinstance(ent, dict) else []):
                            cmd = str(h.get("command") or "") if isinstance(h, dict) else ""
                            if not cmd:
                                continue
                            row = f"[Claude Hook:{event}] {shorten_home(redact_text(cmd[:140]))}"
                            items.append(row)
                            if any(pat.search(cmd) for _, pat, _ in SUSPICIOUS_CMD_PATTERNS):
                                suspicious.append(row)
        except ValueError:
            pass

    # 2. JSON MCP configs (~/.claude.json, ~/.cursor/mcp.json)
    for label, path in (("Claude", HOME / ".claude.json"), ("Cursor", HOME / ".cursor" / "mcp.json")):
        raw, blocked = safe_read_text_status(path)
        if blocked:
            blocked_files.append(shorten_home(path))
            continue
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        servers = data.get("mcpServers") or {}
        if not isinstance(servers, dict):
            continue
        for sname, scfg in servers.items():
            if not isinstance(scfg, dict):
                continue
            if scfg.get("url"):
                target = _sanitize_url_no_query(str(scfg["url"]))
            else:
                cmd = str(scfg.get("command") or "")
                args = " ".join(str(a) for a in (scfg.get("args") or []))
                target = shorten_home(redact_text(f"{cmd} {args}".strip()[:140]))
            row = f"[{label} MCP: {sname}] → {target}"
            items.append(row)
            if any(pat.search(target) for _, pat, _ in SUSPICIOUS_CMD_PATTERNS):
                suspicious.append(row)

    # 3. ~/.codex/config.toml (chỉ đọc [mcp_servers.*] command/args/url, bỏ qua env/headers)
    codex_cfg = HOME / ".codex" / "config.toml"
    if tomllib is not None:
        raw, blocked = safe_read_text_status(codex_cfg)
        if blocked:
            blocked_files.append(shorten_home(codex_cfg))
        elif raw:
            try:
                data = tomllib.loads(raw)
                servers = data.get("mcp_servers") or {}
                if isinstance(servers, dict):
                    for sname, scfg in servers.items():
                        if not isinstance(scfg, dict):
                            continue
                        if scfg.get("url"):
                            target = _sanitize_url_no_query(str(scfg["url"]))
                        else:
                            cmd = str(scfg.get("command") or "")
                            args = " ".join(str(a) for a in (scfg.get("args") or []))
                            target = shorten_home(redact_text(f"{cmd} {args}".strip()[:140]))
                        items.append(f"[Codex MCP: {sname}] → {target}")
            except Exception:
                pass

    if suspicious:
        return [Finding(
            id="tools.ai_mcp",
            group=GROUP,
            title="Cấu hình AI MCP / Hook có lệnh đáng ngờ",
            severity="HIGH",
            summary=f"Tìm thấy {len(suspicious)} mục MCP/hook khớp mẫu nguy hiểm trong tổng {len(items)} mục.",
            details=limit_list(suspicious, 20),
            why="Hook hoặc MCP server chạy ngầm mỗi khi mở phiên AI có thể thực thi lệnh tuỳ ý bằng quyền của bạn.",
            how_to_check="Kiểm tra lại các file cấu hình AI tương ứng và gỡ MCP/hook không rõ nguồn gốc.",
        )]
    if items:
        return [Finding(
            id="tools.ai_mcp",
            group=GROUP,
            title="Kiểm kê MCP servers & AI Hooks (chỉ metadata, không đọc token)",
            severity="INFO",
            summary=f"Đang đăng ký {len(items)} MCP server / AI hook (không phát hiện mẫu lệnh độc hại).",
            details=limit_list(items, 25),
            how_to_check="Lướt nhanh xem mọi MCP server và hook đều là cái bạn chủ động cài.",
        )]
    if blocked_files:
        return [Finding("tools.ai_mcp", GROUP, "AI MCP & Hooks", "SKIP", f"Không có quyền đọc: {', '.join(blocked_files)} (chạy trực tiếp trong Terminal của bạn).")]
    return [Finding("tools.ai_mcp", GROUP, "AI MCP & Hooks", "OK", "Không thấy cấu hình MCP/hook nào hoặc chưa cài.")]


def run(fast: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if IS_MAC:
        findings.extend(_check_apps_and_cli_mac(fast=fast))
    elif IS_WIN:
        findings.extend(_check_apps_win(fast=fast))
    findings.extend(_check_browser_extensions())
    findings.extend(_check_ide_extensions())
    findings.extend(_check_npm_global())
    findings.extend(_check_ai_mcp_and_hooks())
    return findings
