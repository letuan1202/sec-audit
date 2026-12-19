"""Nhóm 2: Kiểm tra điểm bám trụ, tự khởi động, cửa hậu (LaunchAgents, cron, shell rc, Registry, WMI, hosts, authorized_keys)."""

from __future__ import annotations

import ipaddress
import json
import os
import plistlib
import re
from pathlib import Path

from . import (
    Finding,
    HOME,
    IS_MAC,
    IS_WIN,
    limit_list,
    safe_read_bytes_status,
    run_cmd,
    run_powershell,
    safe_exists,
    safe_iterdir,
    safe_read_text,
    safe_read_text_status,
    shorten_home,
)

GROUP = "persistence"

# Mẫu lệnh nguy hiểm thường thấy trong persistence / shell hijacking
SUSPICIOUS_CMD_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("pipe_to_shell", re.compile(r"(?i)(?:curl|wget|fetch)\b[^\n|]{0,200}\|\s*(?:sh|bash|zsh|python3?)"), "CRITICAL"),
    ("eval_remote", re.compile(r"(?i)\beval\s+[\"`']?\$\(\s*(?:curl|wget)"), "CRITICAL"),
    ("base64_exec", re.compile(r"(?i)base64\s+(?:-d|-D|--decode)\b.*\|\s*(?:sh|bash|zsh|python3?|osascript)"), "CRITICAL"),
    ("dylib_or_ld_inject", re.compile(r"\b(?:DYLD_INSERT_LIBRARIES|LD_PRELOAD)\s*="), "CRITICAL"),
    ("sudo_hijack", re.compile(r"(?i)\b(?:alias\s+sudo=|function\s+sudo\b|sudo\s*\(\s*\))"), "CRITICAL"),
    ("win_encoded_or_lolbin", re.compile(r"(?i)(?:powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden)|mshta(?:\.exe)?\s+https?://|certutil(?:\.exe)?\s+.*-urlcache|regsvr32(?:\.exe)?\s+.*scrobj\.dll)"), "CRITICAL"),
    ("temp_path_exec", re.compile(r"(?i)(?:/tmp/|/private/tmp/|/var/tmp/|/users/shared/|\\temp\\|\\users\\public\\|\\downloads\\)"), "HIGH"),
]

SHELL_RC_FILES = (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile")
MAC_SHARED_ALLOWLIST = ("/users/shared/riot games/", "/users/shared/epic games/", "/users/shared/battle.net/")
TAILSCALE_NET = ipaddress.ip_network("100.64.0.0/10")


def is_tailscale_ip(ip_str: str) -> bool:
    """Kiểm tra IP thuộc dải CGNAT/Tailscale (100.64.0.0/10)."""
    try:
        return ipaddress.ip_address(ip_str.strip()) in TAILSCALE_NET
    except ValueError:
        return False


def is_builtin_wmi_subscription(filter_name: str, consumer_name: str, consumer_class: str) -> bool:
    """Bỏ qua WMI Event Subscription mặc định có sẵn của Windows (SCM Event Log)."""
    return (
        filter_name.strip().lower() == "scm event log filter"
        and consumer_name.strip().lower() == "scm event log consumer"
        and consumer_class.strip().lower() in ("nteventlogeventconsumer", "")
    )


def scan_text_for_suspicious_lines(text: str, source_label: str) -> list[tuple[str, str]]:
    """Quét từng dòng cấu hình shell/cron tìm lệnh tiêm mã độc (hàm thuần để unit test)."""
    hits: list[tuple[str, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for label, pattern, sev in SUSPICIOUS_CMD_PATTERNS:
            if pattern.search(stripped):
                hits.append((sev, f"{source_label}:{lineno} ({label})"))
                break
    return hits


def _check_launch_items_mac() -> list[Finding]:
    dirs = [
        HOME / "Library" / "LaunchAgents",
        Path("/Library/LaunchAgents"),
        Path("/Library/LaunchDaemons"),
    ]
    suspicious: list[str] = []
    third_party: list[str] = []
    missing_bin: list[str] = []
    blocked_dirs: list[str] = []
    max_sev = "OK"
    rank = {"OK": 0, "INFO": 1, "WARN": 2, "HIGH": 3, "CRITICAL": 4}

    for folder in dirs:
        entries, blocked = safe_iterdir(folder)
        if blocked:
            blocked_dirs.append(shorten_home(folder))
            continue
        plists = sorted(p for p in entries if p.suffix == ".plist")
        for plist_path in plists:
            label = plist_path.stem
            if label.startswith("com.apple."):
                continue
            try:
                raw, blocked = safe_read_bytes_status(plist_path, max_bytes=1_048_576)
                if blocked or raw is None:
                    blocked_dirs.append(shorten_home(plist_path))
                    continue
                data = plistlib.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError("plist")
            except Exception as exc:
                suspicious.append(f"{shorten_home(plist_path)}: không đọc được plist ({type(exc).__name__})")
                max_sev = max(max_sev, "WARN", key=lambda s: rank[s])
                continue

            prog = str(data.get("Program") or "")
            prog_args = data.get("ProgramArguments") or []
            if not prog and isinstance(prog_args, list) and prog_args:
                prog = str(prog_args[0])
            full_cmd = " ".join(str(x) for x in prog_args) if prog_args else str(prog or "")
            run_flags = []
            if data.get("RunAtLoad"):
                run_flags.append("RunAtLoad")
            if data.get("KeepAlive"):
                run_flags.append("KeepAlive")
            flag_str = f" [{','.join(run_flags)}]" if run_flags else ""

            row = f"{shorten_home(plist_path)}{flag_str}"
            third_party.append(row)

            # Kiểm tra lệnh nguy hiểm
            lower_cmd = full_cmd.lower()
            is_allowed_shared = any(p in lower_cmd for p in MAC_SHARED_ALLOWLIST)
            for name, pattern, sev in SUSPICIOUS_CMD_PATTERNS:
                if name == "temp_path_exec" and is_allowed_shared:
                    continue
                if pattern.search(full_cmd):
                    suspicious.append(f"[{name}] {row}")
                    if rank[sev] > rank[max_sev]:
                        max_sev = sev
                    break

            # Kiểm tra file thực thi còn tồn tại không
            if prog and prog.startswith("/") and not safe_exists(Path(prog)):
                missing_bin.append(f"{shorten_home(plist_path)} → thiếu tệp thực thi")

    findings: list[Finding] = []
    if suspicious:
        findings.append(Finding(
            id="persist.launch_suspicious",
            group=GROUP,
            title="LaunchAgent / LaunchDaemon có lệnh hoặc đường dẫn đáng ngờ",
            severity=max_sev,
            summary=f"Phát hiện {len(suspicious)} mục tự chạy ngầm khớp dấu hiệu nguy hiểm.",
            details=limit_list(suspicious, 25),
            why="LaunchAgents và LaunchDaemons là chỗ phổ biến nhất mà mã độc macOS dùng để tự chạy lại sau mỗi lần mở máy.",
            how_to_check="Mở đọc file `.plist` tương ứng; nếu không thuộc phần mềm bạn cài thì chạy `launchctl bootout` rồi xoá plist.",
        ))
    elif not third_party and blocked_dirs:
        findings.append(Finding(
            id="persist.launch_suspicious",
            group=GROUP,
            title="LaunchAgent / LaunchDaemon (tự chạy ngầm bên thứ 3)",
            severity="SKIP",
            summary=f"Không có quyền đọc: {', '.join(blocked_dirs)} (chạy trực tiếp trong Terminal của bạn để quét đủ).",
        ))
    else:
        note = f" (chưa đọc được {', '.join(blocked_dirs)})" if blocked_dirs else ""
        findings.append(Finding(
            id="persist.launch_suspicious",
            group=GROUP,
            title="LaunchAgent / LaunchDaemon (tự chạy ngầm bên thứ 3)",
            severity="INFO" if third_party else "OK",
            summary=f"Không thấy lệnh nguy hiểm rõ ràng. Có {len(third_party)} mục ngoài Apple đang đăng ký tự chạy{note}.",
            details=limit_list(third_party, 30),
            why="Rà nhanh danh sách này giúp bạn phát hiện app đã gỡ hoặc phần mềm lạ vẫn còn chạy ngầm.",
            how_to_check="Nếu thấy tên hãng lạ trong danh sách trên, mở file `.plist` tương ứng để kiểm tra nguồn gốc.",
        ))

    if missing_bin:
        findings.append(Finding(
            id="persist.launch_orphan",
            group=GROUP,
            title="LaunchAgent / LaunchDaemon trỏ tới tệp không còn tồn tại",
            severity="INFO",
            summary=f"Có {len(missing_bin)} mục rác còn sót sau khi gỡ app.",
            details=limit_list(missing_bin, 15),
            how_to_check="Không nhất thiết là mã độc, nhưng nên kiểm tra và dọn cho sạch hệ thống.",
        ))

    return findings


def _check_cron_and_shell_mac() -> list[Finding]:
    findings: list[Finding] = []

    # Crontab user
    code, out, err = run_cmd(["crontab", "-l"], timeout=6)
    if code == 0 and out.strip():
        active_lines = [l.strip() for l in out.splitlines() if l.strip() and not l.strip().startswith("#")]
        if active_lines:
            sus = scan_text_for_suspicious_lines(out, "crontab")
            sev = "CRITICAL" if any(s == "CRITICAL" for s, _ in sus) else ("HIGH" if sus else "WARN")
            findings.append(Finding(
                id="persist.crontab",
                group=GROUP,
                title="Tác vụ hẹn giờ (crontab) đang kích hoạt",
                severity=sev,
                summary=f"Phát hiện {len(active_lines)} dòng cron đang chạy định kỳ" + (f" ({len(sus)} dòng đáng ngờ)." if sus else "."),
                details=limit_list([detail for _, detail in sus], 20),
                why="Mã độc hay cài cron job để tải lại payload hoặc gửi dữ liệu định kỳ ngay cả khi bạn đã tắt tiến trình.",
                how_to_check="Chạy `crontab -l` để xem toàn bộ; nếu không phải lịch bạn tự đặt thì xoá bằng `crontab -e`.",
            ))
        else:
            findings.append(Finding("persist.crontab", GROUP, "Tác vụ hẹn giờ (crontab)", "OK", "Crontab không có dòng kích hoạt."))
    elif "no crontab" in err.lower():
        findings.append(Finding("persist.crontab", GROUP, "Tác vụ hẹn giờ (crontab)", "OK", "Không có crontab của user."))
    else:
        findings.append(Finding("persist.crontab", GROUP, "Tác vụ hẹn giờ (crontab)", "SKIP", f"Không kiểm được crontab (mã {code})."))

    # Shell startup files
    shell_hits: list[str] = []
    shell_blocked: list[str] = []
    shell_read = 0
    max_sev = "OK"
    rank = {"OK": 0, "WARN": 1, "HIGH": 2, "CRITICAL": 3}
    for name in SHELL_RC_FILES:
        path = HOME / name
        content, blocked = safe_read_text_status(path)
        if blocked:
            shell_blocked.append(f"~/{name}")
            continue
        if not content:
            continue
        shell_read += 1
        for sev, detail in scan_text_for_suspicious_lines(content, f"~/{name}"):
            shell_hits.append(detail)
            if rank[sev] > rank[max_sev]:
                max_sev = sev

    if shell_hits:
        findings.append(Finding(
            id="persist.shell_rc",
            group=GROUP,
            title="File khởi động shell (~/.zshrc, ~/.bashrc…) có dòng đáng ngờ",
            severity=max_sev,
            summary=f"Phát hiện {len(shell_hits)} dòng khớp mẫu tiêm lệnh / giả mạo sudo / tải script.",
            details=limit_list(shell_hits, 20),
            why="Kẻ tấn công hay chèn lệnh ẩn vào `.zshrc` hoặc đặt `alias sudo=...` để đánh cắp mật khẩu máy mỗi khi bạn mở Terminal.",
            how_to_check="Mở đúng file và dòng được liệt kê để kiểm tra xem có phải lệnh bạn tự thêm không.",
        ))
    elif shell_blocked:
        findings.append(Finding(
            id="persist.shell_rc",
            group=GROUP,
            title="File khởi động shell (~/.zshrc, ~/.zprofile, ~/.bashrc…)",
            severity="SKIP",
            summary=f"Đã đọc {shell_read} tệp. Chưa kiểm tra được {', '.join(shell_blocked)}.",
        ))
    else:
        findings.append(Finding(
            id="persist.shell_rc",
            group=GROUP,
            title="File khởi động shell (~/.zshrc, ~/.zprofile, ~/.bashrc…)",
            severity="OK",
            summary=f"Đã quét {shell_read} file khởi động shell: không thấy dấu hiệu chèn `curl|sh`, `base64 -d`, `DYLD_INSERT_LIBRARIES` hay giả mạo `sudo`.",
        ))

    return findings


def _check_persistence_win() -> list[Finding]:
    findings: list[Finding] = []

    # 1. Registry Run / RunOnce + Winlogon
    ps_reg = r"""
    $items = @()
    $paths = @(
      'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
      'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($p in $paths) {
      if (Test-Path $p) {
        $props = Get-ItemProperty $p
        $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object {
          $items += [PSCustomObject]@{ Key=$p; Name=$_.Name; Value=[string]$_.Value }
        }
      }
    }
    $wl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    [PSCustomObject]@{
      Run=$items
      Shell=[string]$wl.Shell
      Userinit=[string]$wl.Userinit
    } | ConvertTo-Json -Depth 4 -Compress
    """
    code, out, _ = run_powershell(ps_reg, timeout=20)
    try:
        data = json.loads(out) if code == 0 and out.strip() else None
    except ValueError:
        data = None
    if not isinstance(data, dict) or "Run" not in data:
        findings.append(Finding("persist.win_reg", GROUP, "Registry Run & Winlogon", "SKIP", "Không đọc được dữ liệu Registry."))
    else:
        run_items = data.get("Run") or []
        if isinstance(run_items, dict):
            run_items = [run_items]
        sus_reg: list[str] = []
        all_reg: list[str] = []
        for it in run_items:
            val = str(it.get("Value") or "")
            row = f"{it.get('Name')} ({it.get('Key')})"
            all_reg.append(row)
            if any(pat.search(val) for _, pat, _ in SUSPICIOUS_CMD_PATTERNS):
                sus_reg.append(row)

        shell_val = str(data.get("Shell") or "").strip()
        userinit_val = str(data.get("Userinit") or "").strip()
        if shell_val and shell_val.lower() != "explorer.exe":
            sus_reg.append("Winlogon Shell bị đổi")
        if userinit_val and "userinit.exe" not in userinit_val.lower():
            sus_reg.append("Winlogon Userinit bị đổi")

        if sus_reg:
            findings.append(Finding(
                id="persist.win_reg",
                group=GROUP,
                title="Registry Run / Winlogon có mục đáng ngờ",
                severity="CRITICAL",
                summary=f"Phát hiện {len(sus_reg)} mục tự khởi động đáng ngờ trong Registry.",
                details=limit_list(sus_reg, 25),
                why="Mã độc Windows cực hay ghi vào Registry Run hoặc sửa Winlogon Shell/Userinit để tự chạy mỗi khi đăng nhập.",
                how_to_check="Mở `regedit` hoặc Microsoft Sysinternals Autoruns để xác minh và gỡ mục lạ.",
            ))
        else:
            findings.append(Finding(
                id="persist.win_reg",
                group=GROUP,
                title="Registry Run / RunOnce & Winlogon",
                severity="INFO" if all_reg else "OK",
                summary=f"Winlogon bình thường; có {len(all_reg)} mục tự chạy trong Registry Run.",
                details=limit_list(all_reg, 25),
            ))

    # 2. Scheduled Tasks ngoài Microsoft + WMI Event Subscriptions (lấy tên gọn, không dump nguyên CimInstance)
    ps_tasks = r"""
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object {
      $acts = ($_.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join '; '
      [PSCustomObject]@{ Name=$_.TaskName; Path=$_.TaskPath; Action=$acts }
    }
    $wmi = Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | ForEach-Object {
      [PSCustomObject]@{
        FilterName=[string]$_.Filter.Name
        ConsumerName=[string]$_.Consumer.Name
        ConsumerClass=[string]$_.Consumer.CimClass.CimClassName
      }
    }
    [PSCustomObject]@{ Tasks=$tasks; Wmi=$wmi } | ConvertTo-Json -Depth 4 -Compress
    """
    code, out, _ = run_powershell(ps_tasks, timeout=25)
    if code == 0 and out.strip():
        try:
            data = json.loads(out)
        except ValueError:
            data = None
        if not isinstance(data, dict) or "Tasks" not in data or "Wmi" not in data:
            findings.append(Finding("persist.win_tasks", GROUP, "Scheduled Tasks và WMI", "SKIP", "Thiếu dữ liệu tác vụ hoặc WMI."))
            return findings
        tasks = data.get("Tasks") or []
        if isinstance(tasks, dict):
            tasks = [tasks]
        wmi = data.get("Wmi") or []
        if isinstance(wmi, dict):
            wmi = [wmi]

        sus_tasks: list[str] = []
        all_tasks: list[str] = []
        for t in tasks:
            act = str(t.get("Action") or "")
            row = f"{t.get('Path')}{t.get('Name')}"
            all_tasks.append(row)
            if any(pat.search(act) for _, pat, _ in SUSPICIOUS_CMD_PATTERNS):
                sus_tasks.append(row)

        if sus_tasks:
            findings.append(Finding(
                id="persist.win_tasks",
                group=GROUP,
                title="Scheduled Tasks ngoài Microsoft có lệnh đáng ngờ",
                severity="CRITICAL",
                summary=f"Phát hiện {len(sus_tasks)} tác vụ hẹn giờ khớp mẫu mã độc/LOLBin.",
                details=limit_list(sus_tasks, 20),
                why="Scheduled Task chạy PowerShell ẩn hoặc file từ Temp là cách ẩn mình phổ biến nhất trên Windows.",
                how_to_check="Mở Task Scheduler (`taskschd.msc`) để kiểm tra chi tiết và tắt/xoá tác vụ lạ.",
            ))
        else:
            findings.append(Finding(
                id="persist.win_tasks",
                group=GROUP,
                title="Scheduled Tasks ngoài Microsoft",
                severity="INFO" if all_tasks else "OK",
                summary=f"Không thấy tác vụ khớp mẫu nguy hiểm. Hiện có {len(all_tasks)} tác vụ bên thứ 3 đang bật.",
                details=limit_list(all_tasks, 25),
            ))

        custom_wmi: list[str] = []
        builtin_wmi_count = 0
        for x in wmi:
            if not isinstance(x, dict):
                continue
            fname = str(x.get("FilterName") or x.get("Filter") or "").strip()
            cname = str(x.get("ConsumerName") or x.get("Consumer") or "").strip()
            cclass = str(x.get("ConsumerClass") or "").strip()
            if is_builtin_wmi_subscription(fname, cname, cclass):
                builtin_wmi_count += 1
                continue
            suffix = f" ({cclass})" if cclass else ""
            custom_wmi.append(f"{fname} → {cname}{suffix}")

        if custom_wmi:
            findings.append(Finding(
                id="persist.win_wmi",
                group=GROUP,
                title="Phát hiện WMI Event Subscription lạ (điểm bám trụ nâng cao)",
                severity="HIGH",
                summary=f"Có {len(custom_wmi)} WMI Event Subscription ngoài mặc định trong root\\subscription.",
                details=limit_list(custom_wmi, 15),
                why="Người dùng thông thường gần như không bao giờ dùng WMI Event Subscription — đây là kỹ thuật ẩn backdoor không cần file (fileless persistence).",
                how_to_check="Kiểm tra chi tiết Consumer bằng lệnh PowerShell bên dưới hoặc mở Microsoft Sysinternals Autoruns.",
                fix_cmds=["Get-CimInstance -Namespace root\\subscription -ClassName __EventConsumer | Select-Object Name"],
            ))
        else:
            note = f" (chỉ có {builtin_wmi_count} mục SCM Event Log mặc định của Windows)." if builtin_wmi_count else "."
            findings.append(Finding("persist.win_wmi", GROUP, "WMI Event Subscriptions", "OK", f"Không có WMI Event Subscription lạ{note}"))

    else:
        findings.append(Finding("persist.win_tasks", GROUP, "Scheduled Tasks và WMI", "SKIP", "Không đọc được dữ liệu tác vụ và WMI."))

    return findings


def _check_hosts_and_authorized_keys() -> list[Finding]:
    findings: list[Finding] = []

    # 1. File hosts (chống DNS hijacking / lừa đảo ngân hàng / chặn antivirus update)
    hosts_path = Path(r"C:\Windows\System32\drivers\etc\hosts") if IS_WIN else Path("/etc/hosts")
    content = safe_read_text(hosts_path)
    if content is None:
        findings.append(Finding("persist.hosts", GROUP, "Tệp cấu hình hosts", "SKIP", f"Không đọc được {hosts_path}"))
    else:
        external_entries: list[str] = []
        tailscale_entries: list[str] = []
        local_entries: list[str] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            clean = line.split("#", 1)[0].strip()
            if not clean:
                continue
            parts = clean.split()
            if len(parts) < 2:
                continue
            ip, domains = parts[0], " ".join(parts[1:])
            if ip in ("127.0.0.1", "::1", "fe80::1%lo0", "255.255.255.255") and any(d in ("localhost", "broadcasthost") for d in parts[1:]):
                continue
            row = f"dòng {lineno}: {ip} → {domains}"
            if ip in ("127.0.0.1", "0.0.0.0", "::1"):
                local_entries.append(row)
            elif is_tailscale_ip(ip) or ".ts.net" in domains.lower():
                tailscale_entries.append(row)
            else:
                external_entries.append(row)

        if external_entries:
            findings.append(Finding(
                id="persist.hosts",
                group=GROUP,
                title="Tệp hosts có dòng trỏ tên miền sang IP bên ngoài",
                severity="WARN",
                summary=f"Có {len(external_entries)} dòng trỏ sang IP ngoài (cùng {len(tailscale_entries)} dòng Tailscale/VPN và {len(local_entries)} dòng local).",
                details=limit_list(external_entries + tailscale_entries + local_entries, 25),
                why="Mã độc hay sửa file hosts để chuyển hướng trang ngân hàng/đăng nhập sang server giả, hoặc chặn máy cập nhật antivirus.",
                how_to_check=f"Xem lại `{hosts_path}` xem các dòng IP ngoài có phải bạn tự thêm cho việc dev không.",
                fix_cmds=[f"notepad {hosts_path}" if IS_WIN else f"cat {hosts_path}"],
            ))
        else:
            extras: list[str] = []
            if tailscale_entries:
                extras.append(f"{len(tailscale_entries)} dòng Tailscale/VPN")
            if local_entries:
                extras.append(f"{len(local_entries)} dòng local dev")
            note = f" (có {', '.join(extras)})." if extras else "."
            findings.append(Finding(
                id="persist.hosts",
                group=GROUP,
                title="Tệp cấu hình hosts",
                severity="OK",
                summary=f"Không có dòng trỏ tên miền ra IP ngoài{note}",
                details=limit_list(tailscale_entries + local_entries, 15),
            ))

    # 2. ~/.ssh/authorized_keys (CHỈ đọc public keys, tuyệt đối không đụng private key)
    auth_keys = HOME / ".ssh" / "authorized_keys"
    try:
        has_auth_keys = auth_keys.is_file()
    except PermissionError:
        findings.append(Finding("persist.ssh_authorized_keys", GROUP, "SSH authorized_keys", "SKIP", "Không có quyền truy cập ~/.ssh/authorized_keys."))
        return findings
    except OSError:
        has_auth_keys = False

    if has_auth_keys:
        ak_text = safe_read_text(auth_keys)
        if ak_text is None:
            findings.append(Finding("persist.ssh_authorized_keys", GROUP, "SSH authorized_keys", "SKIP", "Không đọc được ~/.ssh/authorized_keys."))
        else:
            keys: list[str] = []
            for lineno, line in enumerate(ak_text.splitlines(), start=1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                kind = re.search(r"(?:^|\s)((?:ssh-|ecdsa-|sk-)[a-zA-Z0-9@.-]{1,64})\s", s)
                keys.append(f"Dòng {lineno} · {kind[1] if kind else 'Chưa rõ loại khoá'}")
            if keys:
                findings.append(Finding(
                    id="persist.ssh_authorized_keys",
                    group=GROUP,
                    title="Tệp ~/.ssh/authorized_keys có khoá cho phép SSH vào máy",
                    severity="WARN",
                    summary=f"Có {len(keys)} public key được phép đăng nhập SSH vào máy này.",
                    details=limit_list(keys, 20),
                    why="Kẻ tấn công hay lén chèn public key của họ vào authorized_keys để mở cửa hậu SSH dài hạn.",
                    how_to_check="Kiểm tra từng comment/key trong `~/.ssh/authorized_keys`; xoá ngay dòng nào không phải của bạn.",
                ))
            else:
                findings.append(Finding("persist.ssh_authorized_keys", GROUP, "SSH authorized_keys", "OK", "Tệp authorized_keys trống."))
    else:
        findings.append(Finding("persist.ssh_authorized_keys", GROUP, "SSH authorized_keys", "OK", "Không có tệp ~/.ssh/authorized_keys."))

    return findings


def run(fast: bool = False) -> list[Finding]:
    _ = fast
    if IS_MAC:
        return _check_launch_items_mac() + _check_cron_and_shell_mac() + _check_hosts_and_authorized_keys()
    if IS_WIN:
        return _check_persistence_win() + _check_hosts_and_authorized_keys()
    return [Finding("persist.os", GROUP, "Điểm bám trụ", "SKIP", "Chỉ hỗ trợ macOS và Windows.")]
