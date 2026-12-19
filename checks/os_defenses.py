"""Nhóm 4: Lá chắn hệ điều hành, quyền riêng tư/Defender Exclusions, proxy, tài khoản, quyền tệp và tệp nhạy cảm để hớ."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

from . import (
    Finding,
    HOME,
    IS_MAC,
    IS_WIN,
    limit_list,
    run_cmd,
    run_powershell,
    safe_exists,
    safe_is_file,
    safe_iterdir,
    safe_read_text_status,
    shorten_home,
)

GROUP = "defenses"

SENSITIVE_NAME_RE = re.compile(
    r"(?i)(?:^\.env(?:\..+)?$|\.(?:pem|key|p12|pfx|ppk|kdbx)$|^id_(?:rsa|ed25519|ecdsa|dsa)$|^credentials\.json$|password|secret|private[_-]?key)"
)
SAFE_PUBLIC_SUFFIXES = (".pub", ".md", ".txt", ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".mov", ".mp4")


def _check_mac_core_defenses() -> list[Finding]:
    findings: list[Finding] = []

    # 1. SIP
    code, out, _ = run_cmd(["csrutil", "status"], timeout=6)
    if code == 0:
        if "enabled" in out.lower():
            findings.append(Finding("def.mac_sip", GROUP, "System Integrity Protection (SIP)", "OK", out.strip()))
        else:
            findings.append(Finding(
                "def.mac_sip", GROUP, "System Integrity Protection (SIP) đang TẮT", "CRITICAL", out.strip(),
                why="Tắt SIP khiến tiến trình/mã độc có thể sửa trực tiếp tệp hệ thống và tiêm mã vào tiến trình Apple.",
                how_to_check="Khởi động vào macOS Recovery rồi chạy `csrutil enable`.",
            ))

    # 2. Gatekeeper
    code, out, err = run_cmd(["spctl", "--status"], timeout=6)
    msg = (out or err).strip()
    if code == 0 and "assessments enabled" in msg.lower():
        findings.append(Finding("def.mac_gatekeeper", GROUP, "Gatekeeper (chặn app không rõ nguồn)", "OK", msg))
    elif "assessments disabled" in msg.lower():
        findings.append(Finding(
            "def.mac_gatekeeper", GROUP, "Gatekeeper đang TẮT", "HIGH", msg,
            why="Tắt Gatekeeper cho phép chạy ứng dụng tải từ Internet mà không kiểm tra chữ ký & notarization của Apple.",
            how_to_check="Bật lại bằng lệnh bên dưới hoặc tại System Settings → Privacy & Security.",
            fix_cmds=["sudo spctl --master-enable"],
        ))
    else:
        findings.append(Finding("def.mac_gatekeeper", GROUP, "Gatekeeper", "SKIP", "Không xác định được trạng thái Gatekeeper."))

    # 3. FileVault
    code, out, err = run_cmd(["fdesetup", "status"], timeout=6)
    msg = (out or err).strip()
    if code == 0 and "filevault is on" in msg.lower():
        findings.append(Finding("def.mac_filevault", GROUP, "FileVault (mã hoá ổ đĩa)", "OK", msg))
    elif "filevault is off" in msg.lower():
        findings.append(Finding(
            "def.mac_filevault", GROUP, "FileVault đang TẮT", "WARN", msg,
            why="Nếu mất máy, dữ liệu trên ổ chưa mã hoá có thể bị đọc trực tiếp.",
            how_to_check="Bật tại System Settings → Privacy & Security → FileVault.",
        ))
    else:
        findings.append(Finding("def.mac_filevault", GROUP, "FileVault (mã hoá ổ đĩa)", "SKIP", "Không xác định được trạng thái FileVault."))

    # 4. Application Firewall + Stealth Mode
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    code, out, _ = run_cmd([fw, "--getglobalstate"], timeout=6)
    _, out_stealth, _ = run_cmd([fw, "--getstealthmode"], timeout=6)
    if code == 0:
        enabled = "enabled" in out.lower()
        stealth = "enabled" in out_stealth.lower()
        if enabled:
            findings.append(Finding(
                "def.mac_firewall", GROUP, "Tường lửa macOS (Application Firewall)",
                "OK" if stealth else "INFO",
                f"Firewall đang BẬT; Stealth mode: {'BẬT' if stealth else 'TẮT'}.",
                how_to_check="" if stealth else "Có thể bật thêm Stealth Mode tại System Settings → Network → Firewall → Options để ẩn máy trước lệnh ping/scan LAN.",
            ))
        else:
            findings.append(Finding(
                "def.mac_firewall", GROUP, "Tường lửa macOS đang TẮT", "WARN",
                out.strip() or "Firewall is disabled.",
                why="Khi dùng Wi-Fi công cộng/quán cà phê, tắt tường lửa khiến các cổng mở trên máy dễ bị quét và truy cập.",
                how_to_check="Bật tại System Settings → Network → Firewall hoặc chạy 2 lệnh bên dưới (bật Firewall + Stealth Mode).",
                fix_cmds=[
                    "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
                    "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on",
                ],
            ))

    # 5. Remote services (SSH / Screen Sharing) — đọc không cần sudo qua launchctl
    code, out, _ = run_cmd(["launchctl", "print-disabled", "system"], timeout=8)
    if code == 0 and out:
        active_remote: list[str] = []
        checks = [
            ("com.openssh.sshd", "Remote Login (SSH Server)"),
            ("com.apple.screensharing", "Screen Sharing (VNC)"),
            ("com.apple.RemoteDesktop.agent", "Remote Management (ARD)"),
            ("com.apple.smbd", "File Sharing (SMB)"),
        ]
        for svc, label in checks:
            m = re.search(rf'"{re.escape(svc)}"\s*=>\s*(\w+)', out)
            # disabled => false nghĩa là dịch vụ đang được bật
            if m and m.group(1).lower() in ("false", "enabled"):
                active_remote.append(f"{label} ({svc})")
        if active_remote:
            rem_cmds: list[str] = []
            if any("com.openssh.sshd" in x for x in active_remote):
                rem_cmds.append("sudo systemsetup -setremotelogin off")
            findings.append(Finding(
                "def.mac_remote_svc", GROUP, "Dịch vụ chia sẻ / truy cập từ xa đang BẬT", "WARN",
                f"Đang bật {len(active_remote)} dịch vụ truy cập từ xa.",
                details=active_remote,
                why="Nếu bạn không cần SSH hay điều khiển màn hình vào máy Mac từ máy khác, bật sẵn các dịch vụ này làm tăng bề mặt bị tấn công.",
                how_to_check="Kiểm tra và tắt tại System Settings → General → Sharing.",
                fix_cmds=rem_cmds,
            ))
        else:
            findings.append(Finding("def.mac_remote_svc", GROUP, "Dịch vụ truy cập từ xa (SSH/Screen/File Sharing)", "OK", "Không có dịch vụ chia sẻ từ xa nào đang bật."))

    # 6. Proxy hệ thống (dấu hiệu MITM / ép traffic qua proxy lạ)
    code, out, _ = run_cmd(["scutil", "--proxy"], timeout=6)
    if code == 0 and out:
        active_proxies: list[str] = []
        for key in ("HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable"):
            if re.search(rf"{key}\s*:\s*1\b", out):
                active_proxies.append(key)
        if active_proxies:
            findings.append(Finding(
                "def.proxy", GROUP, "Đang bật Proxy hệ thống", "WARN",
                f"Phát hiện proxy đang bật: {', '.join(active_proxies)}.",
                why="Mã độc/adware hay bật proxy ẩn để nghe lén lưu lượng web; nếu là VPN/Charles/Proxyman bạn tự bật thì bình thường.",
                how_to_check="Kiểm tra tại System Settings → Network → Wi-Fi → Details → Proxies.",
            ))
        else:
            findings.append(Finding("def.proxy", GROUP, "Cấu hình Proxy hệ thống", "OK", "Không có proxy HTTP/HTTPS/SOCKS/PAC nào đang bật."))

    # 7. MDM / Profile quản lý thiết bị
    code, out, err = run_cmd(["profiles", "status", "-type", "enrollment"], timeout=6)
    msg = (out or err).strip()
    if code == 0 and msg:
        enrolled = "mdm enrollment: yes" in msg.lower() or "enrolled via dep: yes" in msg.lower()
        findings.append(Finding(
            "def.mac_mdm", GROUP, "Hồ sơ quản lý thiết bị (MDM / Profile)",
            "INFO" if enrolled else "OK",
            "Có đăng ký quản lý thiết bị." if enrolled else "Không thấy thông báo đã đăng ký quản lý thiết bị.",
            why="Profile MDM có quyền cài chứng chỉ CA gốc hoặc cấu hình từ xa; máy cá nhân không thuộc quản lý công ty thường không có MDM.",
            how_to_check="Xem chi tiết tại System Settings → General → Device Management (hoặc Profiles).",
        ))

    # 8. Admin accounts
    code, out, _ = run_cmd(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"], timeout=6)
    if code == 0 and out:
        members = [u for u in out.replace("GroupMembership:", "").split() if u != "root"]
        sev = "WARN" if len(members) > 1 else "OK"
        findings.append(Finding(
            "def.admins", GROUP, "Danh sách tài khoản có quyền Admin", sev,
            f"Các tài khoản Admin (ngoài root): {', '.join(members) or '(không có)'}.",
            why="Kẻ tấn công chiếm được máy đôi khi tạo thêm tài khoản admin ẩn để giữ quyền truy cập.",
            how_to_check="Kiểm tra tại System Settings → Users & Groups; đảm bảo mọi tài khoản đều là của bạn.",
        ))

    # 9. TCC Privacy (Screen Recording, Accessibility, Input Monitoring, Full Disk Access)
    tcc_paths = [
        HOME / "Library" / "Application Support" / "com.apple.TCC" / "TCC.db",
        Path("/Library/Application Support/com.apple.TCC/TCC.db"),
    ]
    tcc_services = {
        "kTCCServiceScreenCapture": "Quay màn hình (Screen Recording)",
        "kTCCServiceAccessibility": "Điều khiển máy (Accessibility)",
        "kTCCServiceListenEvent": "Đọc bàn phím (Input Monitoring)",
        "kTCCServiceSystemPolicyAllFiles": "Đọc toàn ổ (Full Disk Access)",
    }
    tcc_grants: list[str] = []
    tcc_readable = False
    for db_path in tcc_paths:
        if not safe_exists(db_path):
            continue
        try:
            q = "SELECT service, client FROM access WHERE auth_value = 2 AND service IN ({})".format(
                ",".join("?" for _ in tcc_services)
            )
            with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=3)) as conn:
                for service, client in conn.execute(q, list(tcc_services)):
                    tcc_grants.append(f"[{tcc_services.get(service, service)}] {client}")
                tcc_readable = True
        except (sqlite3.Error, OSError):
            continue

    if tcc_readable:
        findings.append(Finding(
            "def.mac_tcc", GROUP, "Ứng dụng đang có quyền nhạy cảm (TCC: Screen/Accessibility/Keylogger/FDA)",
            "INFO" if tcc_grants else "OK",
            f"Đọc được {len(tcc_grants)} quyền nhạy cảm đang được cấp.",
            details=limit_list(sorted(set(tcc_grants)), 30),
            why="Spyware / keylogger trên macOS bắt buộc phải có quyền Input Monitoring, Accessibility hoặc Screen Recording.",
            how_to_check="Rà nhanh danh sách trên và tắt app lạ tại System Settings → Privacy & Security.",
        ))
    else:
        findings.append(Finding(
            "def.mac_tcc", GROUP, "Quyền nhạy cảm macOS (Screen Recording / Accessibility / Input Monitoring)",
            "SKIP",
            "macOS khoá quyền đọc trực tiếp TCC.db (chỉ Terminal có Full Disk Access mới đọc được).",
            how_to_check="Mở thủ công System Settings → Privacy & Security → kiểm 4 mục: Accessibility, Input Monitoring, Screen Recording, Full Disk Access.",
        ))

    return findings


def _check_win_core_defenses() -> list[Finding]:
    findings: list[Finding] = []
    ps = r"""
    $def = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    $fw = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name,Enabled
    $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
    $rdp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
    $proxy = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name
    $bl = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue | Select-Object VolumeStatus,ProtectionStatus
    [PSCustomObject]@{
      Defender=@{
        RealTime=$def.RealTimeProtectionEnabled
        Tamper=$def.IsTamperProtected
        SigAge=$def.AntivirusSignatureAge
      }
      Exclusions=@{
        Readable=($null -ne $pref)
        Paths=@($pref.ExclusionPath | Where-Object { $_ })
        Procs=@($pref.ExclusionProcess | Where-Object { $_ })
        Exts=@($pref.ExclusionExtension | Where-Object { $_ })
      }
      Firewall=$fw
      UAC=$uac
      RDPDenied=$rdp
      Proxy=@{ Readable=($null -ne $proxy); Enable=$proxy.ProxyEnable; PAC=[bool]$proxy.AutoConfigURL }
      Admins=@($admins)
      BitLocker=$bl
    } | ConvertTo-Json -Depth 4 -Compress
    """
    code, out, _ = run_powershell(ps, timeout=25)
    if code != 0 or not out.strip():
        return [Finding("def.win", GROUP, "Lá chắn hệ thống Windows", "SKIP", f"Không kiểm được cấu hình Windows (mã {code}).")]

    try:
        data = json.loads(out)
    except ValueError:
        return [Finding("def.win", GROUP, "Lá chắn hệ thống Windows", "SKIP", "Output PowerShell không hợp lệ.")]

    # 1. Defender
    d = data.get("Defender") or {}
    if d.get("RealTime") is False:
        findings.append(Finding(
            "def.win_defender", GROUP, "Windows Defender Real-Time Protection đang TẮT", "CRITICAL",
            f"RealTime=False, TamperProtection={d.get('Tamper')}, SignatureAge={d.get('SigAge')} ngày.",
            why="Tắt Real-Time Protection khiến máy không còn lá chắn chặn mã độc tức thời (trừ khi bạn dùng antivirus khác thay thế).",
            how_to_check="Mở Windows Security → Virus & threat protection hoặc chạy lệnh PowerShell (Admin) bên dưới.",
            fix_cmds=["Set-MpPreference -DisableRealtimeMonitoring $false"],
        ))
    elif d.get("RealTime") is True:
        sig_age = d.get("SigAge")
        sev = "WARN" if isinstance(sig_age, int) and sig_age > 7 else "OK"
        findings.append(Finding(
            "def.win_defender", GROUP, "Windows Defender", sev,
            f"RealTime=BẬT, TamperProtection={d.get('Tamper')}, chữ ký virus cách đây {sig_age} ngày.",
        ))

    else:
        findings.append(Finding("def.win_defender", GROUP, "Windows Defender", "SKIP", "Không đọc được trạng thái bảo vệ theo thời gian thực."))

    # 2. Defender Exclusions
    excl = data.get("Exclusions") or {}
    excl_items = (
        [f"[Path] {x}" for x in (excl.get("Paths") or [])]
        + [f"[Process] {x}" for x in (excl.get("Procs") or [])]
        + [f"[Ext] {x}" for x in (excl.get("Exts") or [])]
    )
    if excl_items:
        findings.append(Finding(
            "def.win_exclusions", GROUP, "Windows Defender có danh sách loại trừ (Exclusions)", "HIGH",
            f"Phát hiện {len(excl_items)} mục bị loại trừ khỏi quét virus của Defender!",
            details=limit_list(excl_items, 25),
            why="Mã độc Windows cực hay tự thêm thư mục (vd C:\\Users\\Public, %TEMP%, ổ C:\\) hoặc file .exe vào Defender Exclusions để tránh bị diệt.",
            how_to_check="Mở Windows Security → Virus & threat protection → Manage settings → Exclusions và xoá ngay mục lạ.",
        ))
    elif excl.get("Readable"):
        findings.append(Finding("def.win_exclusions", GROUP, "Windows Defender Exclusions", "OK", "Không thấy mục loại trừ trong dữ liệu trả về."))
    else:
        findings.append(Finding("def.win_exclusions", GROUP, "Windows Defender Exclusions", "SKIP", "Không đọc được danh sách loại trừ."))

    # 3. Firewall
    fws = data.get("Firewall") or []
    if isinstance(fws, dict):
        fws = [fws]
    off_fw = [str(x.get("Name")) for x in fws if x.get("Enabled") in (False, 0)]
    if off_fw:
        findings.append(Finding(
            "def.win_fw", GROUP, "Windows Firewall bị tắt", "HIGH",
            f"Đang tắt trên profile: {', '.join(off_fw)}.",
            how_to_check="Bật lại tại Windows Security → Firewall & network protection hoặc chạy lệnh PowerShell (Admin) bên dưới.",
            fix_cmds=["Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"],
        ))
    elif fws and all(x.get("Enabled") in (True, 1) for x in fws):
        findings.append(Finding("def.win_fw", GROUP, "Windows Firewall", "OK", f"Tường lửa bật trên {len(fws)} cấu hình đã đọc."))
    else:
        findings.append(Finding("def.win_fw", GROUP, "Windows Firewall", "SKIP", "Chưa xác định trạng thái tường lửa."))

    # 4. UAC
    if data.get("UAC") == 0:
        findings.append(Finding("def.win_uac", GROUP, "UAC (User Account Control) đang TẮT", "HIGH", "EnableLUA = 0 — mọi ứng dụng tự động có quyền cao mà không hỏi."))
    elif data.get("UAC") == 1:
        findings.append(Finding("def.win_uac", GROUP, "UAC (User Account Control)", "OK", "UAC đang BẬT."))
    else:
        findings.append(Finding("def.win_uac", GROUP, "UAC (User Account Control)", "SKIP", "Chưa xác định trạng thái UAC."))

    # 5. RDP
    if data.get("RDPDenied") == 0:
        findings.append(Finding(
            "def.win_rdp", GROUP, "Remote Desktop (RDP) đang BẬT", "WARN",
            "fDenyTSConnections = 0 — máy đang cho phép kết nối RDP.",
            how_to_check="Tắt tại Settings → System → Remote Desktop hoặc chạy lệnh PowerShell (Admin) bên dưới.",
            fix_cmds=["Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name 'fDenyTSConnections' -Value 1"],
        ))
    elif data.get("RDPDenied") == 1:
        findings.append(Finding("def.win_rdp", GROUP, "Remote Desktop (RDP)", "OK", "RDP đang TẮT."))
    else:
        findings.append(Finding("def.win_rdp", GROUP, "Remote Desktop (RDP)", "SKIP", "Chưa xác định trạng thái RDP."))

    # 6. Proxy
    prx = data.get("Proxy") or {}
    if prx.get("Enable") == 1 or prx.get("PAC"):
        findings.append(Finding("def.proxy", GROUP, "Đang bật Proxy hệ thống", "WARN", "Có cấu hình proxy hoặc tập lệnh PAC.", why="Xác nhận cấu hình do bạn hoặc quản trị viên thiết lập."))
    elif prx.get("Readable"):
        findings.append(Finding("def.proxy", GROUP, "Cấu hình Proxy hệ thống", "OK", "Không có proxy hệ thống."))
    else:
        findings.append(Finding("def.proxy", GROUP, "Cấu hình Proxy hệ thống", "SKIP", "Không đọc được cấu hình proxy."))

    # 7. BitLocker
    bl = data.get("BitLocker")
    if isinstance(bl, dict) and bl.get("ProtectionStatus") is not None:
        if bl.get("ProtectionStatus") in (1, "On"):
            findings.append(Finding("def.win_bitlocker", GROUP, "BitLocker (ổ C:)", "OK", f"Đang bật ({bl.get('VolumeStatus')})."))
        else:
            findings.append(Finding("def.win_bitlocker", GROUP, "BitLocker (ổ C:) đang TẮT", "WARN", f"Trạng thái: {bl.get('VolumeStatus')}."))
    else:
        findings.append(Finding("def.win_bitlocker", GROUP, "BitLocker (ổ C:)", "SKIP", "Cần chạy Terminal với quyền Administrator để đọc trạng thái BitLocker."))

    # 8. Local Admins
    admins = data.get("Admins") or []
    if admins:
        findings.append(Finding("def.admins", GROUP, "Tài khoản nhóm Administrators", "INFO", f"Thành viên ({len(admins)}): {', '.join(str(a) for a in admins)}"))

    return findings


def _check_tls_environment() -> Finding:
    """Chỉ kiểm tra biến có ảnh hưởng đến phiên chạy hiện tại."""
    names = []
    if os.environ.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
        names.append("NODE_TLS_REJECT_UNAUTHORIZED")
    # Git kiểm tra sự hiện diện của biến, kể cả khi giá trị là "false".
    if "GIT_SSL_NO_VERIFY" in os.environ:
        names.append("GIT_SSL_NO_VERIFY")
    if not names:
        return Finding(
            "def.tls_env", GROUP, "Xác minh HTTPS của Node.js và Git", "OK",
            "Không thấy biến tắt xác minh HTTPS của Node.js hoặc Git trong phiên này.",
        )
    return Finding(
        "def.tls_env", GROUP, "Phiên hiện tại có thể bỏ qua xác minh HTTPS", "HIGH",
        "Phát hiện biến môi trường làm yếu kiểm tra chứng chỉ máy chủ.",
        details=names,
        why="Ứng dụng kế thừa biến này có thể gửi dữ liệu đăng nhập đến máy chủ giả mạo.",
        how_to_check="Kiểm tra cấu hình terminal và IDE. Gỡ biến trong phiên đang dùng và chạy lại. Nếu cần CA nội bộ, hãy dùng chứng chỉ do đơn vị quản trị cung cấp.",
        fix_cmds=[f"Remove-Item Env:{key}" if IS_WIN else f"unset {key}" for key in names],
    )


def _check_ssh_forwarding() -> list[Finding]:
    """Chỉ xem chỉ thị tĩnh trong config cá nhân. Không chạy SSH, Match exec hay Include."""
    config, blocked = safe_read_text_status(HOME / ".ssh" / "config")
    title = "Chuyển tiếp SSH agent"
    if blocked:
        return [Finding("def.ssh_forward", GROUP, title, "SKIP", "Không thể kiểm tra ~/.ssh/config.")]
    if config is None:
        return []
    lines = []
    for number, line in enumerate(config.splitlines(), 1):
        value = re.match(r"^\s*ForwardAgent(?:\s*=\s*|\s+)([^#\s]+)", line, re.I)
        if value and value[1].strip('"').lower() != "no":
            lines.append(f"~/.ssh/config · dòng {number}")
    if not lines:
        return []
    return [Finding(
        "def.ssh_forward", GROUP, title, "WARN",
        "Có cấu hình ForwardAgent cần xem lại. Hiệu lực tuỳ Host, Match và thứ tự cấu hình.",
        details=lines,
        why="Khi chuyển tiếp agent, người có quyền trên máy đích có thể yêu cầu agent ký trong thời gian kết nối.",
        how_to_check="Xác nhận từng máy cần chuyển tiếp. Tránh bật cho mọi máy. Kiểm tra riêng các tệp Include nếu có.",
    )]


def _check_ssh_permissions_and_exposed_files() -> list[Finding]:
    findings: list[Finding] = []

    # 1. Quyền thư mục & tệp nhạy cảm (macOS/POSIX — CHỈ os.stat, tuyệt đối không đọc nội dung key)
    if not IS_WIN:
        ssh_dir = HOME / ".ssh"
        bad_perms: list[str] = []
        perm_blocked: list[str] = []
        ssh_entries, ssh_blocked = safe_iterdir(ssh_dir)
        if ssh_blocked:
            perm_blocked.append("~/.ssh")
        elif ssh_entries or safe_exists(ssh_dir):
            try:
                mode = stat.S_IMODE(ssh_dir.stat().st_mode)
                if mode & 0o077:
                    bad_perms.append(f"~/.ssh đang để quyền {oct(mode)} (nên là 0o700)")
                for entry in sorted(ssh_entries):
                    if not safe_is_file(entry) or entry.is_symlink():
                        continue
                    if entry.name.endswith(".pub") or entry.name in ("known_hosts", "known_hosts.old"):
                        continue
                    fmode = stat.S_IMODE(entry.stat().st_mode)
                    if fmode & 0o077:
                        bad_perms.append(f"~/.ssh/{entry.name} đang để quyền {oct(fmode)} (nên là 0o600)")
            except PermissionError:
                perm_blocked.append("~/.ssh")
            except OSError:
                pass
        for cfg in (HOME / ".npmrc", HOME / ".netrc", HOME / ".aws" / "credentials"):
            try:
                if cfg.is_file() and not cfg.is_symlink():
                    fmode = stat.S_IMODE(cfg.stat().st_mode)
                    if fmode & 0o077:
                        bad_perms.append(f"{shorten_home(cfg)} đang để quyền {oct(fmode)} (user khác trên máy đọc được, nên chmod 600)")
            except PermissionError:
                perm_blocked.append(shorten_home(cfg))
            except OSError:
                pass

        if bad_perms:
            findings.append(Finding(
                "def.file_perms", GROUP, "Quyền thư mục SSH / tệp credential quá mở", "WARN",
                f"Có {len(bad_perms)} đường dẫn nhạy cảm cấp quyền cho nhóm hoặc người khác.",
                details=bad_perms,
                how_to_check="Kiểm tra chủ sở hữu và quyền từng đường dẫn. Chỉ chủ sở hữu nên có quyền truy cập thư mục SSH và các tệp riêng tư.",
            ))
        elif perm_blocked:
            findings.append(Finding(
                "def.file_perms", GROUP, "Quyền ~/.ssh & tệp credential", "SKIP",
                f"Không có quyền kiểm tra chmod của: {', '.join(perm_blocked)} (chạy trực tiếp trong Terminal của bạn).",
            ))
        else:
            findings.append(Finding("def.file_perms", GROUP, "Quyền ~/.ssh & tệp credential", "OK", "Các tệp nhạy cảm đã giới hạn quyền cho riêng chủ sở hữu (0600/0700)."))

    # 2. Quét tên tệp nhạy cảm bỏ quên ở Desktop / Downloads / Home (CHỈ đọc tên tệp, KHÔNG đọc nội dung!)
    exposed: list[str] = []
    blocked_dirs: list[str] = []
    for folder in (HOME / "Desktop", HOME / "Downloads", HOME):
        entries, blocked = safe_iterdir(folder)
        if blocked:
            blocked_dirs.append(shorten_home(folder))
            continue
        for entry in entries:
            if not safe_is_file(entry):
                continue
            lname = entry.name.lower()
            if any(lname.endswith(ext) for ext in SAFE_PUBLIC_SUFFIXES):
                continue
            if SENSITIVE_NAME_RE.search(entry.name):
                exposed.append(shorten_home(entry))

    if exposed:
        note = f" (chưa quét được: {', '.join(blocked_dirs)})" if blocked_dirs else ""
        findings.append(Finding(
            "def.exposed_files", GROUP, "Tệp nhạy cảm (.env / .key / .pem / token…) nằm ở Desktop / Downloads / ~",
            "WARN",
            f"Tìm thấy {len(exposed)} tệp mang tên nhạy cảm ở thư mục dễ bị app khác đọc{note}.",
            details=limit_list(sorted(exposed), 25),
            why="Infostealer hay quét thẳng ~/Desktop, ~/Downloads và ~ để gom file .env, .pem, .key, credentials.json.",
            how_to_check="Kiểm tra các tệp trên: file cũ không dùng nữa thì xoá hẳn; file còn dùng thì cất vào thư mục riêng `chmod 700`.",
        ))
    elif blocked_dirs:
        findings.append(Finding(
            "def.exposed_files", GROUP, "Tệp nhạy cảm ở Desktop / Downloads / ~", "SKIP",
            f"Chưa có quyền quét: {', '.join(blocked_dirs)} (chạy trực tiếp trong Terminal của bạn để quét đủ).",
        ))
    else:
        findings.append(Finding("def.exposed_files", GROUP, "Tệp nhạy cảm ở Desktop / Downloads / ~", "OK", "Không thấy tệp .env / .pem / .key / credentials nằm hớ ở Desktop, Downloads hoặc ~."))

    return findings


def run(fast: bool = False) -> list[Finding]:
    _ = fast
    findings = [_check_tls_environment(), *_check_ssh_forwarding()]
    if IS_MAC:
        findings.extend(_check_mac_core_defenses())
    elif IS_WIN:
        findings.extend(_check_win_core_defenses())
    findings.extend(_check_ssh_permissions_and_exposed_files())
    return findings
