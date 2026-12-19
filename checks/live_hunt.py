"""Nhóm 1: Săn tiến trình đáng ngờ, remote/tunnel, cổng mở và kết nối mạng đang sống."""

from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from pathlib import PureWindowsPath

from . import Finding, HOME, IS_MAC, IS_WIN, limit_list, run_cmd, run_powershell

GROUP = "live"

# Đường dẫn tạm / dễ bị mã độc lợi dụng để chạy file tải về
MAC_SUSPICIOUS_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/dev/shm/", "/users/shared/")
MAC_SHARED_ALLOWLIST = ("/users/shared/riot games/", "/users/shared/epic games/", "/users/shared/battle.net/")
WIN_SUSPICIOUS_DIRS = ("\\temp\\", "\\tmp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\")
WIN_SYSTEM_LISTEN_PROCS = {"system", "svchost", "lsass", "services", "wininit", "spoolsv"}

# Tiến trình hệ thống Windows không bao giờ được chạy ngoài C:\Windows\...
WIN_SYSTEM_PROCS = {
    "svchost.exe": ("c:\\windows\\system32\\svchost.exe", "c:\\windows\\syswow64\\svchost.exe"),
    "lsass.exe": ("c:\\windows\\system32\\lsass.exe",),
    "csrss.exe": ("c:\\windows\\system32\\csrss.exe",),
    "smss.exe": ("c:\\windows\\system32\\smss.exe",),
    "services.exe": ("c:\\windows\\system32\\services.exe",),
    "wininit.exe": ("c:\\windows\\system32\\wininit.exe",),
    "winlogon.exe": ("c:\\windows\\system32\\winlogon.exe",),
    "explorer.exe": ("c:\\windows\\explorer.exe",),
}

# Công cụ tạo đường hầm / reverse shell / payload ẩn
TUNNEL_OR_SHELL_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("reverse_shell", re.compile(r"(?i)(/dev/tcp/|bash\s+-i\s+>&|nc\s+.*-e\s|ncat\s+.*-e\s|mkfifo\s+/tmp/|python3?\s+-c\s+.*socket\.socket)"), "CRITICAL"),
    ("encoded_payload", re.compile(r"(?i)(powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}|mshta(?:\.exe)?\s+https?://|certutil(?:\.exe)?\s+.*-urlcache)"), "CRITICAL"),
    ("tunnel_tool", re.compile(r"(?i)(?:^|[/\\ \t])(ngrok|cloudflared|frpc|frps|chisel|tmate|bore|localtunnel|socat)(?:\.exe)?(?:\s|$)"), "HIGH"),
    ("ssh_reverse_or_socks", re.compile(r"(?i)\bssh(?:\.exe)?\s+.*(?:-[A-Za-z]*[RD]\s|\s-[RD]\b)"), "WARN"),
]

# Phần mềm điều khiển máy từ xa (nếu mình không chủ động cài/chạy thì cực đáng ngờ)
REMOTE_ACCESS_RE = re.compile(
    r"(?i)(?:^|[/\\ \t])(anydesk|teamviewer|rustdesk|screenconnect|splashtop|todesk|sunlogin|ultraviewer|parsec|logmein|gotoassist|vncserver)(?:\.exe)?(?:\s|$|\.)"
)

# Cổng thường gặp ở C2 / reverse shell / cryptominer / dịch vụ nguy hiểm
SUSPICIOUS_PORTS = {23, 2375, 4444, 1337, 3333, 4445, 5555, 6666, 7777, 9001, 14444, 31337, 45700}

# Tiến trình script/shell mà giữ kết nối TCP ra ngoài đáng để kiểm tra lại
SCRIPT_NET_PROCS = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "bash", "sh", "zsh",
    "osascript", "perl", "ruby", "powershell", "powershell.exe", "pwsh",
    "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
}


def classify_process_command(cmd: str, exe_path: str = "", is_windows: bool = False) -> list[tuple[str, str]]:
    """Phân loại dấu hiệu đáng ngờ từ đường dẫn thực thi & command line (hàm thuần để test)."""
    hits: list[tuple[str, str]] = []
    target = (exe_path or cmd or "").strip()
    lower_target = target.lower()
    lower_cmd = (cmd or "").lower()

    if is_windows:
        if any(seg in lower_target for seg in WIN_SUSPICIOUS_DIRS):
            hits.append(("HIGH", "chạy từ thư mục tạm/Downloads/Public"))
        exe_name = PureWindowsPath(exe_path).name.lower() if exe_path else ""
        if exe_name in WIN_SYSTEM_PROCS and lower_target not in WIN_SYSTEM_PROCS[exe_name]:
            hits.append(("CRITICAL", f"giả mạo tiến trình hệ thống {exe_name} ở đường dẫn lạ"))
    else:
        downloads_prefix = str(HOME / "Downloads").lower() + "/"
        first_token = lower_target.split()[0] if lower_target else ""
        is_allowed_shared = any(lower_target.startswith(p) for p in MAC_SHARED_ALLOWLIST)
        if not is_allowed_shared and (any(first_token.startswith(p) for p in MAC_SUSPICIOUS_DIRS) or first_token.startswith(downloads_prefix)):
            hits.append(("HIGH", "chạy từ thư mục tạm/Downloads/Shared"))

    for label, pattern, sev in TUNNEL_OR_SHELL_PATTERNS:
        if pattern.search(cmd or ""):
            hits.append((sev, f"khớp mẫu {label}"))

    if REMOTE_ACCESS_RE.search(cmd or "") or REMOTE_ACCESS_RE.search(exe_path or ""):
        hits.append(("WARN", "công cụ điều khiển máy từ xa"))

    if "ld_preload=" in lower_cmd or "dyld_insert_libraries=" in lower_cmd:
        hits.append(("CRITICAL", "có biến tiêm thư viện động (LD_PRELOAD/DYLD_INSERT_LIBRARIES)"))

    return hits


def _check_processes_mac() -> list[Finding]:
    code, out, _ = run_cmd(["ps", "-axo", "pid=,ppid=,pcpu=,user=,command="], timeout=10)
    if code != 0:
        return [Finding("live.procs", GROUP, "Tiến trình đang chạy", "SKIP", f"Không chạy được ps (mã {code}).")]

    my_pid = os.getpid()
    suspicious: list[str] = []
    remote_tools: list[str] = []
    high_cpu: list[str] = []
    max_sev = "OK"
    rank = {"OK": 0, "INFO": 1, "WARN": 2, "HIGH": 3, "CRITICAL": 4}

    for line in out.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 5:
            continue
        pid_s, _ppid, cpu_s, user, cmd = parts
        try:
            pid = int(pid_s)
            cpu = float(cpu_s)
        except ValueError:
            continue
        if pid == my_pid:
            continue

        hits = classify_process_command(cmd, is_windows=False)
        for sev, reason in hits:
            # Chỉ dùng argv để phân loại trong bộ nhớ, kể cả khi bật --verbose.
            entry = f"[PID {pid} | {user}] {reason}"
            if reason == "công cụ điều khiển máy từ xa":
                tool = REMOTE_ACCESS_RE.search(cmd)
                remote_tools.append(f"{entry} ({tool.group(1)})" if tool else entry)
            else:
                suspicious.append(entry)
                if rank[sev] > rank[max_sev]:
                    max_sev = sev

        if cpu >= 85.0:
            high_cpu.append(f"[PID {pid} | {cpu:.1f}% CPU | {user}]")

    findings: list[Finding] = []
    if suspicious:
        findings.append(Finding(
            id="live.suspicious_procs",
            group=GROUP,
            title="Tiến trình chạy từ đường dẫn lạ / có dấu hiệu tunnel hoặc shell ẩn",
            severity=max_sev,
            summary=f"Phát hiện {len(suspicious)} tiến trình cần kiểm tra ngay.",
            details=limit_list(suspicious, 25),
            why="Mã độc, infostealer hoặc cửa hậu thường tự giải nén vào /tmp, ~/Downloads hoặc mở tunnel (ngrok/cloudflared/frpc/ssh -R) để đẩy dữ liệu ra ngoài.",
            how_to_check="Kiểm tra từng PID bằng `ps -fp <PID>` và `lsof -p <PID>`. Nếu là tool bạn chủ động bật (vd tunnel dev) thì bỏ qua; nếu lạ thì ngắt mạng và diệt PID.",
        ))
    else:
        findings.append(Finding(
            id="live.suspicious_procs",
            group=GROUP,
            title="Tiến trình chạy từ đường dẫn lạ / tunnel / reverse shell",
            severity="OK",
            summary="Không thấy tiến trình nào chạy từ /tmp, Downloads hoặc mở reverse shell/tunnel lạ.",
        ))

    if remote_tools:
        mac_fix: list[str] = []
        joined_remote = " ".join(remote_tools).lower()
        if "anydesk" in joined_remote:
            mac_fix.append("osascript -e 'tell application \"AnyDesk\" to quit'")
        if "teamviewer" in joined_remote:
            mac_fix.append("osascript -e 'tell application \"TeamViewer\" to quit'")
        findings.append(Finding(
            id="live.remote_access",
            group=GROUP,
            title="Công cụ điều khiển máy từ xa đang chạy",
            severity="WARN",
            summary=f"Có {len(remote_tools)} tiến trình điều khiển từ xa (TeamViewer/AnyDesk/RustDesk…).",
            details=limit_list(remote_tools, 15),
            why="Phần mềm remote access chạy ngầm có thể cho phép người khác điều khiển màn hình nếu bị lộ mật khẩu hoặc bị cài lén.",
            how_to_check="Xác nhận bạn có chủ động dùng app này không; nếu không dùng thường xuyên thì thoát hẳn và tắt tự khởi động.",
            fix_cmds=mac_fix,
        ))

    if high_cpu:
        findings.append(Finding(
            id="live.high_cpu",
            group=GROUP,
            title="Tiến trình đang ngốn CPU bất thường (>= 85%)",
            severity="WARN",
            summary=f"Có {len(high_cpu)} tiến trình tiêu thụ CPU rất cao lúc quét.",
            details=limit_list(high_cpu, 15),
            why="Ngoài build code/trình duyệt nặng, tiến trình chạy ngầm ăn CPU liên tục là dấu hiệu phổ biến của mã độc đào coin (cryptominer).",
            how_to_check="Đối chiếu tên tiến trình trong Activity Monitor; nếu không thuộc app bạn đang dùng thì điều tra ngay.",
        ))

    return findings


def _check_processes_win() -> list[Finding]:
    ps = (
        "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | "
        "ConvertTo-Json -Depth 3 -Compress"
    )
    code, out, _ = run_powershell(ps, timeout=25)
    if code != 0:
        return [Finding("live.procs", GROUP, "Tiến trình đang chạy", "SKIP", f"Không đọc được tiến trình Windows (mã {code}).")]

    try:
        rows = json.loads(out) if out.strip() else []
        if isinstance(rows, dict):
            rows = [rows]
    except ValueError:
        return [Finding("live.procs", GROUP, "Tiến trình đang chạy", "SKIP", "Output PowerShell không hợp lệ.")]

    my_pid = os.getpid()
    suspicious: list[str] = []
    remote_tools: list[str] = []
    max_sev = "OK"
    rank = {"OK": 0, "INFO": 1, "WARN": 2, "HIGH": 3, "CRITICAL": 4}

    for row in rows:
        pid = row.get("ProcessId")
        if pid == my_pid:
            continue
        name = str(row.get("Name") or "")
        exe = str(row.get("ExecutablePath") or "")
        cmd = str(row.get("CommandLine") or exe or name)
        hits = classify_process_command(cmd, exe_path=exe, is_windows=True)
        for sev, reason in hits:
            entry = f"[PID {pid} | {name}] {reason}"
            if reason == "công cụ điều khiển máy từ xa":
                remote_tools.append(entry)
            else:
                suspicious.append(entry)
                if rank[sev] > rank[max_sev]:
                    max_sev = sev

    findings: list[Finding] = []
    if suspicious:
        findings.append(Finding(
            id="live.suspicious_procs",
            group=GROUP,
            title="Tiến trình chạy từ đường dẫn lạ / giả mạo hệ thống / payload ẩn",
            severity=max_sev,
            summary=f"Phát hiện {len(suspicious)} tiến trình đáng ngờ.",
            details=limit_list(suspicious, 25),
            why="Mã độc Windows thường chạy từ %TEMP%/Downloads/Public, giả tên svchost.exe hoặc chạy PowerShell mã hoá (-enc).",
            how_to_check="Kiểm tra vị trí file và chữ ký số trong Task Manager → Open file location → Properties → Digital Signatures.",
        ))
    else:
        findings.append(Finding(
            id="live.suspicious_procs",
            group=GROUP,
            title="Tiến trình chạy từ đường dẫn lạ / giả mạo hệ thống",
            severity="OK",
            summary="Không phát hiện tiến trình giả mạo hệ thống hay chạy payload đáng ngờ.",
        ))

    if remote_tools:
        win_fix: list[str] = []
        joined_remote = " ".join(remote_tools).lower()
        if "anydesk" in joined_remote:
            win_fix.append("Stop-Service AnyDesk -Force; Set-Service AnyDesk -StartupType Manual")
        if "teamviewer" in joined_remote:
            win_fix.append("Stop-Service TeamViewer -Force; Set-Service TeamViewer -StartupType Manual")
        findings.append(Finding(
            id="live.remote_access",
            group=GROUP,
            title="Công cụ điều khiển từ xa đang chạy",
            severity="WARN",
            summary=f"Có {len(remote_tools)} tiến trình điều khiển từ xa.",
            details=limit_list(remote_tools, 15),
            why="Nếu không phải bạn cài và đang dùng, đây là cửa vào điều khiển máy phổ biến nhất.",
            how_to_check="Kiểm tra Services & Task Manager, tắt tự chạy hoặc gỡ nếu không còn sử dụng.",
            fix_cmds=win_fix,
        ))

    return findings


def _parse_port(endpoint: str) -> tuple[str, int | None]:
    """Tách host và port từ chuỗi dạng 127.0.0.1:7788, *:3000, [::1]:8080."""
    ep = endpoint.strip()
    if "->" in ep:
        ep = ep.split("->", 1)[1]
    if ep.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+)$", ep)
        if m:
            return m.group(1), int(m.group(2))
    if ":" in ep:
        host, port_s = ep.rsplit(":", 1)
        if port_s.isdigit():
            return host, int(port_s)
    return ep, None


def _is_exposed_bind(host: str) -> bool:
    h = host.strip().lower().strip("[]")
    return h in ("*", "0.0.0.0", "::", "")


def _check_network_mac() -> list[Finding]:
    findings: list[Finding] = []

    # 1. Cổng đang LISTEN
    code, out, _ = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=12)
    if code != 0 and not out.strip():
        findings.append(Finding("live.listen", GROUP, "Cổng TCP đang mở (LISTEN)", "SKIP", f"Không chạy được lsof (mã {code})."))
    else:
        exposed: list[str] = []
        local_only: list[str] = []
        dangerous_exposed = False
        seen: set[tuple[str, str, str]] = set()
        for line in out.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 9:
                continue
            proc, pid, user = cols[0], cols[1], cols[2]
            name_col = cols[-2] if cols[-1] == "(LISTEN)" else cols[-1]
            host, port = _parse_port(name_col)
            key = (proc, pid, name_col)
            if key in seen:
                continue
            seen.add(key)
            row = f"{proc} (PID {pid}, {user}) → {name_col}"
            if _is_exposed_bind(host):
                if port in SUSPICIOUS_PORTS:
                    dangerous_exposed = True
                    row = f"[CỔNG NGUY HIỂM] {row}"
                exposed.append(row)
            else:
                local_only.append(row)

        if exposed:
            findings.append(Finding(
                id="live.listen_exposed",
                group=GROUP,
                title="Cổng mạng đang mở lắng nghe ra ngoài (0.0.0.0 / * / ::)",
                severity="HIGH" if dangerous_exposed else "WARN",
                summary=f"Có {len(exposed)} cổng lắng nghe trên mọi giao diện mạng (và {len(local_only)} cổng chỉ 127.0.0.1).",
                details=limit_list(exposed, 25),
                why="Cổng gắn vào * hoặc 0.0.0.0 cho phép thiết bị khác trong cùng Wi-Fi/LAN kết nối vào dịch vụ trên máy bạn nếu không có Firewall chặn.",
                how_to_check="Rà từng tiến trình: dịch vụ dev nên bind về 127.0.0.1; nếu thấy tên tiến trình lạ thì chạy `ps -fp <PID>` để xác minh.",
            ))
        else:
            findings.append(Finding(
                id="live.listen_exposed",
                group=GROUP,
                title="Cổng mạng đang mở lắng nghe ra ngoài",
                severity="OK",
                summary=f"Không có cổng nào mở ra mọi giao diện (chỉ có {len(local_only)} cổng local 127.0.0.1).",
                details=limit_list(local_only, 20),
            ))

    # 2. Kết nối ESTABLISHED ra ngoài
    code, out, _ = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout=12)
    if code == 0 or out.strip():
        suspicious_conns: list[str] = []
        by_proc: dict[str, set[str]] = defaultdict(set)
        for line in out.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 9:
                continue
            proc, pid, user = cols[0], cols[1], cols[2]
            conn = cols[-2] if cols[-1] == "(ESTABLISHED)" else cols[-1]
            if "->" not in conn:
                continue
            remote = conn.split("->", 1)[1]
            rhost, rport = _parse_port(remote)
            if rhost in ("127.0.0.1", "::1", "localhost"):
                continue
            by_proc[f"{proc} (PID {pid})"].add(remote)
            if (rport in SUSPICIOUS_PORTS) or (proc.lower() in SCRIPT_NET_PROCS):
                reason = f"cổng nghi ngờ {rport}" if rport in SUSPICIOUS_PORTS else "tiến trình shell/script đang nối mạng"
                suspicious_conns.append(f"{proc} (PID {pid}, {user}) → {remote} ({reason})")

        if suspicious_conns:
            findings.append(Finding(
                id="live.outbound_suspicious",
                group=GROUP,
                title="Kết nối mạng ra ngoài đáng chú ý",
                severity="HIGH" if any("cổng nghi ngờ" in x for x in suspicious_conns) else "WARN",
                summary=f"Phát hiện {len(suspicious_conns)} kết nối ra ngoài từ tiến trình script hoặc tới cổng bất thường.",
                details=limit_list(suspicious_conns, 25),
                why="Backdoor hoặc script ăn cắp dữ liệu hay duy trì kết nối ra IP lạ hoặc cổng không chuẩn (4444, 1337, 3333…).",
                how_to_check="Dùng `ps -fp <PID>` và tra IP đích (`whois <IP>`) để biết thuộc dịch vụ nào.",
            ))
        else:
            summary_rows = [f"{k}: {len(v)} kết nối (vd: {', '.join(sorted(v)[:3])})" for k, v in sorted(by_proc.items())]
            findings.append(Finding(
                id="live.outbound_suspicious",
                group=GROUP,
                title="Kết nối mạng đang hoạt động (ESTABLISHED)",
                severity="INFO",
                summary=f"Không thấy kết nối cổng C2/script bất thường. Hiện có {len(by_proc)} tiến trình đang nối ra ngoài.",
                details=limit_list(summary_rows, 20),
            ))

    return findings


def _check_network_win() -> list[Finding]:
    # Lưu ý: Get-Process.Id là Int32 còn OwningProcess là UInt32 → ép cùng kiểu string để lookup luôn khớp!
    ps = (
        "$p=@{}; Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $p[[string]$_.Id]=$_.ProcessName }; "
        "Get-NetTCPConnection -State Listen,Established -ErrorAction SilentlyContinue | "
        "Select-Object State,LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess,"
        "@{N='Proc';E={$k=[string]$_.OwningProcess; if($p.ContainsKey($k)){$p[$k]}else{'unknown'}}} | "
        "ConvertTo-Json -Depth 3 -Compress"
    )
    code, out, _ = run_powershell(ps, timeout=20)
    if code != 0:
        return [Finding("live.network", GROUP, "Kết nối & cổng mạng Windows", "SKIP", f"Không đọc được Get-NetTCPConnection (mã {code}).")]

    try:
        rows = json.loads(out) if out.strip() else []
        if isinstance(rows, dict):
            rows = [rows]
    except ValueError:
        return [Finding("live.network", GROUP, "Kết nối & cổng mạng Windows", "SKIP", "Output mạng không hợp lệ.")]

    exposed_app: list[str] = []
    exposed_sys: list[str] = []
    local_only: list[str] = []
    suspicious_out: list[str] = []
    dangerous_listen = False
    seen_listen: set[tuple[str, object, str, object]] = set()

    for r in rows:
        state = str(r.get("State") or "")
        proc = str(r.get("Proc") or "unknown")
        pid = r.get("OwningProcess")
        laddr = str(r.get("LocalAddress") or "")
        lport = r.get("LocalPort")
        raddr = str(r.get("RemoteAddress") or "")
        rport = r.get("RemotePort")

        if state in ("Listen", "2"):
            lkey = (proc, pid, laddr, lport)
            if lkey in seen_listen:
                continue
            seen_listen.add(lkey)
            desc = f"{proc} (PID {pid}) → {laddr}:{lport}"
            if _is_exposed_bind(laddr):
                if lport in SUSPICIOUS_PORTS:
                    dangerous_listen = True
                    exposed_app.append(f"[CỔNG NGUY HIỂM] {desc}")
                elif proc.lower() in WIN_SYSTEM_LISTEN_PROCS or pid == 4:
                    exposed_sys.append(desc)
                else:
                    exposed_app.append(desc)
            else:
                local_only.append(desc)
        elif state in ("Established", "5") and raddr not in ("127.0.0.1", "::1", "0.0.0.0", "::"):
            if (rport in SUSPICIOUS_PORTS) or (proc.lower() in SCRIPT_NET_PROCS) or (f"{proc.lower()}.exe" in SCRIPT_NET_PROCS):
                suspicious_out.append(f"{proc} (PID {pid}) → {raddr}:{rport}")

    findings: list[Finding] = []
    all_exposed = exposed_app + exposed_sys
    if exposed_app or dangerous_listen:
        findings.append(Finding(
            id="live.listen_exposed",
            group=GROUP,
            title="Cổng TCP của ứng dụng đang lắng nghe ra ngoài (0.0.0.0 / ::)",
            severity="HIGH" if dangerous_listen else "WARN",
            summary=f"Có {len(exposed_app)} cổng ứng dụng (và {len(exposed_sys)} cổng hệ thống Windows, {len(local_only)} cổng localhost).",
            details=limit_list(exposed_app + exposed_sys, 30),
            why="Các dịch vụ ứng dụng bind 0.0.0.0 có thể bị truy cập từ máy khác trong mạng LAN.",
            how_to_check="Rà các cổng ứng dụng đứng đầu danh sách; kiểm tra chi tiết PID lạ bằng lệnh bên dưới.",
            fix_cmds=["Get-Process -Id <PID> | Format-List Name,Path,Company"],
        ))
    elif exposed_sys:
        findings.append(Finding(
            id="live.listen_exposed",
            group=GROUP,
            title="Cổng TCP đang mở ra ngoài (chỉ có dịch vụ hệ thống Windows)",
            severity="OK",
            summary=f"Không có ứng dụng bên thứ 3 mở cổng ra ngoài ({len(exposed_sys)} cổng mặc định của Windows, {len(local_only)} cổng localhost).",
            details=limit_list(exposed_sys, 20),
        ))
    else:
        findings.append(Finding("live.listen_exposed", GROUP, "Cổng TCP đang mở ra ngoài", "OK", f"Không có cổng mở ra 0.0.0.0 (có {len(local_only)} cổng localhost)."))

    if suspicious_out:
        findings.append(Finding(
            id="live.outbound_suspicious",
            group=GROUP,
            title="Kết nối mạng ra ngoài đáng chú ý",
            severity="HIGH",
            summary=f"Phát hiện {len(suspicious_out)} kết nối từ script/shell hoặc cổng lạ.",
            details=limit_list(suspicious_out, 25),
            why="Tiến trình PowerShell/cmd/wscript nối mạng liên tục là dấu hiệu phổ biến của backdoor.",
            how_to_check="Kiểm tra PID và đường dẫn file thực thi trước khi xử lý.",
        ))
    else:
        findings.append(Finding("live.outbound_suspicious", GROUP, "Kết nối ra ngoài đáng ngờ", "OK", "Không phát hiện kết nối cổng C2 hay tiến trình script nối mạng lạ."))

    return findings


def run(fast: bool = False) -> list[Finding]:
    _ = fast
    if IS_MAC:
        return _check_processes_mac() + _check_network_mac()
    if IS_WIN:
        return _check_processes_win() + _check_network_win()
    return [Finding("live.os", GROUP, "Săn tiến trình & mạng", "SKIP", "Chỉ hỗ trợ macOS và Windows.")]
