<#
.SYNOPSIS
    sec_audit.ps1 — Công cụ kiểm tra bảo mật & săn dấu hiệu lạ cho Windows (100% chỉ đọc, không cần cài Python).
.DESCRIPTION
    Tương thích Windows PowerShell 5.1 (có sẵn trên Windows 10/11) và PowerShell 7+.
    - Chỉ đọc 100%: không sửa/xoá hệ thống, chỉ ghi báo cáo khi dùng -HtmlPath hoặc -JsonPath.
    - Tự động che JWT, API key, token, mật khẩu trước khi hiển thị/xuất báo cáo.
    - Tuyệt đối KHÔNG đọc private key SSH, tệp .pem/.key, Credential Manager hay cookie trình duyệt.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\sec_audit.ps1
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\sec_audit.ps1 -HtmlPath .\sec-report.html -OpenReport
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\sec_audit.ps1 -Fast -Only live,defenses
#>

[CmdletBinding()]
param(
    [string]$Only = "live,persistence,tools,defenses",
    [switch]$Fast,
    [string]$HtmlPath = "",
    [string]$JsonPath = "",
    [switch]$OpenReport,
    [switch]$NoColor,
    [switch]$VerboseDetails
)

$ErrorActionPreference = "SilentlyContinue"

try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {}

# ---------------------------------------------------------------------------
# 0. Lõi tiện ích, bộ che secret và cấu trúc Finding
# ---------------------------------------------------------------------------

$Script:SeverityOrder = @{
    "CRITICAL" = 0
    "HIGH"     = 1
    "WARN"     = 2
    "INFO"     = 3
    "OK"       = 4
    "SKIP"     = 5
}

$Script:GroupTitles = @{
    "live"        = "1. Tiến trình & Kết nối mạng đang sống"
    "persistence" = "2. Điểm bám trụ, Tự khởi động & Cửa hậu"
    "tools"       = "3. Độ sạch App, Extension, npm & AI/MCP"
    "defenses"    = "4. Lá chắn Windows & Vệ sinh tệp nhạy cảm"
}

$Script:Findings = New-Object System.Collections.Generic.List[object]

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

$Script:IsAdmin = Test-IsAdmin

function Redact-Text {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $out = $Text
    # JWT
    $out = [regex]::Replace($out, '\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b', '<redacted:jwt>')
    # Authorization / Bearer header
    $out = [regex]::Replace($out, '(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s"'',;]+)', '$1<redacted>')
    $out = [regex]::Replace($out, '(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{16,})', '$1<redacted>')
    # Known API key prefixes
    $out = [regex]::Replace($out, '\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{25,}|xox[baprs]-[0-9A-Za-z-]{16,})\b', '<redacted:api_key>')
    # Sensitive key=value
    $out = [regex]::Replace($out, '(?i)((?:access_token|refresh_token|api_key|apikey|token|secret|password|passwd|pwd|cookie|session_id|auth)\s*[=:]\s*["'']?)([^"''\s&,;]{6,})', '$1<redacted>')
    # Basic auth in URL
    $out = [regex]::Replace($out, '(https?://[^/\s:@]+:)([^/\s@]+)(@)', '$1<redacted>$3')
    return $out
}

function Test-ForbiddenSecretFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $true }
    $name = [System.IO.Path]::GetFileName($Path).ToLowerInvariant()
    $forbiddenNames = @(
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_xmss",
        "token", "credentials", "credentials.json", ".netrc", "_netrc",
        "master.key", "login data", "cookies", "web data"
    )
    if ($forbiddenNames -contains $name) { return $true }
    if ($name.StartsWith("id_") -and -not $name.EndsWith(".pub")) { return $true }
    foreach ($ext in @(".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".ppk")) {
        if ($name.EndsWith($ext)) { return $true }
    }
    if ($Path.ToLowerInvariant() -match '[\\/]\.ssh[\\/]') {
        if (($name -notin @("config", "authorized_keys", "known_hosts")) -and (-not $name.EndsWith(".pub"))) {
            return $true
        }
    }
    return $false
}

function Read-SafeText {
    param(
        [string]$Path,
        [int]$MaxBytes = 262144
    )
    if (Test-ForbiddenSecretFile -Path $Path) {
        return $null
    }
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $len = [Math]::Min($fs.Length, [long]$MaxBytes)
            $buf = New-Object byte[] $len
            $read = $fs.Read($buf, 0, [int]$len)
            return [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
        } finally {
            $fs.Dispose()
        }
    } catch {
        return $null
    }
}

function Shorten-Home {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $homeDir = $env:USERPROFILE
    if ($homeDir -and $Text.StartsWith($homeDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        return "~" + $Text.Substring($homeDir.Length)
    }
    return $Text
}

function Limit-List {
    param(
        [object[]]$Items,
        [int]$MaxItems = 30
    )
    $arr = @()
    if ($null -ne $Items) {
        $arr = @($Items | Where-Object { $null -ne $_ -and "$_".Length -gt 0 })
    }
    if ($arr.Count -le $MaxItems) { return ,$arr }
    $out = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $MaxItems; $i++) {
        $out.Add([string]$arr[$i])
    }
    $out.Add("... và còn $($arr.Count - $MaxItems) mục nữa (dùng -JsonPath để xem toàn bộ)")
    return ,$out.ToArray()
}

function Add-Finding {
    param(
        [string]$Id,
        [string]$Group,
        [string]$Title,
        [string]$Severity,
        [string]$Summary,
        [string[]]$Details = @(),
        [string]$Why = "",
        [string]$HowToCheck = ""
    )
    $cleanDetails = @()
    foreach ($d in $Details) {
        if ($null -ne $d -and "$d".Length -gt 0) {
            $cleanDetails += (Redact-Text -Text ([string]$d))
        }
    }
    $obj = [PSCustomObject]@{
        id           = $Id
        group        = $Group
        title        = $Title
        severity     = $Severity
        summary      = Redact-Text -Text $Summary
        details      = $cleanDetails
        why          = Redact-Text -Text $Why
        how_to_check = Redact-Text -Text $HowToCheck
    }
    $Script:Findings.Add($obj) | Out-Null
}

function Sanitize-UrlNoQuery {
    param([string]$RawUrl)
    try {
        $u = [System.Uri]$RawUrl
        $portPart = ""
        if (-not $u.IsDefaultPort -and $u.Port -gt 0) { $portPart = ":$($u.Port)" }
        return "$($u.Scheme)://$($u.Host)$portPart$($u.AbsolutePath)"
    } catch {
        return "<invalid-url>"
    }
}

function Test-SuspiciousCommand {
    param([string]$Cmd)
    if ([string]::IsNullOrWhiteSpace($Cmd)) { return $null }
    $patterns = @(
        @{ Name = "win_encoded_or_lolbin"; Sev = "CRITICAL"; Re = '(?i)(?:powershell(?:\.exe)?\s+.*(?:-enc\b|-encodedcommand\b|-w\s+hidden|-windowstyle\s+hidden|downloadstring|frombase64string)|mshta(?:\.exe)?\s+https?://|certutil(?:\.exe)?\s+.*-urlcache|regsvr32(?:\.exe)?\s+.*scrobj\.dll|rundll32(?:\.exe)?\s+javascript:|bitsadmin\s+.*\/transfer)' },
        @{ Name = "reverse_shell";         Sev = "CRITICAL"; Re = '(?i)(?:ncat|nc\.exe|netcat)\s+.*(?:-e\s+|cmd\.exe|powershell)|Invoke-PowerShellTcp|New-Object\s+System\.Net\.Sockets\.TCPClient' },
        @{ Name = "pipe_to_shell";         Sev = "CRITICAL"; Re = '(?i)(?:curl|wget|iwr|invoke-webrequest)\b[^\r\n|]{0,200}\|\s*(?:iex|invoke-expression|sh|bash|powershell)' },
        @{ Name = "temp_path_exec";        Sev = "HIGH";     Re = '(?i)(?:\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\\downloads\\|\\\$recycle\.bin\\)' }
    )
    foreach ($p in $patterns) {
        if ($Cmd -match $p.Re) {
            return $p
        }
    }
    return $null
}

# ---------------------------------------------------------------------------
# Nhóm 1: Tiến trình & Kết nối mạng đang sống
# ---------------------------------------------------------------------------

function Invoke-LiveHunt {
    $grp = "live"

    # 1.1 Tiến trình bất thường
    try {
        $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
        $critHits = New-Object System.Collections.Generic.List[string]
        $highHits = New-Object System.Collections.Generic.List[string]
        $warnHits = New-Object System.Collections.Generic.List[string]

        $sysNames = @("svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "wininit.exe", "explorer.exe", "smss.exe", "winlogon.exe", "taskhostw.exe")
        $tunnelRe = '(?i)\b(?:ngrok|cloudflared|frpc|frps|chisel|bore|localtunnel|lt\.exe)\b|ssh(?:\.exe)?\s+.*(?:-R\s|\s-D\s)'
        $remoteRe = '(?i)\b(?:anydesk|teamviewer|rustdesk|ultraviewer|screenconnect|splashtop|meshagent|tightvnc|realvnc|tvnserver)\b'

        foreach ($pr in $procs) {
            $procPid = $pr.ProcessId
            $name = [string]$pr.Name
            $exe = [string]$pr.ExecutablePath
            $cmd = [string]$pr.CommandLine
            if ([string]::IsNullOrWhiteSpace($cmd)) { $cmd = $exe }
            if ([string]::IsNullOrWhiteSpace($cmd)) { $cmd = $name }

            # Bỏ qua chính tiến trình sec_audit.ps1
            if ($procPid -eq $PID) { continue }
            if ($cmd -match 'sec_audit\.ps1') { continue }

            $shortCmd = Redact-Text -Text (Shorten-Home -Text ($cmd.Substring(0, [Math]::Min(160, $cmd.Length))))

            # Giả mạo tiến trình hệ thống Windows
            if (-not [string]::IsNullOrWhiteSpace($exe)) {
                $base = [System.IO.Path]::GetFileName($exe).ToLowerInvariant()
                $exeLow = $exe.ToLowerInvariant()
                if ($sysNames -contains $base) {
                    $validLoc = $exeLow.StartsWith("c:\windows\system32\") -or $exeLow.StartsWith("c:\windows\syswow64\") -or ($base -eq "explorer.exe" -and $exeLow -eq "c:\windows\explorer.exe")
                    if (-not $validLoc) {
                        $critHits.Add("[Giả mạo tiến trình hệ thống] PID $procPid ($name) chạy từ $exe")
                        continue
                    }
                }
            }

            $sus = Test-SuspiciousCommand -Cmd $cmd
            if ($null -ne $sus) {
                if ($sus.Sev -eq "CRITICAL") {
                    $critHits.Add("[$($sus.Name)] PID $procPid ($name) -> $shortCmd")
                } else {
                    $highHits.Add("[$($sus.Name)] PID $procPid ($name) -> $shortCmd")
                }
                continue
            }

            if (-not [string]::IsNullOrWhiteSpace($exe) -and $exe -match '(?i)(?:\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\\downloads\\|\\\$recycle\.bin\\)') {
                $highHits.Add("[Chạy từ thư mục tạm/Downloads] PID $procPid ($name) -> $(Shorten-Home $exe)")
                continue
            }

            if ($cmd -match $tunnelRe) {
                $highHits.Add("[Tunnel/Reverse Proxy] PID $procPid ($name) -> $shortCmd")
            } elseif ($cmd -match $remoteRe -or $name -match $remoteRe) {
                $warnHits.Add("[Công cụ điều khiển từ xa] PID $procPid ($name) -> $shortCmd")
            }
        }

        if ($critHits.Count -gt 0 -or $highHits.Count -gt 0) {
            $sev = if ($critHits.Count -gt 0) { "CRITICAL" } else { "HIGH" }
            $all = @($critHits.ToArray()) + @($highHits.ToArray())
            Add-Finding -Id "live.suspicious_proc" -Group $grp `
                -Title "Phát hiện tiến trình có dấu hiệu đáng ngờ / tunnel / giả mạo" `
                -Severity $sev `
                -Summary "Có $($critHits.Count) dấu hiệu NGHIÊM TRỌNG và $($highHits.Count) dấu hiệu CAO trong $($procs.Count) tiến trình đang chạy." `
                -Details (Limit-List -Items $all -MaxItems 25) `
                -Why "Mã độc Windows thường chạy từ %TEMP%/Downloads, giả tên svchost.exe hoặc chạy PowerShell mã hoá (-enc) / mở tunnel ra ngoài." `
                -HowToCheck "Mở Task Manager (tab Details) hoặc Process Explorer kiểm tra PID tương ứng; kiểm file tại VirusTotal nếu không nhận ra."
        } else {
            Add-Finding -Id "live.suspicious_proc" -Group $grp `
                -Title "Tiến trình đáng ngờ / giả mạo hệ thống / tunnel" `
                -Severity "OK" `
                -Summary "Đã rà $($procs.Count) tiến trình đang chạy: không thấy giả mạo hệ thống, reverse shell, PowerShell ẩn hay tunnel lạ."
        }

        if ($warnHits.Count -gt 0) {
            Add-Finding -Id "live.remote_tools" -Group $grp `
                -Title "Công cụ điều khiển máy từ xa đang chạy nền" `
                -Severity "WARN" `
                -Summary "Phát hiện $($warnHits.Count) tiến trình điều khiển từ xa (AnyDesk / TeamViewer / UltraViewer / RustDesk…)." `
                -Details (Limit-List -Items $warnHits.ToArray() -MaxItems 15) `
                -Why "Nếu bạn không chủ động mở phần mềm điều khiển từ xa, đây là kênh rất hay bị kẻ tấn công lợi dụng để chiếm quyền màn hình." `
                -HowToCheck "Nếu không dùng thường xuyên, hãy tắt chạy nền (Services) hoặc gỡ bỏ."
        }
    } catch {
        Add-Finding -Id "live.suspicious_proc" -Group $grp -Title "Tiến trình đang chạy" -Severity "SKIP" -Summary "Không truy vấn được Win32_Process: $($_.Exception.Message)"
    }

    # 1.2 Tiến trình ngốn CPU bất thường (nghi đào coin)
    try {
        $cores = [Math]::Max(1, [Environment]::ProcessorCount)
        $perf = @(Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop | Where-Object {
            $_.Name -notin @("_Total", "Idle") -and ($_.PercentProcessorTime / $cores) -ge 80
        })
        if ($perf.Count -gt 0) {
            $rows = @($perf | ForEach-Object {
                $pct = [Math]::Round($_.PercentProcessorTime / $cores, 1)
                "PID $($_.IDProcess) ($($_.Name)) — ~$pct% tổng CPU"
            })
            Add-Finding -Id "live.high_cpu" -Group $grp `
                -Title "Tiến trình đang tiêu thụ CPU rất cao (>= 80%)" `
                -Severity "WARN" `
                -Summary "Có $($perf.Count) tiến trình đang kéo CPU rất mạnh." `
                -Details (Limit-List -Items $rows -MaxItems 10) `
                -Why "Mã độc đào tiền ảo (cryptominer) thường chiếm gần hết CPU khi máy đang rảnh." `
                -HowToCheck "Nếu bạn không đang build code/render/chơi game thì kiểm tra ngay PID trong Task Manager."
        } else {
            Add-Finding -Id "live.high_cpu" -Group $grp -Title "Mức tiêu thụ CPU bất thường" -Severity "OK" -Summary "Không có tiến trình nào kéo CPU >= 80%."
        }
    } catch {
        Add-Finding -Id "live.high_cpu" -Group $grp -Title "Mức tiêu thụ CPU bất thường" -Severity "SKIP" -Summary "Không đọc được bộ đếm hiệu năng CPU."
    }

    # 1.3 Kết nối mạng & Cổng lắng nghe (LISTEN + ESTABLISHED)
    try {
        $procMap = @{}
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procMap[$_.Id] = $_.ProcessName }

        $conns = @(Get-NetTCPConnection -ErrorAction Stop)
        $exposed = New-Object System.Collections.Generic.List[string]
        $localCount = 0
        $estByProc = @{}
        $susNet = New-Object System.Collections.Generic.List[string]
        $susPorts = @(4444, 5555, 1337, 31337, 6667, 9001, 9050)
        $scriptProcs = @("powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "python", "python3", "perl", "ruby", "nc", "ncat")

        foreach ($c in $conns) {
            $pname = if ($procMap.ContainsKey($c.OwningProcess)) { $procMap[$c.OwningProcess] } else { "PID-$($c.OwningProcess)" }
            if ($c.State -eq "Listen") {
                if ($c.LocalAddress -in @("127.0.0.1", "::1")) {
                    $localCount++
                } else {
                    $exposed.Add("$pname (PID $($c.OwningProcess)) -> $($c.LocalAddress):$($c.LocalPort)")
                }
            } elseif ($c.State -eq "Established") {
                $remIp = [string]$c.RemoteAddress
                if ($remIp -in @("127.0.0.1", "::1", "0.0.0.0", "::")) { continue }
                $key = "$pname (PID $($c.OwningProcess))"
                if (-not $estByProc.ContainsKey($key)) {
                    $estByProc[$key] = New-Object System.Collections.Generic.List[string]
                }
                $estByProc[$key].Add("${remIp}:$($c.RemotePort)")

                if ($susPorts -contains $c.RemotePort) {
                    $susNet.Add("[Cổng nghi C2] $key -> ${remIp}:$($c.RemotePort)")
                } elseif (($scriptProcs -contains $pname.ToLowerInvariant()) -and -not ($remIp -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|fe80:)')) {
                    $susNet.Add("[Script nối IP ngoài] $key -> ${remIp}:$($c.RemotePort)")
                }
            }
        }

        if ($exposed.Count -gt 0) {
            Add-Finding -Id "live.open_ports" -Group $grp `
                -Title "Cổng mạng đang lắng nghe ra ngoài (0.0.0.0 / ::)" `
                -Severity "WARN" `
                -Summary "Có $($exposed.Count) cổng lắng nghe trên mọi giao diện mạng (và $localCount cổng chỉ localhost)." `
                -Details (Limit-List -Items ($exposed.ToArray() | Sort-Object -Unique) -MaxItems 25) `
                -Why "Cổng mở ra 0.0.0.0 cho phép máy khác trong mạng LAN/Wi-Fi kết nối tới nếu Windows Firewall cho phép." `
                -HowToCheck "Rà các tiến trình ngoài System/svchost; đóng hoặc chỉ bind 127.0.0.1 nếu là dịch vụ dev cá nhân."
        } else {
            Add-Finding -Id "live.open_ports" -Group $grp -Title "Cổng lắng nghe ra ngoài" -Severity "OK" -Summary "Không có cổng mở ra ngoài (chỉ có $localCount cổng localhost)."
        }

        if ($susNet.Count -gt 0) {
            Add-Finding -Id "live.outbound" -Group $grp `
                -Title "Kết nối mạng ra ngoài có dấu hiệu đáng ngờ" `
                -Severity "HIGH" `
                -Summary "Phát hiện $($susNet.Count) kết nối bất thường (cổng C2 hoặc tiến trình script nối IP công cộng)." `
                -Details (Limit-List -Items $susNet.ToArray() -MaxItems 20) `
                -Why "Shell/PowerShell/mshta tự mở kết nối ra IP lạ thường là dấu hiệu reverse shell hoặc tải mã độc." `
                -HowToCheck "Kiểm tra CommandLine của PID đó bằng: Get-CimInstance Win32_Process -Filter 'ProcessId=<PID>'"
        } else {
            $summaryRows = @($estByProc.Keys | Sort-Object | ForEach-Object {
                $sample = ($estByProc[$_] | Select-Object -Unique | Select-Object -First 3) -join ", "
                "$($_): $($estByProc[$_].Count) kết nối (vd: $sample)"
            })
            Add-Finding -Id "live.outbound" -Group $grp `
                -Title "Kết nối mạng đang hoạt động (ESTABLISHED)" `
                -Severity "INFO" `
                -Summary "Không thấy kết nối cổng C2/script bất thường. Hiện có $($estByProc.Count) tiến trình đang nối ra ngoài." `
                -Details (Limit-List -Items $summaryRows -MaxItems 20)
        }
    } catch {
        Add-Finding -Id "live.net" -Group $grp -Title "Kết nối mạng & Cổng mở" -Severity "SKIP" -Summary "Không đọc được Get-NetTCPConnection: $($_.Exception.Message)"
    }
}

# ---------------------------------------------------------------------------
# Nhóm 2: Điểm bám trụ, Tự khởi động & Cửa hậu
# ---------------------------------------------------------------------------

function Invoke-Persistence {
    $grp = "persistence"

    # 2.1 Registry Run / RunOnce + Winlogon + Startup folder
    try {
        $regPaths = @(
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
            "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
            "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
        )
        $allRun = New-Object System.Collections.Generic.List[string]
        $susRun = New-Object System.Collections.Generic.List[string]

        foreach ($rp in $regPaths) {
            if (-not (Test-Path -LiteralPath $rp)) { continue }
            $item = Get-ItemProperty -LiteralPath $rp -ErrorAction SilentlyContinue
            if ($null -eq $item) { continue }
            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -like "PS*") { continue }
                $val = [string]$prop.Value
                $row = "$($prop.Name) ($rp) -> $(Redact-Text (Shorten-Home ($val.Substring(0, [Math]::Min(160, $val.Length)))))"
                $allRun.Add($row)
                if ($null -ne (Test-SuspiciousCommand -Cmd $val)) {
                    $susRun.Add($row)
                }
            }
        }

        # Startup folders
        $startupDirs = @(
            (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"),
            (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp")
        )
        foreach ($sd in $startupDirs) {
            if (-not (Test-Path -LiteralPath $sd -PathType Container)) { continue }
            foreach ($f in @(Get-ChildItem -LiteralPath $sd -File -ErrorAction SilentlyContinue)) {
                if ($f.Name -ieq "desktop.ini") { continue }
                $row = "[Startup Folder] $($f.Name) ($(Shorten-Home $f.FullName))"
                $allRun.Add($row)
                if ($f.Extension.ToLowerInvariant() -in @(".vbs", ".js", ".jse", ".ps1", ".bat", ".cmd", ".hta", ".scr")) {
                    $susRun.Add("[Script tự chạy trong Startup] $row")
                }
            }
        }

        # Winlogon Shell & Userinit
        $wl = Get-ItemProperty -LiteralPath "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
        if ($null -ne $wl) {
            $sh = ([string]$wl.Shell).Trim()
            $ui = ([string]$wl.Userinit).Trim()
            if ($sh -and ($sh.ToLowerInvariant() -ne "explorer.exe")) {
                $susRun.Add("[CRITICAL Winlogon Shell bị thay đổi] Shell = $sh")
            }
            if ($ui -and ($ui.ToLowerInvariant() -notmatch 'userinit\.exe')) {
                $susRun.Add("[CRITICAL Winlogon Userinit bị thay đổi] Userinit = $ui")
            }
        }

        if ($susRun.Count -gt 0) {
            Add-Finding -Id "persist.win_reg" -Group $grp `
                -Title "Registry Run / Startup / Winlogon có mục đáng ngờ" `
                -Severity "CRITICAL" `
                -Summary "Phát hiện $($susRun.Count) mục tự khởi động đáng ngờ trong tổng $($allRun.Count) mục." `
                -Details (Limit-List -Items $susRun.ToArray() -MaxItems 25) `
                -Why "Mã độc Windows rất hay ghi vào Registry Run, thư mục Startup (file .vbs/.ps1/.bat) hoặc sửa Winlogon để tự chạy lại sau khi khởi động." `
                -HowToCheck "Kiểm tra bằng Task Manager -> Startup Apps, 'regedit' hoặc Microsoft Sysinternals Autoruns."
        } else {
            Add-Finding -Id "persist.win_reg" -Group $grp `
                -Title "Registry Run / RunOnce, Startup & Winlogon" `
                -Severity $(if ($allRun.Count -gt 0) { "INFO" } else { "OK" }) `
                -Summary "Winlogon bình thường; có $($allRun.Count) mục tự khởi động đã đăng ký." `
                -Details (Limit-List -Items $allRun.ToArray() -MaxItems 25)
        }
    } catch {
        Add-Finding -Id "persist.win_reg" -Group $grp -Title "Registry Run & Winlogon" -Severity "SKIP" -Summary "Không đọc được Registry: $($_.Exception.Message)"
    }

    # 2.2 Scheduled Tasks ngoài Microsoft
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
        $allTasks = New-Object System.Collections.Generic.List[string]
        $susTasks = New-Object System.Collections.Generic.List[string]

        foreach ($t in $tasks) {
            $acts = @($t.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join "; "
            $row = "$($t.TaskPath)$($t.TaskName) -> $(Redact-Text (Shorten-Home ($acts.Substring(0, [Math]::Min(160, $acts.Length)))))"
            $allTasks.Add($row)
            if ($null -ne (Test-SuspiciousCommand -Cmd $acts)) {
                $susTasks.Add($row)
            }
        }

        if ($susTasks.Count -gt 0) {
            Add-Finding -Id "persist.win_tasks" -Group $grp `
                -Title "Scheduled Tasks ngoài Microsoft có lệnh đáng ngờ" `
                -Severity "CRITICAL" `
                -Summary "Phát hiện $($susTasks.Count) tác vụ hẹn giờ khớp mẫu mã độc/LOLBin." `
                -Details (Limit-List -Items $susTasks.ToArray() -MaxItems 20) `
                -Why "Scheduled Task chạy PowerShell ẩn hoặc thực thi file trong Temp là kỹ thuật ẩn mình phổ biến nhất trên Windows." `
                -HowToCheck "Mở Task Scheduler ('taskschd.msc') để kiểm tra chi tiết và Disable/Delete tác vụ lạ."
        } else {
            Add-Finding -Id "persist.win_tasks" -Group $grp `
                -Title "Scheduled Tasks ngoài Microsoft" `
                -Severity $(if ($allTasks.Count -gt 0) { "INFO" } else { "OK" }) `
                -Summary "Không thấy tác vụ khớp mẫu nguy hiểm. Hiện có $($allTasks.Count) tác vụ bên thứ 3 đang bật." `
                -Details (Limit-List -Items $allTasks.ToArray() -MaxItems 25)
        }
    } catch {
        Add-Finding -Id "persist.win_tasks" -Group $grp -Title "Scheduled Tasks ngoài Microsoft" -Severity "SKIP" -Summary "Không đọc được Scheduled Tasks: $($_.Exception.Message)"
    }

    # 2.3 WMI Event Subscriptions (fileless persistence)
    try {
        $wmi = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
        if ($wmi.Count -gt 0) {
            $rows = @($wmi | ForEach-Object { "$($_.Filter) -> $($_.Consumer)" })
            Add-Finding -Id "persist.win_wmi" -Group $grp `
                -Title "Phát hiện WMI Event Subscription (điểm bám trụ nâng cao)" `
                -Severity "HIGH" `
                -Summary "Có $($wmi.Count) WMI Event Subscription trong root\subscription." `
                -Details (Limit-List -Items $rows -MaxItems 15) `
                -Why "Người dùng bình thường gần như không bao giờ dùng WMI Event Subscription — đây là kỹ thuật ẩn backdoor không cần file." `
                -HowToCheck "Chạy 'Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer' hoặc kiểm tra bằng Sysinternals Autoruns."
        } else {
            Add-Finding -Id "persist.win_wmi" -Group $grp -Title "WMI Event Subscriptions" -Severity "OK" -Summary "Không có WMI Event Subscription lạ."
        }
    } catch {
        $hint = if (-not $Script:IsAdmin) { " (chạy PowerShell bằng Run as Administrator để quét WMI)." } else { ": $($_.Exception.Message)" }
        Add-Finding -Id "persist.win_wmi" -Group $grp -Title "WMI Event Subscriptions" -Severity "SKIP" -Summary "Không đọc được root\subscription$hint"
    }

    # 2.4 Tệp hosts
    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    $hostsText = Read-SafeText -Path $hostsPath
    if ($null -eq $hostsText) {
        Add-Finding -Id "persist.hosts" -Group $grp -Title "Tệp cấu hình hosts" -Severity "SKIP" -Summary "Không đọc được $hostsPath."
    } else {
        $extHosts = New-Object System.Collections.Generic.List[string]
        $locHosts = New-Object System.Collections.Generic.List[string]
        $lineNo = 0
        foreach ($rawLine in ($hostsText -split "`r?`n")) {
            $lineNo++
            $clean = ($rawLine -split "#", 2)[0].Trim()
            if (-not $clean) { continue }
            $parts = $clean -split "\s+"
            if ($parts.Count -lt 2) { continue }
            $ip = $parts[0]
            $domains = ($parts[1..($parts.Count - 1)] -join " ")
            if (($ip -in @("127.0.0.1", "::1")) -and ($parts[1..($parts.Count - 1)] -contains "localhost")) { continue }
            $row = "dòng ${lineNo}: $ip -> $domains"
            if ($ip -in @("127.0.0.1", "0.0.0.0", "::1")) { $locHosts.Add($row) } else { $extHosts.Add($row) }
        }
        if ($extHosts.Count -gt 0) {
            Add-Finding -Id "persist.hosts" -Group $grp `
                -Title "Tệp hosts có dòng trỏ tên miền sang IP bên ngoài" `
                -Severity "WARN" `
                -Summary "Có $($extHosts.Count) dòng trỏ sang IP ngoài (và $($locHosts.Count) dòng local)." `
                -Details (Limit-List -Items (@($extHosts.ToArray()) + @($locHosts.ToArray())) -MaxItems 25) `
                -Why "Mã độc hay sửa file hosts để chuyển hướng trang ngân hàng/đăng nhập sang server giả hoặc chặn cập nhật antivirus." `
                -HowToCheck "Mở $hostsPath để kiểm tra lại các dòng IP ngoài."
        } else {
            $note = if ($locHosts.Count -gt 0) { " (có $($locHosts.Count) dòng local dev)." } else { "." }
            Add-Finding -Id "persist.hosts" -Group $grp -Title "Tệp cấu hình hosts" -Severity "OK" -Summary "Không có dòng trỏ tên miền ra IP ngoài$note" -Details (Limit-List -Items $locHosts.ToArray() -MaxItems 15)
        }
    }

    # 2.5 ~/.ssh/authorized_keys (chỉ public key)
    $akPath = Join-Path $env:USERPROFILE ".ssh\authorized_keys"
    if (Test-Path -LiteralPath $akPath -PathType Leaf) {
        $akText = Read-SafeText -Path $akPath
        if ($null -ne $akText) {
            $keys = New-Object System.Collections.Generic.List[string]
            $ln = 0
            foreach ($line in ($akText -split "`r?`n")) {
                $ln++
                $s = $line.Trim()
                if (-not $s -or $s.StartsWith("#")) { continue }
                $tok = $s -split "\s+"
                $ktype = if ($tok.Count -ge 1) { $tok[0] } else { "unknown" }
                $comment = if ($tok.Count -ge 3) { $tok[2] } else { "(không có comment)" }
                $keys.Add("dòng ${ln}: $ktype — $comment")
            }
            if ($keys.Count -gt 0) {
                Add-Finding -Id "persist.ssh_authorized_keys" -Group $grp `
                    -Title "Tệp ~/.ssh/authorized_keys có khoá cho phép SSH vào máy" `
                    -Severity "WARN" `
                    -Summary "Có $($keys.Count) public key được phép đăng nhập SSH vào máy này." `
                    -Details (Limit-List -Items $keys.ToArray() -MaxItems 20) `
                    -Why "Kẻ tấn công có thể chèn public key vào authorized_keys để mở cửa hậu SSH dài hạn." `
                    -HowToCheck "Mở '~\.ssh\authorized_keys' và xoá dòng nào không phải của bạn."
            } else {
                Add-Finding -Id "persist.ssh_authorized_keys" -Group $grp -Title "SSH authorized_keys" -Severity "OK" -Summary "Tệp authorized_keys trống."
            }
        }
    } else {
        Add-Finding -Id "persist.ssh_authorized_keys" -Group $grp -Title "SSH authorized_keys" -Severity "OK" -Summary "Không có tệp ~\.ssh\authorized_keys."
    }
}

# ---------------------------------------------------------------------------
# Nhóm 3: Độ sạch App, Extension trình duyệt / IDE, npm global & AI/MCP
# ---------------------------------------------------------------------------

function Resolve-ExtName {
    param([string]$VerDir, [string]$RawName)
    if (-not ($RawName.StartsWith("__MSG_") -and $RawName.EndsWith("__"))) { return $RawName }
    $key = $RawName.Substring(6, $RawName.Length - 8)
    foreach ($loc in @("en", "en_US", "vi")) {
        $msgFile = Join-Path $VerDir "_locales\$loc\messages.json"
        $txt = Read-SafeText -Path $msgFile
        if (-not $txt) { continue }
        try {
            $obj = $txt | ConvertFrom-Json
            foreach ($prop in $obj.PSObject.Properties) {
                if ($prop.Name -ieq $key -and $null -ne $prop.Value.message) {
                    return [string]$prop.Value.message
                }
            }
        } catch {}
    }
    return $RawName
}

function Invoke-ToolsIntegrity {
    $grp = "tools"

    # 3.1 Chữ ký số Authenticode của tiến trình ngoài C:\Windows
    if ($Fast) {
        Add-Finding -Id "tools.win_signatures" -Group $grp -Title "Chữ ký số tiến trình ngoài C:\Windows" -Severity "SKIP" -Summary "Đã bỏ qua do chạy chế độ -Fast."
    } else {
        try {
            $paths = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
                Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -notlike "C:\Windows\*") } |
                Select-Object -ExpandProperty ExecutablePath -Unique)
            $tampered = New-Object System.Collections.Generic.List[string]
            $unsigned = New-Object System.Collections.Generic.List[string]
            foreach ($p in $paths) {
                if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
                $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
                if ($null -eq $sig) { continue }
                $st = [string]$sig.Status
                if ($st -eq "HashMismatch") {
                    $tampered.Add("$(Shorten-Home $p) (HashMismatch — TỆP BỊ CHỈNH SỬA SAU KHI KÝ!)")
                } elseif ($st -ne "Valid") {
                    $unsigned.Add("$(Shorten-Home $p) ($st)")
                }
            }
            if ($tampered.Count -gt 0) {
                Add-Finding -Id "tools.win_signatures" -Group $grp `
                    -Title "Phát hiện file đang chạy bị HỎNG CHỮ KÝ SỐ (HashMismatch)" `
                    -Severity "HIGH" `
                    -Summary "Kiểm $($paths.Count) tệp chạy ngoài C:\Windows: $($tampered.Count) tệp bị chỉnh sửa chữ ký, $($unsigned.Count) tệp chưa ký." `
                    -Details (Limit-List -Items (@($tampered.ToArray()) + @($unsigned.ToArray())) -MaxItems 25) `
                    -Why "File bị HashMismatch nghĩa là mã thực thi đã bị sửa đổi sau khi hãng phát hành ký số — dấu hiệu điển hình của crack cài mã độc hoặc virus chèn mã." `
                    -HowToCheck "Lấy hash bằng 'Get-FileHash <đường_dẫn>' và kiểm tra trên VirusTotal; gỡ và cài lại bản gốc từ trang chủ."
            } elseif ($unsigned.Count -gt 0) {
                Add-Finding -Id "tools.win_signatures" -Group $grp `
                    -Title "Tiến trình đang chạy chưa có chữ ký số hợp lệ" `
                    -Severity "WARN" `
                    -Summary "Kiểm $($paths.Count) tệp chạy ngoài C:\Windows: có $($unsigned.Count) tệp chưa ký số Authenticode." `
                    -Details (Limit-List -Items $unsigned.ToArray() -MaxItems 25) `
                    -Why "Đa số phần mềm chính thống trên Windows đều có chữ ký số; file chưa ký (trừ tool dev tự build) cần được rà lại." `
                    -HowToCheck "Xác minh tệp lạ bằng 'Get-FileHash <đường_dẫn>' và tra trên VirusTotal."
            } else {
                Add-Finding -Id "tools.win_signatures" -Group $grp -Title "Chữ ký số tiến trình ngoài C:\Windows" -Severity "OK" -Summary "Toàn bộ $($paths.Count) tệp thực thi đang chạy ngoài C:\Windows đều có chữ ký số hợp lệ."
            }
        } catch {
            Add-Finding -Id "tools.win_signatures" -Group $grp -Title "Chữ ký số tiến trình ngoài C:\Windows" -Severity "SKIP" -Summary "Không kiểm được chữ ký số: $($_.Exception.Message)"
        }
    }

    # 3.2 Extension trình duyệt (Chrome, Edge, Brave, Chromium)
    $trustedHosts = @("clients2.google.com", "edge.microsoft.com", "go-updater.brave.com", "brave-core-ext.s3.brave.com")
    $broadHosts = @("<all_urls>", "*://*/*", "http://*/*", "https://*/*")
    $hiPerms = @("debugger", "nativeMessaging", "proxy")
    $medPerms = @("cookies", "webRequestBlocking", "clipboardRead", "management", "privacy")

    $browsers = @(
        @{ Name = "Chrome";   Path = (Join-Path $env:LOCALAPPDATA "Google\Chrome\User Data") },
        @{ Name = "Edge";     Path = (Join-Path $env:LOCALAPPDATA "Microsoft\Edge\User Data") },
        @{ Name = "Brave";    Path = (Join-Path $env:LOCALAPPDATA "BraveSoftware\Brave-Browser\User Data") },
        @{ Name = "Chromium"; Path = (Join-Path $env:LOCALAPPDATA "Chromium\User Data") }
    )
    $extHigh = New-Object System.Collections.Generic.List[string]
    $extWarn = New-Object System.Collections.Generic.List[string]
    $seenExt = @{}
    $extTotal = 0

    foreach ($b in $browsers) {
        if (-not (Test-Path -LiteralPath $b.Path -PathType Container)) { continue }
        $profiles = @(Get-ChildItem -LiteralPath $b.Path -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" })
        foreach ($prof in $profiles) {
            $extRoot = Join-Path $prof.FullName "Extensions"
            if (-not (Test-Path -LiteralPath $extRoot -PathType Container)) { continue }
            foreach ($extDir in @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue)) {
                if ($extDir.Name -eq "Temp") { continue }
                $dedupKey = "$($b.Name)|$($extDir.Name)"
                if ($seenExt.ContainsKey($dedupKey)) { continue }
                $vers = @(Get-ChildItem -LiteralPath $extDir.FullName -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending)
                if ($vers.Count -eq 0) { continue }
                $verDir = $vers[0].FullName
                $mText = Read-SafeText -Path (Join-Path $verDir "manifest.json")
                if (-not $mText) { continue }
                try { $m = $mText | ConvertFrom-Json } catch { continue }

                $seenExt[$dedupKey] = $true
                $extTotal++

                $perms = @()
                if ($m.PSObject.Properties["permissions"]) { $perms += @($m.permissions | Where-Object { $_ -is [string] }) }
                $hostPerms = @()
                if ($m.PSObject.Properties["host_permissions"]) { $hostPerms += @($m.host_permissions | Where-Object { $_ -is [string] }) }
                $allHosts = $perms + $hostPerms
                $hasBroad = $false
                foreach ($bh in $broadHosts) { if ($allHosts -contains $bh) { $hasBroad = $true; break } }

                $updateUrl = if ($m.PSObject.Properties["update_url"]) { [string]$m.update_url } else { "" }
                $uHost = ""
                if ($updateUrl) {
                    try { $uHost = ([System.Uri]$updateUrl).Host.ToLowerInvariant() } catch {}
                }
                $trusted = $false
                foreach ($th in $trustedHosts) { if ($uHost -and $uHost.EndsWith($th)) { $trusted = $true; break } }
                $sideloaded = (-not $updateUrl) -or (-not $trusted)

                $reasons = New-Object System.Collections.Generic.List[string]
                $sev = "OK"
                if ($sideloaded) {
                    $reasons.Add($(if (-not $updateUrl) { "cài ngoài Store chính chủ" } else { "update_url lạ ($uHost)" }))
                    $sev = "WARN"
                }
                $matchedHi = @($perms | Where-Object { $hiPerms -contains $_ } | Sort-Object -Unique)
                if ($matchedHi.Count -gt 0) {
                    $reasons.Add("quyền cấp cao: $($matchedHi -join ', ')")
                    $sev = "HIGH"
                }
                $matchedMed = @($perms | Where-Object { $medPerms -contains $_ } | Sort-Object -Unique)
                if ($matchedMed.Count -gt 0 -and $hasBroad) {
                    $reasons.Add("quyền nhạy cảm ($($matchedMed -join ', ')) trên mọi trang web")
                    if ($sideloaded) { $sev = "HIGH" } elseif ($sev -ne "HIGH") { $sev = "WARN" }
                }

                if ($sev -in @("HIGH", "WARN")) {
                    $rawName = if ($m.PSObject.Properties["name"]) { [string]$m.name } else { $extDir.Name }
                    $extName = Resolve-ExtName -VerDir $verDir -RawName $rawName
                    $row = "[$($b.Name)/$($prof.Name)] $extName ($($extDir.Name)) — $($reasons -join '; ')"
                    if ($sev -eq "HIGH") { $extHigh.Add($row) } else { $extWarn.Add($row) }
                }
            }
        }
    }

    if ($extHigh.Count -gt 0) {
        Add-Finding -Id "tools.browser_ext" -Group $grp `
            -Title "Extension trình duyệt có quyền rất cao hoặc cài ngoài Store" `
            -Severity "HIGH" `
            -Summary "Quét $extTotal extension: $($extHigh.Count) mức CAO, $($extWarn.Count) mức CẢNH BÁO." `
            -Details (Limit-List -Items (@($extHigh.ToArray()) + @($extWarn.ToArray())) -MaxItems 25) `
            -Why "Extension độc hại có quyền debugger/cookies/<all_urls>/nativeMessaging có thể đánh cắp toàn bộ phiên đăng nhập web." `
            -HowToCheck "Mở 'chrome://extensions' hoặc 'edge://extensions', rà và gỡ bỏ ngay cái nào không nhận ra."
    } elseif ($extWarn.Count -gt 0) {
        Add-Finding -Id "tools.browser_ext" -Group $grp `
            -Title "Extension trình duyệt có quyền rộng / cài ngoài Store" `
            -Severity "WARN" `
            -Summary "Quét $extTotal extension: không có mức CAO, có $($extWarn.Count) mục cần rà lại." `
            -Details (Limit-List -Items $extWarn.ToArray() -MaxItems 25) `
            -HowToCheck "Mở 'chrome://extensions' để giới hạn 'Site access' hoặc gỡ cái không dùng."
    } else {
        Add-Finding -Id "tools.browser_ext" -Group $grp -Title "Extension trình duyệt" -Severity "OK" -Summary "Đã quét $extTotal extension trình duyệt: không thấy cái nào có quyền quá nhạy cảm hoặc cài ngoài Store."
    }

    # 3.3 Extension IDE (VS Code / Cursor / Windsurf / Antigravity)
    $ideDirs = @(
        @{ Name = "VS Code";     Path = (Join-Path $env:USERPROFILE ".vscode\extensions") },
        @{ Name = "Cursor";      Path = (Join-Path $env:USERPROFILE ".cursor\extensions") },
        @{ Name = "Windsurf";    Path = (Join-Path $env:USERPROFILE ".windsurf\extensions") },
        @{ Name = "Antigravity"; Path = (Join-Path $env:USERPROFILE ".antigravity\extensions") }
    )
    $ideSideload = New-Object System.Collections.Generic.List[string]
    $ideTotal = 0
    foreach ($ide in $ideDirs) {
        if (-not (Test-Path -LiteralPath $ide.Path -PathType Container)) { continue }
        foreach ($d in @(Get-ChildItem -LiteralPath $ide.Path -Directory -ErrorAction SilentlyContinue)) {
            if ($d.Name.StartsWith(".")) { continue }
            $pt = Read-SafeText -Path (Join-Path $d.FullName "package.json")
            if (-not $pt) { continue }
            try { $pkg = $pt | ConvertFrom-Json } catch { continue }
            $ideTotal++
            $hasMeta = $pkg.PSObject.Properties["__metadata"] -and ($null -ne $pkg.__metadata)
            $hasVsix = Test-Path -LiteralPath (Join-Path $d.FullName ".vsixmanifest") -PathType Leaf
            if (-not $hasMeta -and -not $hasVsix) {
                $n = if ($pkg.PSObject.Properties["name"]) { $pkg.name } else { $d.Name }
                $v = if ($pkg.PSObject.Properties["version"]) { $pkg.version } else { "?" }
                $ideSideload.Add("[$($ide.Name)] $n v$v (không có metadata Marketplace — cài thủ công/sideload)")
            }
        }
    }
    if ($ideSideload.Count -gt 0) {
        Add-Finding -Id "tools.ide_ext" -Group $grp -Title "Extension IDE cài ngoài Marketplace" -Severity "WARN" `
            -Summary "Quét $ideTotal extension IDE: có $($ideSideload.Count) mục không có metadata Marketplace." `
            -Details (Limit-List -Items $ideSideload.ToArray() -MaxItems 20) `
            -Why "Extension IDE chạy toàn quyền tài khoản Windows của bạn (đọc được mọi repo và biến môi trường)." `
            -HowToCheck "Xác nhận là extension bạn tự cài; nếu không rõ nguồn gốc thì gỡ bỏ."
    } else {
        Add-Finding -Id "tools.ide_ext" -Group $grp -Title "Extension IDE (VS Code / Cursor / Windsurf / Antigravity)" -Severity "OK" -Summary "Đã quét $ideTotal extension IDE: không thấy extension cài ngoài Marketplace."
    }

    # 3.4 Gói npm global (offline, kiểm tra preinstall/install/postinstall)
    $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
    if ($null -eq $npmCmd) {
        Add-Finding -Id "tools.npm_global" -Group $grp -Title "Gói npm global" -Severity "SKIP" -Summary "Không tìm thấy npm trong PATH."
    } else {
        try {
            $npmRoot = (& npm root -g 2>$null | Select-Object -First 1)
            if ($npmRoot -and (Test-Path -LiteralPath $npmRoot.Trim() -PathType Container)) {
                $rootPath = $npmRoot.Trim()
                $pkgDirs = New-Object System.Collections.Generic.List[string]
                foreach ($e in @(Get-ChildItem -LiteralPath $rootPath -Directory -ErrorAction SilentlyContinue)) {
                    if ($e.Name.StartsWith(".")) { continue }
                    if ($e.Name.StartsWith("@")) {
                        foreach ($sub in @(Get-ChildItem -LiteralPath $e.FullName -Directory -ErrorAction SilentlyContinue)) {
                            $pkgDirs.Add($sub.FullName)
                        }
                    } else {
                        $pkgDirs.Add($e.FullName)
                    }
                }
                $susNpm = New-Object System.Collections.Generic.List[string]
                $lifeNpm = New-Object System.Collections.Generic.List[string]
                foreach ($pd in $pkgDirs) {
                    $pt = Read-SafeText -Path (Join-Path $pd "package.json")
                    if (-not $pt) { continue }
                    try { $pkg = $pt | ConvertFrom-Json } catch { continue }
                    if (-not ($pkg.PSObject.Properties["scripts"]) -or $null -eq $pkg.scripts) { continue }
                    $pname = if ($pkg.PSObject.Properties["name"]) { $pkg.name } else { [System.IO.Path]::GetFileName($pd) }
                    $pver = if ($pkg.PSObject.Properties["version"]) { $pkg.version } else { "?" }
                    foreach ($hk in @("preinstall", "install", "postinstall")) {
                        if (-not ($pkg.scripts.PSObject.Properties[$hk])) { continue }
                        $cmd = [string]$pkg.scripts.$hk
                        if (-not $cmd) { continue }
                        $row = "${pname}@${pver} [$hk]: $(Redact-Text ($cmd.Substring(0, [Math]::Min(120, $cmd.Length))))"
                        $lifeNpm.Add($row)
                        if ($null -ne (Test-SuspiciousCommand -Cmd $cmd)) { $susNpm.Add($row) }
                    }
                }
                if ($susNpm.Count -gt 0) {
                    Add-Finding -Id "tools.npm_global" -Group $grp -Title "Gói npm global có install script nguy hiểm" -Severity "HIGH" `
                        -Summary "Quét $($pkgDirs.Count) gói npm global: phát hiện $($susNpm.Count) script đáng ngờ." `
                        -Details (Limit-List -Items $susNpm.ToArray() -MaxItems 20)
                } else {
                    Add-Finding -Id "tools.npm_global" -Group $grp -Title "Gói npm global (install scripts)" `
                        -Severity $(if ($lifeNpm.Count -gt 0) { "INFO" } else { "OK" }) `
                        -Summary "Quét $($pkgDirs.Count) gói npm global: không có install script độc hại ($($lifeNpm.Count) gói có lifecycle script thông thường)." `
                        -Details (Limit-List -Items $lifeNpm.ToArray() -MaxItems 15)
                }
            } else {
                Add-Finding -Id "tools.npm_global" -Group $grp -Title "Gói npm global" -Severity "OK" -Summary "Không có thư mục npm global."
            }
        } catch {
            Add-Finding -Id "tools.npm_global" -Group $grp -Title "Gói npm global" -Severity "SKIP" -Summary "Không quét được npm global."
        }
    }

    # 3.5 AI MCP & Hooks (chỉ metadata: tên + command/URL không query; tuyệt đối không đọc env/headers)
    $aiItems = New-Object System.Collections.Generic.List[string]
    $aiSus = New-Object System.Collections.Generic.List[string]

    $claudeSettings = Join-Path $env:USERPROFILE ".claude\settings.json"
    $csText = Read-SafeText -Path $claudeSettings
    if ($csText) {
        try {
            $cs = $csText | ConvertFrom-Json
            if ($cs.PSObject.Properties["hooks"] -and $null -ne $cs.hooks) {
                foreach ($ev in $cs.hooks.PSObject.Properties) {
                    foreach ($ent in @($ev.Value)) {
                        if ($null -eq $ent -or -not ($ent.PSObject.Properties["hooks"])) { continue }
                        foreach ($h in @($ent.hooks)) {
                            if ($null -eq $h -or -not ($h.PSObject.Properties["command"])) { continue }
                            $cmd = [string]$h.command
                            if (-not $cmd) { continue }
                            $row = "[Claude Hook:$($ev.Name)] $(Shorten-Home (Redact-Text ($cmd.Substring(0, [Math]::Min(140, $cmd.Length)))))"
                            $aiItems.Add($row)
                            if ($null -ne (Test-SuspiciousCommand -Cmd $cmd)) { $aiSus.Add($row) }
                        }
                    }
                }
            }
        } catch {}
    }

    $mcpFiles = @(
        @{ Label = "Claude"; Path = (Join-Path $env:USERPROFILE ".claude.json") },
        @{ Label = "Cursor"; Path = (Join-Path $env:USERPROFILE ".cursor\mcp.json") }
    )
    foreach ($mf in $mcpFiles) {
        $raw = Read-SafeText -Path $mf.Path
        if (-not $raw) { continue }
        try { $j = $raw | ConvertFrom-Json } catch { continue }
        if (-not ($j.PSObject.Properties["mcpServers"]) -or $null -eq $j.mcpServers) { continue }
        foreach ($sp in $j.mcpServers.PSObject.Properties) {
            $sc = $sp.Value
            if ($null -eq $sc) { continue }
            $target = ""
            if ($sc.PSObject.Properties["url"] -and $sc.url) {
                $target = Sanitize-UrlNoQuery -RawUrl ([string]$sc.url)
            } else {
                $cmd = if ($sc.PSObject.Properties["command"]) { [string]$sc.command } else { "" }
                $argStr = if ($sc.PSObject.Properties["args"]) { (@($sc.args) -join " ") } else { "" }
                $joined = ("$cmd $argStr").Trim()
                $target = Shorten-Home (Redact-Text ($joined.Substring(0, [Math]::Min(140, $joined.Length))))
            }
            $row = "[$($mf.Label) MCP: $($sp.Name)] -> $target"
            $aiItems.Add($row)
            if ($null -ne (Test-SuspiciousCommand -Cmd $target)) { $aiSus.Add($row) }
        }
    }

    if ($aiSus.Count -gt 0) {
        Add-Finding -Id "tools.ai_mcp" -Group $grp -Title "Cấu hình AI MCP / Hook có lệnh đáng ngờ" -Severity "HIGH" `
            -Summary "Phát hiện $($aiSus.Count) mục MCP/hook khớp mẫu nguy hiểm trong tổng $($aiItems.Count) mục." `
            -Details (Limit-List -Items $aiSus.ToArray() -MaxItems 20)
    } elseif ($aiItems.Count -gt 0) {
        Add-Finding -Id "tools.ai_mcp" -Group $grp -Title "Kiểm kê MCP servers & AI Hooks (chỉ metadata, không đọc token)" -Severity "INFO" `
            -Summary "Đang đăng ký $($aiItems.Count) MCP server / AI hook (không phát hiện mẫu lệnh độc hại)." `
            -Details (Limit-List -Items $aiItems.ToArray() -MaxItems 25)
    } else {
        Add-Finding -Id "tools.ai_mcp" -Group $grp -Title "AI MCP & Hooks" -Severity "OK" -Summary "Không thấy cấu hình MCP/hook nào hoặc chưa cài."
    }
}

# ---------------------------------------------------------------------------
# Nhóm 4: Lá chắn Windows & Vệ sinh tệp nhạy cảm
# ---------------------------------------------------------------------------

function Invoke-Defenses {
    $grp = "defenses"

    # 4.1 Windows Defender
    try {
        $def = Get-MpComputerStatus -ErrorAction Stop
        if ($def.RealTimeProtectionEnabled -eq $false) {
            Add-Finding -Id "def.win_defender" -Group $grp -Title "Windows Defender Real-Time Protection đang TẮT" -Severity "CRITICAL" `
                -Summary "RealTime=False, TamperProtection=$($def.IsTamperProtected), tuổi chữ ký virus: $($def.AntivirusSignatureAge) ngày." `
                -Why "Tắt Real-Time Protection khiến máy không còn lá chắn chặn mã độc tức thời (trừ khi bạn cài antivirus khác thay thế)." `
                -HowToCheck "Mở Windows Security → Virus & threat protection để kiểm tra."
        } else {
            $age = $def.AntivirusSignatureAge
            $sev = if ($age -gt 7) { "WARN" } else { "OK" }
            Add-Finding -Id "def.win_defender" -Group $grp -Title "Windows Defender" -Severity $sev `
                -Summary "RealTime=BẬT, TamperProtection=$($def.IsTamperProtected), chữ ký virus cách đây $age ngày."
        }
    } catch {
        Add-Finding -Id "def.win_defender" -Group $grp -Title "Windows Defender" -Severity "SKIP" -Summary "Không đọc được Get-MpComputerStatus (có thể dùng antivirus bên thứ 3 hoặc bị giới hạn quyền)."
    }

    # 4.2 Windows Defender Exclusions (chỗ mã độc cực hay tự thêm vào!)
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $excl = New-Object System.Collections.Generic.List[string]
        foreach ($x in @($pref.ExclusionPath)) { if ($x) { $excl.Add("[Path] $x") } }
        foreach ($x in @($pref.ExclusionProcess)) { if ($x) { $excl.Add("[Process] $x") } }
        foreach ($x in @($pref.ExclusionExtension)) { if ($x) { $excl.Add("[Ext] $x") } }

        if ($excl.Count -gt 0) {
            Add-Finding -Id "def.win_exclusions" -Group $grp -Title "Windows Defender có danh sách loại trừ (Exclusions)" -Severity "HIGH" `
                -Summary "Phát hiện $($excl.Count) mục đang bị loại trừ khỏi quét virus của Windows Defender!" `
                -Details (Limit-List -Items $excl.ToArray() -MaxItems 25) `
                -Why "Mã độc Windows cực hay tự thêm thư mục (vd C:\Users\Public, %TEMP%, ổ C:\) hoặc file .exe vào Defender Exclusions để tránh bị phát hiện." `
                -HowToCheck "Mở Windows Security → Virus & threat protection → Manage settings → Exclusions và xoá ngay mục lạ."
        } else {
            $note = if (-not $Script:IsAdmin) { " (lưu ý: Windows 11 có thể ẩn Exclusions nếu không chạy quyền Administrator)." } else { "." }
            Add-Finding -Id "def.win_exclusions" -Group $grp -Title "Windows Defender Exclusions" -Severity $(if ($Script:IsAdmin) { "OK" } else { "INFO" }) `
                -Summary "Không thấy mục loại trừ nào$note"
        }
    } catch {
        Add-Finding -Id "def.win_exclusions" -Group $grp -Title "Windows Defender Exclusions" -Severity "SKIP" -Summary "Không đọc được Defender Exclusions (thử chạy PowerShell với Run as Administrator)."
    }

    # 4.3 Windows Firewall
    try {
        $fws = @(Get-NetFirewallProfile -ErrorAction Stop)
        $offFw = @($fws | Where-Object { -not $_.Enabled } | Select-Object -ExpandProperty Name)
        if ($offFw.Count -gt 0) {
            Add-Finding -Id "def.win_fw" -Group $grp -Title "Windows Firewall đang bị TẮT" -Severity "HIGH" `
                -Summary "Đang tắt tường lửa trên profile: $($offFw -join ', ')." `
                -Why "Tắt tường lửa khiến các cổng mở trên máy dễ bị quét và truy cập trái phép khi dùng Wi-Fi công cộng." `
                -HowToCheck "Bật lại tại Windows Security → Firewall & network protection."
        } else {
            Add-Finding -Id "def.win_fw" -Group $grp -Title "Windows Firewall" -Severity "OK" -Summary "Cả 3 profile tường lửa (Domain, Private, Public) đều đang BẬT."
        }
    } catch {
        Add-Finding -Id "def.win_fw" -Group $grp -Title "Windows Firewall" -Severity "SKIP" -Summary "Không kiểm được trạng thái Windows Firewall."
    }

    # 4.4 UAC
    try {
        $uac = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction Stop).EnableLUA
        if ($uac -eq 0) {
            Add-Finding -Id "def.win_uac" -Group $grp -Title "UAC (User Account Control) đang TẮT" -Severity "HIGH" `
                -Summary "EnableLUA = 0 — mọi chương trình có thể leo quyền Administrator mà không hỏi." `
                -HowToCheck "Mở Control Panel → User Account Control settings và kéo lên mức mặc định."
        } else {
            Add-Finding -Id "def.win_uac" -Group $grp -Title "UAC (User Account Control)" -Severity "OK" -Summary "UAC đang BẬT."
        }
    } catch {
        Add-Finding -Id "def.win_uac" -Group $grp -Title "UAC (User Account Control)" -Severity "SKIP" -Summary "Không đọc được trạng thái UAC."
    }

    # 4.5 Remote Desktop (RDP)
    try {
        $rdp = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop).fDenyTSConnections
        if ($rdp -eq 0) {
            Add-Finding -Id "def.win_rdp" -Group $grp -Title "Remote Desktop (RDP) đang BẬT" -Severity "WARN" `
                -Summary "fDenyTSConnections = 0 — máy đang mở cho phép đăng nhập RDP từ xa." `
                -Why "Nếu bạn không dùng RDP, để mở cổng 3389 làm tăng nguy cơ bị dò mật khẩu hoặc lợi dụng truy cập từ xa." `
                -HowToCheck "Tắt tại Settings → System → Remote Desktop."
        } else {
            Add-Finding -Id "def.win_rdp" -Group $grp -Title "Remote Desktop (RDP)" -Severity "OK" -Summary "RDP đang TẮT."
        }
    } catch {
        Add-Finding -Id "def.win_rdp" -Group $grp -Title "Remote Desktop (RDP)" -Severity "SKIP" -Summary "Không đọc được trạng thái RDP."
    }

    # 4.6 Proxy hệ thống
    try {
        $prx = Get-ItemProperty -LiteralPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop
        $pEnable = if ($prx.PSObject.Properties["ProxyEnable"]) { $prx.ProxyEnable } else { 0 }
        $pSrv = if ($prx.PSObject.Properties["ProxyServer"]) { [string]$prx.ProxyServer } else { "" }
        $pPac = if ($prx.PSObject.Properties["AutoConfigURL"]) { [string]$prx.AutoConfigURL } else { "" }
        if ($pEnable -eq 1 -or -not [string]::IsNullOrWhiteSpace($pPac)) {
            Add-Finding -Id "def.proxy" -Group $grp -Title "Đang bật Proxy hệ thống" -Severity "WARN" `
                -Summary "ProxyEnable=$pEnable, ProxyServer=$pSrv, PAC=$pPac" `
                -Why "Mã độc/adware hay bật proxy ẩn để nghe lén lưu lượng web; nếu là VPN/proxy bạn tự cài thì bình thường." `
                -HowToCheck "Kiểm tra tại Settings → Network & internet → Proxy."
        } else {
            Add-Finding -Id "def.proxy" -Group $grp -Title "Cấu hình Proxy hệ thống" -Severity "OK" -Summary "Không có proxy hệ thống."
        }
    } catch {
        Add-Finding -Id "def.proxy" -Group $grp -Title "Cấu hình Proxy hệ thống" -Severity "SKIP" -Summary "Không đọc được cấu hình Proxy."
    }

    # 4.7 BitLocker (ổ C:)
    try {
        $bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
        if ($bl.ProtectionStatus -in @(1, "On")) {
            Add-Finding -Id "def.win_bitlocker" -Group $grp -Title "BitLocker (mã hoá ổ C:)" -Severity "OK" -Summary "Đang BẬT ($($bl.VolumeStatus))."
        } else {
            Add-Finding -Id "def.win_bitlocker" -Group $grp -Title "BitLocker (ổ C:) đang TẮT" -Severity "WARN" `
                -Summary "Trạng thái: $($bl.VolumeStatus) (ProtectionStatus=$($bl.ProtectionStatus))." `
                -Why "Nếu mất máy, dữ liệu trên ổ chưa mã hoá có thể bị tháo ổ đọc trực tiếp." `
                -HowToCheck "Bật Device Encryption / BitLocker trong Settings → Privacy & security."
        }
    } catch {
        Add-Finding -Id "def.win_bitlocker" -Group $grp -Title "BitLocker (ổ C:)" -Severity "SKIP" -Summary "Cần chạy PowerShell bằng Run as Administrator để đọc trạng thái BitLocker."
    }

    # 4.8 Tài khoản Administrators
    try {
        $admins = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | Select-Object -ExpandProperty Name)
        Add-Finding -Id "def.admins" -Group $grp -Title "Tài khoản nhóm Administrators" -Severity "INFO" `
            -Summary "Thành viên ($($admins.Count)): $($admins -join ', ')." `
            -HowToCheck "Đảm bảo không có tài khoản lạ nào được thêm vào nhóm Administrators."
    } catch {
        Add-Finding -Id "def.admins" -Group $grp -Title "Tài khoản nhóm Administrators" -Severity "SKIP" -Summary "Không đọc được danh sách Administrators."
    }

    # 4.9 Tệp nhạy cảm bỏ quên ở Desktop / Downloads / %USERPROFILE% (CHỈ đọc tên tệp, KHÔNG mở đọc nội dung!)
    $sensRe = '(?i)(?:^\.env(?:\..+)?$|\.(?:pem|key|p12|pfx|ppk|kdbx)$|^id_(?:rsa|ed25519|ecdsa|dsa)$|^credentials\.json$|password|secret|private[_-]?key)'
    $safeExts = @(".pub", ".md", ".txt", ".pdf", ".png", ".jpg", ".jpeg", ".webp", ".mov", ".mp4")
    $exposed = New-Object System.Collections.Generic.List[string]
    $scanDirs = @(
        (Join-Path $env:USERPROFILE "Desktop"),
        (Join-Path $env:USERPROFILE "Downloads"),
        $env:USERPROFILE
    )
    foreach ($dir in $scanDirs) {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue)) {
            $low = $f.Name.ToLowerInvariant()
            $isSafe = $false
            foreach ($se in $safeExts) { if ($low.EndsWith($se)) { $isSafe = $true; break } }
            if ($isSafe) { continue }
            if ($f.Name -match $sensRe) {
                $exposed.Add((Shorten-Home $f.FullName))
            }
        }
    }
    if ($exposed.Count -gt 0) {
        Add-Finding -Id "def.exposed_files" -Group $grp `
            -Title "Tệp nhạy cảm (.env / .key / .pem / token…) nằm ở Desktop / Downloads / ~" `
            -Severity "WARN" `
            -Summary "Tìm thấy $($exposed.Count) tệp mang tên nhạy cảm ở thư mục dễ bị infostealer quét." `
            -Details (Limit-List -Items ($exposed.ToArray() | Sort-Object) -MaxItems 25) `
            -Why "Infostealer Windows luôn quét thẳng Desktop, Downloads và UserProfile để gom file .env, .pem, .key, credentials.json." `
            -HowToCheck "Xoá các tệp cũ không dùng nữa; tệp còn dùng thì cất vào thư mục riêng gọn gàng."
    } else {
        Add-Finding -Id "def.exposed_files" -Group $grp -Title "Tệp nhạy cảm ở Desktop / Downloads / ~" -Severity "OK" -Summary "Không thấy tệp .env / .pem / .key / credentials nằm hớ ở Desktop, Downloads hoặc ~."
    }
}

# ---------------------------------------------------------------------------
# Xuất báo cáo Terminal / HTML / JSON
# ---------------------------------------------------------------------------

function Get-SortedFindings {
    return @($Script:Findings | Sort-Object { $Script:SeverityOrder[$_.severity] }, group, id)
}

function Write-TerminalReport {
    param([object[]]$Items, [hashtable]$Meta)

    $counts = @{}
    foreach ($s in @("CRITICAL", "HIGH", "WARN", "INFO", "OK", "SKIP")) { $counts[$s] = 0 }
    foreach ($f in $Items) { $counts[$f.severity] = $counts[$f.severity] + 1 }

    Write-Host ""
    Write-Host "=== SEC-AUDIT (Windows PowerShell) — KIỂM TRA BẢO MẬT & SĂN DẤU HIỆU LẠ ===" -ForegroundColor White
    $admLabel = if ($Script:IsAdmin) { "Administrator" } else { "User thường (chạy Run as Administrator để đọc thêm BitLocker/WMI/Defender Exclusions)" }
    Write-Host "Máy: $($Meta.hostname) | Hệ điều hành: $($Meta.os) | Quyền: $admLabel" -ForegroundColor DarkGray
    Write-Host "Thời gian: $($Meta.generated_at)" -ForegroundColor DarkGray
    Write-Host ("Tổng hợp: CRITICAL: {0}  HIGH: {1}  WARN: {2}  INFO: {3}  OK: {4}  SKIP: {5}" -f `
        $counts["CRITICAL"], $counts["HIGH"], $counts["WARN"], $counts["INFO"], $counts["OK"], $counts["SKIP"])
    Write-Host ("-" * 78)

    $colorMap = @{
        "CRITICAL" = "Red"
        "HIGH"     = "Red"
        "WARN"     = "Yellow"
        "INFO"     = "Cyan"
        "OK"       = "Green"
        "SKIP"     = "DarkGray"
    }

    foreach ($g in @("live", "persistence", "tools", "defenses")) {
        $gItems = @($Items | Where-Object { $_.group -eq $g })
        if ($gItems.Count -eq 0) { continue }
        Write-Host ""
        Write-Host $Script:GroupTitles[$g] -ForegroundColor White
        foreach ($f in $gItems) {
            $tag = "[{0,-8}]" -f $f.severity
            if ($NoColor) {
                Write-Host "  $tag $($f.title)"
            } else {
                Write-Host "  $tag " -ForegroundColor $colorMap[$f.severity] -NoNewline
                Write-Host $f.title -ForegroundColor White
            }
            Write-Host "             $($f.summary)"
            $showDet = ($f.severity -in @("CRITICAL", "HIGH", "WARN")) -or ($f.severity -eq "INFO" -and $f.details.Count -gt 0) -or $VerboseDetails
            if ($showDet -and $f.details.Count -gt 0) {
                foreach ($line in $f.details) {
                    Write-Host "               • $line" -ForegroundColor DarkGray
                }
            }
            if (($f.severity -in @("CRITICAL", "HIGH", "WARN")) -and $f.why) {
                Write-Host "             Vì sao đáng chú ý: $($f.why)" -ForegroundColor Gray
            }
            if (($f.severity -in @("CRITICAL", "HIGH", "WARN", "SKIP")) -and $f.how_to_check) {
                Write-Host "             Cách kiểm / xử lý: $($f.how_to_check)" -ForegroundColor Gray
            }
        }
    }
    Write-Host ""
}

function Html-Esc {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Render-HtmlReport {
    param([object[]]$Items, [hashtable]$Meta)

    $counts = @{}
    foreach ($s in @("CRITICAL", "HIGH", "WARN", "INFO", "OK", "SKIP")) { $counts[$s] = 0 }
    foreach ($f in $Items) { $counts[$f.severity] = $counts[$f.severity] + 1 }

    $sbCards = New-Object System.Text.StringBuilder
    foreach ($f in $Items) {
        $detHtml = ""
        if ($f.details.Count -gt 0) {
            $liSb = New-Object System.Text.StringBuilder
            foreach ($d in $f.details) {
                [void]$liSb.Append("<li><code>$(Html-Esc $d)</code></li>")
            }
            $detHtml = "<ul class=`"details`">$($liSb.ToString())</ul>"
        }
        $whyHtml = if ($f.why) { "<p class=`"meta`"><b>Vì sao đáng chú ý:</b> $(Html-Esc $f.why)</p>" } else { "" }
        $fixHtml = if ($f.how_to_check) { "<p class=`"meta`"><b>Cách kiểm / xử lý:</b> $(Html-Esc $f.how_to_check)</p>" } else { "" }
        $grpTitle = $Script:GroupTitles[$f.group]
        [void]$sbCards.Append("<article class=`"card sev-$(Html-Esc $f.severity)`" data-sev=`"$(Html-Esc $f.severity)`"><div class=`"card-head`"><span class=`"badge $(Html-Esc $f.severity)`">$(Html-Esc $f.severity)</span><span class=`"grp`">$(Html-Esc $grpTitle)</span></div><h3>$(Html-Esc $f.title)</h3><p class=`"summary`">$(Html-Esc $f.summary)</p>$detHtml$whyHtml$fixHtml</article>")
    }

    $sbPills = New-Object System.Text.StringBuilder
    foreach ($s in @("CRITICAL", "HIGH", "WARN", "INFO", "OK", "SKIP")) {
        [void]$sbPills.Append("<button type=`"button`" class=`"pill $s`" data-filter=`"$s`">$s ($($counts[$s]))</button>")
    }

    return @"
<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sec-Audit Report — $(Html-Esc $Meta.hostname)</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --line:#2a313c; --text:#e6edf3; --muted:#8b949e; --crit:#ff4d4f; --high:#ff7875; --warn:#f2b84b; --info:#58a6ff; --ok:#3fb950; --skip:#6e7681; }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.5 "Segoe UI",system-ui,sans-serif; }
  .wrap { max-width:1040px; margin:0 auto; }
  h1 { margin:0 0 6px; font-size:20px; }
  .sub { color:var(--muted); margin-bottom:18px; font-size:13px; }
  .toolbar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:18px; }
  .pill { border:1px solid var(--line); background:var(--card); color:var(--text); padding:6px 12px; border-radius:999px; cursor:pointer; font-size:12px; font-weight:600; }
  .pill.active { border-color:#58a6ff; background:#1f2d3d; }
  .search { margin-left:auto; min-width:220px; padding:7px 12px; border-radius:8px; border:1px solid var(--line); background:var(--card); color:var(--text); }
  .card { background:var(--card); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:10px; padding:14px 16px; margin-bottom:12px; }
  .sev-CRITICAL { border-left-color:var(--crit); } .sev-HIGH { border-left-color:var(--high); } .sev-WARN { border-left-color:var(--warn); }
  .sev-INFO { border-left-color:var(--info); } .sev-OK { border-left-color:var(--ok); } .sev-SKIP { border-left-color:var(--skip); }
  .card-head { display:flex; align-items:center; gap:10px; margin-bottom:6px; }
  .badge { padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; color:#0d1117; }
  .badge.CRITICAL { background:var(--crit); color:#fff; } .badge.HIGH { background:var(--high); } .badge.WARN { background:var(--warn); }
  .badge.INFO { background:var(--info); } .badge.OK { background:var(--ok); } .badge.SKIP { background:var(--skip); color:#fff; }
  .grp { color:var(--muted); font-size:12px; }
  h3 { margin:0 0 6px; font-size:15px; }
  .summary { margin:0 0 8px; }
  .meta { margin:6px 0 0; color:var(--muted); font-size:13px; }
  .meta b { color:var(--text); }
  .details { margin:8px 0; padding-left:18px; }
  .details li { margin:3px 0; word-break:break-word; }
  code { font-family:Consolas,ui-monospace,monospace; font-size:12px; color:#c9d1d9; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Sec-Audit — Báo cáo Kiểm tra Bảo mật Windows</h1>
  <div class="sub">Máy: $(Html-Esc $Meta.hostname) · Hệ điều hành: $(Html-Esc $Meta.os) · Thời gian: $(Html-Esc $Meta.generated_at) · Chế độ: 100% chỉ đọc (đã che secret)</div>
  <div class="toolbar">
    <button type="button" class="pill active" data-filter="ALL">Tất cả ($($Items.Count))</button>
    $($sbPills.ToString())
    <input class="search" id="q" type="search" placeholder="Lọc theo từ khoá…">
  </div>
  <div id="list">$($sbCards.ToString())</div>
</div>
<script>
  const pills = [...document.querySelectorAll('.pill')];
  const cards = [...document.querySelectorAll('.card')];
  const q = document.getElementById('q');
  let active = 'ALL';
  function apply() {
    const needle = q.value.trim().toLowerCase();
    for (const c of cards) {
      const sevOk = active === 'ALL' || c.dataset.sev === active;
      const textOk = !needle || c.textContent.toLowerCase().includes(needle);
      c.style.display = sevOk && textOk ? '' : 'none';
    }
  }
  for (const p of pills) {
    p.addEventListener('click', () => {
      active = p.dataset.filter;
      pills.forEach(x => x.classList.toggle('active', x === p));
      apply();
    });
  }
  q.addEventListener('input', apply);
</script>
</body>
</html>
"@
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

$selected = @($Only.Split(",") | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })

if ($selected -contains "live")        { Invoke-LiveHunt }
if ($selected -contains "persistence") { Invoke-Persistence }
if ($selected -contains "tools")       { Invoke-ToolsIntegrity }
if ($selected -contains "defenses")    { Invoke-Defenses }

$osCaption = try { (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { [System.Environment]::OSVersion.VersionString }
$meta = @{
    generated_at = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    hostname     = $env:COMPUTERNAME
    os           = $osCaption
    is_admin     = $Script:IsAdmin
}

$ordered = Get-SortedFindings
Write-TerminalReport -Items $ordered -Meta $meta

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ($HtmlPath) {
    $fullHtml = [System.IO.Path]::GetFullPath($HtmlPath)
    $dir = [System.IO.Path]::GetDirectoryName($fullHtml)
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($fullHtml, (Render-HtmlReport -Items $ordered -Meta $meta), $utf8NoBom)
    Write-Host "Đã xuất báo cáo HTML: $fullHtml" -ForegroundColor Green
    if ($OpenReport) {
        Start-Process $fullHtml
    }
}

if ($JsonPath) {
    $fullJson = [System.IO.Path]::GetFullPath($JsonPath)
    $dir = [System.IO.Path]::GetDirectoryName($fullJson)
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $payload = @{ meta = $meta; findings = $ordered } | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($fullJson, $payload, $utf8NoBom)
    Write-Host "Đã xuất báo cáo JSON: $fullJson" -ForegroundColor Green
}
