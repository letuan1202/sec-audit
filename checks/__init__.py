"""Lõi dùng chung cho sec-audit: kiểu Finding, bộ che secret, runner lệnh an toàn."""

from __future__ import annotations

import os
import platform
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

SEVERITIES = ("CRITICAL", "HIGH", "WARN", "INFO", "OK", "SKIP")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}

IS_MAC = platform.system() == "Darwin"
IS_WIN = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"

HOME = Path.home()

# Mẫu secret cần che trước khi xuất ra terminal / HTML / JSON
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # JWT (header.payload.signature)
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "<redacted:jwt>"),
    # Authorization / Bearer header
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s\"',;]+)"), r"\1<redacted>"),
    (re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._\-+/=]{16,})"), r"\1<redacted>"),
    # Well-known API key prefixes
    (re.compile(r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{25,}|xox[baprs]-[0-9A-Za-z-]{16,})\b"), "<redacted:api_key>"),
    # Query params / env assignments mang tên nhạy cảm
    (re.compile(r"(?i)((?:access_token|refresh_token|api_key|apikey|token|secret|password|passwd|pwd|cookie|session_id|auth)\s*[=:]\s*[\"']?)([^\"'\s&,;]{6,})"), r"\1<redacted>"),
    # Basic auth trong URL: https://user:pass@host
    (re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)"), r"\1<redacted>\3"),
]

# Danh sách tệp tuyệt đối KHÔNG được đọc nội dung (chỉ được stat quyền/metadata)
_FORBIDDEN_FILENAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_xmss",
    "token", "credentials", "credentials.json", ".netrc", "_netrc",
    "master.key", "keychain.db", "login.keychain-db",
}
_FORBIDDEN_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".ppk")


@dataclass
class Finding:
    id: str
    group: str
    title: str
    severity: str
    summary: str
    details: list[str] = field(default_factory=list)
    why: str = ""
    how_to_check: str = ""
    fix_cmds: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"Invalid severity: {self.severity}")
        self.summary = redact_text(self.summary)
        self.details = [redact_text(str(d)) for d in self.details]
        self.why = redact_text(self.why)
        self.how_to_check = redact_text(self.how_to_check)
        self.fix_cmds = [redact_text(str(c)) for c in self.fix_cmds if str(c).strip()]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "group": self.group,
            "title": self.title,
            "severity": self.severity,
            "summary": self.summary,
            "details": self.details,
            "why": self.why,
            "how_to_check": self.how_to_check,
            "fix_cmds": self.fix_cmds,
        }


def redact_text(text: str) -> str:
    """Che chuỗi giống token, JWT, password hoặc API key trước khi xuất báo cáo."""
    if not text:
        return ""
    out = str(text)
    for pattern, repl in _SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def is_forbidden_secret_file(path: Path) -> bool:
    """Chặn đọc nội dung các tệp private key / credential nhạy cảm."""
    name = path.name.lower()
    if name in _FORBIDDEN_FILENAMES:
        return True
    if name.startswith("id_") and not name.endswith(".pub"):
        return True
    if any(name.endswith(ext) for ext in _FORBIDDEN_SUFFIXES):
        return True
    parts = [p.lower() for p in path.parts]
    if ".ssh" in parts and name not in ("config", "authorized_keys", "known_hosts") and not name.endswith(".pub"):
        return True
    return False


def safe_exists(path: Path) -> bool:
    """Kiểm tra tồn tại an toàn, không ném PermissionError khi thư mục bị chặn."""
    try:
        return path.exists()
    except OSError:
        return False


def safe_is_dir(path: Path) -> bool:
    """Kiểm tra thư mục an toàn, không ném PermissionError."""
    try:
        return path.is_dir()
    except OSError:
        return False


def safe_is_file(path: Path) -> bool:
    """Kiểm tra tệp an toàn, không ném PermissionError."""
    try:
        return path.is_file()
    except OSError:
        return False


def safe_iterdir(path: Path) -> tuple[list[Path], bool]:
    """Liệt kê thư mục an toàn. Trả về (danh_sách_mục_con, bị_chặn_quyền)."""
    try:
        if not path.is_dir():
            return [], False
        return list(path.iterdir()), False
    except PermissionError:
        return [], True
    except OSError:
        return [], False


def safe_read_text_status(path: Path, max_bytes: int = 262_144) -> tuple[str | None, bool]:
    """Đọc tệp văn bản an toàn, trả về (nội_dung_hoặc_None, bị_chặn_quyền)."""
    if is_forbidden_secret_file(path):
        raise PermissionError(f"Refusing to read secret file content: {path}")
    try:
        if not path.is_file():
            return None, False
        with path.open("rb") as f:
            raw = f.read(max_bytes)
        return raw.decode("utf-8", errors="replace"), False
    except PermissionError:
        return None, True
    except OSError:
        return None, False


def safe_read_text(path: Path, max_bytes: int = 262_144) -> str | None:
    """Đọc tệp văn bản có giới hạn kích thước; từ chối tệp private key/secret."""
    content, _ = safe_read_text_status(path, max_bytes=max_bytes)
    return content


def run_cmd(args: Sequence[str], timeout: int = 12) -> tuple[int, str, str]:
    """Chạy lệnh chỉ đọc (shell=False) có timeout và xử lý lỗi an toàn."""
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except OSError as exc:
        return 1, "", str(exc)


def run_powershell(script: str, timeout: int = 20) -> tuple[int, str, str]:
    """Chạy PowerShell chỉ đọc trên Windows (không nạp profile)."""
    if not IS_WIN:
        return 127, "", "not Windows"
    return run_cmd(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        timeout=timeout,
    )


def limit_list(items: Iterable[str], max_items: int = 30) -> list[str]:
    """Cắt danh sách dài cho báo cáo gọn, ghi rõ số mục còn lại."""
    all_items = list(items)
    if len(all_items) <= max_items:
        return all_items
    shown = all_items[:max_items]
    shown.append(f"... và còn {len(all_items) - max_items} mục nữa (dùng --json để xem toàn bộ hoặc lọc riêng)")
    return shown


def shorten_home(path: str | Path) -> str:
    text = str(path)
    home = str(HOME)
    if home and text.startswith(home):
        return "~" + text[len(home):]
    return text
