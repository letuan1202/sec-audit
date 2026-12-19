"""Kiểm tra vệ sinh thông tin đăng nhập cục bộ và lịch sử Git do người dùng chọn."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
from pathlib import Path

from . import Finding, HOME, IS_WIN, limit_list, redact_text, safe_read_text_status

GROUP = "dev"

# Chỉ xét tên biến và metadata file. Không nạp cấu hình, chạy helper hay thử token.
_PROVIDERS = {
    "GitHub": ((".config/gh/hosts.yml",), ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")),
    "GitLab": ((".config/glab-cli/config.yml",), ("GLAB_TOKEN", "GITLAB_TOKEN", "GITLAB_ACCESS_TOKEN")),
    "npm": ((".npmrc",), ("NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_CONFIG__AUTH", "NPM_CONFIG__AUTHTOKEN")),
    "Docker": ((".docker/config.json",), ("DOCKER_AUTH_CONFIG", "DOCKER_PASSWORD")),
    "AWS": ((".aws/credentials", ".aws/config"), ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")),
    "Git": ((".git-credentials", ".config/git/credentials", ".netrc", "_netrc"), ()),
}
_PLAIN_STORES = {".git-credentials", ".config/git/credentials"}


def _metadata(home: Path, name: str) -> os.stat_result | None:
    """Không đi theo symlink hoặc junction trong đường dẫn cần kiểm tra."""
    path = home
    try:
        for part in name.split("/"):
            path = path / part
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise OSError("link")
        if not stat.S_ISREG(info.st_mode):
            raise OSError("not a regular file")
        return info
    except FileNotFoundError:
        return None


def _local_credentials() -> list[Finding]:
    present, warnings, skipped = [], [], []
    for provider, (paths, variables) in _PROVIDERS.items():
        if IS_WIN and provider in ("GitHub", "GitLab"):
            paths = ("AppData/Roaming/gh/hosts.yml",) if provider == "GitHub" else (
                "AppData/Roaming/glab-cli/config.yml", *paths,
            )
        for name in paths:
            display = f"{provider} · ~/{name}"
            try:
                info = _metadata(HOME, name)
            except OSError:
                skipped.append(display)
                continue
            if info is None:
                continue
            present.append(display)
            if name in _PLAIN_STORES and info.st_size:
                warnings.append(f"{display} · kho thông tin đăng nhập dạng văn bản có dữ liệu")
            if not IS_WIN:
                mode = stat.S_IMODE(info.st_mode)
                if mode & 0o066:
                    warnings.append(f"{display} · quyền {mode:04o}, nhóm hoặc người khác có quyền đọc/ghi")
                if info.st_uid != os.getuid():
                    warnings.append(f"{display} · chủ sở hữu khác tài khoản đang chạy")
        for key in variables:
            if key in os.environ:
                present.append(f"{provider} · biến môi trường {key}")

    methods = "Chỉ kiểm tra vị trí mặc định và tên biến môi trường. Không xác minh giá trị hay hiệu lực."
    if IS_WIN:
        methods += " Chưa kiểm tra ACL Windows."
    results = [Finding(
        "dev.inventory", GROUP, "Cấu hình GitHub, GitLab, npm, Docker, AWS và Git", "INFO",
        f"Ghi nhận {len(present)} tệp hoặc tên biến. {methods}", details=present,
        how_to_check="Tệp cấu hình có thể chỉ chứa tuỳ chọn hoặc tham chiếu đến kho bảo mật. Kiểm tra trước khi chia sẻ báo cáo.",
    )]
    if warnings:
        results.append(Finding(
            "dev.storage", GROUP, "Cần xem lại cách lưu thông tin đăng nhập", "WARN",
            f"Có {len(warnings)} dấu hiệu cần đối chiếu tại máy.", details=warnings,
            how_to_check="Ưu tiên kho bảo mật của hệ điều hành. Kiểm tra chủ sở hữu và giới hạn quyền từng tệp riêng tư.",
        ))
    if skipped:
        results.append(Finding(
            "dev.unreadable", GROUP, "Tệp cấu hình chưa kiểm tra", "SKIP",
            "Bỏ qua liên kết, tệp không thông thường hoặc đường dẫn bị chặn.", details=skipped,
        ))
    return results


def check_git_config(repo: Path | None = None) -> list[Finding]:
    """Đối chiếu các dòng cấu hình Git trực tiếp. Không chạy helper hoặc mở Include."""
    names = (".git/config",) if repo is not None else (".gitconfig", ".config/git/config")
    root = repo if repo is not None else HOME
    warnings, skipped = [], []
    for name in names:
        display = name if repo is not None else f"~/{name}"
        try:
            if _metadata(root, name) is None:
                continue
            text, blocked = safe_read_text_status(root / name)
        except OSError:
            text, blocked = None, True
        if blocked or text is None:
            skipped.append(display)
            continue
        for no, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith(("#", ";")):
                continue
            issue = None
            if re.search(r"(?i)^\s*helper\s*=\s*[\x22']?store(?:\s|[\x22']|$)", line):
                issue = "Git được cấu hình lưu thông tin đăng nhập dạng văn bản"
            elif re.search(r"(?i)^\s*extraheader\s*=.*\bauthorization\s*:", line):
                issue = "Git có đặt sẵn header xác thực"
            elif re.search(r"(?i)https?://[^/\s@]*:[^/\s@]+@|\b(?:gh[pousr]_|github_pat_|glpat-)[\w-]{12,}", line):
                issue = "Dòng có dấu hiệu chứa thông tin đăng nhập Git"
            if issue:
                warnings.append(f"{display} · dòng {no} · {issue}")
    results = []
    if warnings:
        results.append(Finding(
            "dev.git_config", GROUP, "Thông tin xác thực trong cấu hình Git", "WARN",
            f"Có {len(warnings)} dòng cần đối chiếu.", details=limit_list(warnings),
            how_to_check="Kiểm tra dòng tương ứng tại máy. Dùng kho bảo mật và thay token nếu đã để lộ.",
        ))
    if skipped:
        results.append(Finding("dev.git_config_skipped", GROUP, "Cấu hình Git chưa đọc được", "SKIP",
                               "Bỏ qua đường dẫn liên kết, tệp quá lớn hoặc bị chặn.", details=skipped))
    return results


def _git_env() -> dict[str, str]:
    # Không cho Git tải object thiếu trong partial clone. Bỏ cấu hình từ môi trường khác repo.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITLEAKS_"))}
    env.update({
        "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat", "GIT_NO_REPLACE_OBJECTS": "1",
        "GITLEAKS_CONFIG_TOML": "[extend]\nuseDefault = true\n",
    })
    return env


def check_history(repo: Path) -> Finding:
    """Quét commit có sẵn tại máy. Chỉ lấy mã quy tắc và vị trí, không xuất dòng khớp."""
    def skipped(reason: str) -> Finding:
        return Finding("dev.history", GROUP, "Bí mật trong lịch sử Git", "SKIP", reason)

    env = _git_env()
    try:
        # Xác nhận đây là repo được chọn, không vô tình quét repo cha.
        if not (repo / ".git").exists():
            return skipped("Chọn thư mục gốc của bản Git đã clone bằng --repo.")
        status = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--is-shallow-repository", "--verify", "HEAD"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=10, env=env,
        )
        if status.returncode or not status.stdout.startswith((b"true\n", b"false\n")):
            return skipped("Không xác định được lịch sử Git hoặc repo chưa có commit.")
        shallow = status.stdout.startswith(b"true\n")
        scan = subprocess.run(
            ["gitleaks", "git", "--log-opts=--all --full-history -m --no-ext-diff --no-textconv",
             "--redact=100", "--ignore-gitleaks-allow", "--no-banner", "--no-color",
             "--report-format=json", "--report-path=-", "--exit-code=45", "--log-level=error", "."],
            cwd=repo, stdin=subprocess.DEVNULL, capture_output=True, timeout=120, env=env,
        )
    except FileNotFoundError:
        return skipped("Cần Git và Gitleaks có lệnh git trong PATH để quét lịch sử.")
    except subprocess.TimeoutExpired:
        return skipped("Hết thời gian quét lịch sử Git. Kết quả chưa đầy đủ.")
    except OSError:
        return skipped("Không chạy được công cụ hoặc không truy cập được repo.")
    if scan.returncode not in (0, 45):
        return skipped("Gitleaks không hoàn tất. Kiểm tra phiên bản Git, Gitleaks và quyền đọc repo.")
    try:
        rows = json.loads(scan.stdout)
    except ValueError:
        return skipped("Gitleaks không trả kết quả hợp lệ.")
    if not isinstance(rows, list) or (scan.returncode == 45) != bool(rows):
        return skipped("Trạng thái quét lịch sử Git không nhất quán.")
    incomplete = " Chỉ có lịch sử clone nông." if shallow else ""
    if scan.stderr.strip():
        incomplete += " Gitleaks có báo lỗi, kết quả có thể thiếu."
    if not rows:
        if incomplete:
            return skipped("Chưa thấy mẫu khớp trong phần đã quét." + incomplete)
        return Finding("dev.history", GROUP, "Bí mật trong lịch sử Git", "OK",
                       "Gitleaks không thấy mẫu khớp trong lịch sử Git tại máy.")
    details = []
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        rule = str(entry.get("RuleID", ""))
        sha = str(entry.get("Commit", ""))
        line = entry.get("StartLine")
        if re.fullmatch(r"[a-z0-9-]{1,64}", rule) and re.fullmatch(r"[a-f0-9]{40,64}", sha):
            filename = str(entry.get("File", "")).replace("\\", "/").rsplit("/", 1)[-1]
            location = f" · {redact_text(filename)}" if re.fullmatch(r"[\w.-]{1,100}", filename) else ""
            if type(line) is int:
                location += f" · dòng {line}"
            details.append(f"{sha[:12]} · {rule}{location}")
    return Finding(
        "dev.history", GROUP, "Có chuỗi giống bí mật trong lịch sử Git", "HIGH",
        f"Gitleaks báo {len(rows)} kết quả cần xác minh." + incomplete, details=limit_list(details),
        how_to_check="Đối chiếu cục bộ với dữ liệu kiểm thử. Nếu là bí mật thật, thu hồi và thay mới tại nơi cấp.",
    )


def run(fast: bool = False) -> list[Finding]:
    return _local_credentials() + check_git_config()
