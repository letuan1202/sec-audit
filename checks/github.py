"""GitHub.com qua phiên gh hiện có. Chỉ truy vấn GET sau khi bật --github."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys

from . import HOME, Finding, limit_list, redact_text, safe_iterdir, safe_read_text_status

GROUP = "github"
_LOGIN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,38}")
_REPO = re.compile(r"[a-zA-Z0-9_.-]{1,100}")
_PERMISSIONS = ("admin", "maintain", "write", "push")


class Unavailable(Exception):
    """Chỉ mang lý do do ứng dụng tạo, không chứa stderr, URL hay JSON từ gh."""


class ScanStopped(Exception):
    """Lỗi ảnh hưởng đến cả phiên. Không thử tiếp các API khác."""


def _gh(args: list[str], projection: str) -> dict | list:
    env = os.environ.copy()
    # Dùng tài khoản gh đã đăng nhập. Không dùng token trong shell hoặc bật trace.
    for key in ("GH_DEBUG", "GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"):
        env.pop(key, None)
    env.update(GH_PROMPT_DISABLED="1", GH_NO_UPDATE_NOTIFIER="1", GH_NO_EXTENSION_UPDATE_NOTIFIER="1")
    try:
        proc = subprocess.run(
            ["gh", *args, "--hostname", "github.com", "--jq", projection],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20, env=env, cwd=HOME,
        )
    except FileNotFoundError:
        raise Unavailable("Không tìm thấy GitHub CLI (gh).") from None
    except subprocess.TimeoutExpired:
        raise ScanStopped("GitHub CLI hết thời gian chờ.") from None
    except OSError:
        raise Unavailable("Không chạy được GitHub CLI.") from None
    if proc.returncode:
        http = re.search(rb"\bHTTP ([45][0-9]{2})\b", proc.stderr)
        if (http and http[1] == b"429") or b"rate limit" in proc.stderr.lower():
            raise ScanStopped("GitHub đã giới hạn số yêu cầu. Hãy thử lại sau.")
        if http and http[1] == b"401":
            raise ScanStopped("GitHub từ chối phiên gh hiện tại (HTTP 401).")
        if re.search(rb"error connecting|network is unreachable|context deadline exceeded|no such host", proc.stderr, re.I):
            raise ScanStopped("Mất kết nối với GitHub.")
        if http:
            raise Unavailable(f"HTTP {http[1].decode()}")
        raise Unavailable("GitHub CLI không trả dữ liệu. Kiểm tra phiên gh và kết nối.")
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        raise Unavailable("Dữ liệu GitHub CLI không hợp lệ.") from None
    if not isinstance(data, (dict, list)):
        raise Unavailable("Thiếu dữ liệu GitHub.")
    return data


def _get(path: str, fields: str) -> dict:
    obj = _gh(["api", "--method", "GET", path], fields)
    if not isinstance(obj, dict):
        raise Unavailable("Thiếu thông tin GitHub.")
    return obj


def _pages(path: str, fields: str):
    separator = "&" if "?" in path else "?"
    page = 1
    while True:
        endpoint = f"{path}{separator}per_page=100&page={page}"
        rows = _gh(["api", "--method", "GET", endpoint], f"[.[] | {fields}]")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise Unavailable("Không đọc được danh sách GitHub.")
        yield from rows
        if len(rows) < 100:
            return
        page += 1


def _storage() -> Finding:
    # gh tự lọc trường, không nhận token hay đường dẫn kho từ stdout.
    title = "Nơi lưu phiên GitHub CLI"
    try:
        data = _gh(
            ["auth", "status", "--active", "--json", "hosts"],
            r'.hosts["github.com"][] | {keychain: (.tokenSource // "" | test("keyring|keychain";"i")),'
            r'file: (.tokenSource // "" | test("hosts[.]yml";"i"))}',
        )
    except Unavailable as err:
        return Finding("gh.storage", GROUP, title, "SKIP", str(err))
    if isinstance(data, dict) and data.get("keychain") is True:
        return Finding("gh.storage", GROUP, title, "OK", "GitHub CLI báo đang dùng kho bảo mật của hệ điều hành.")
    if isinstance(data, dict) and data.get("file") is True:
        return Finding("gh.storage", GROUP, title, "WARN", "GitHub CLI báo đang lưu token trong hosts.yml.",
                       how_to_check="Kiểm tra quyền tệp và khả năng dùng kho bảo mật của hệ điều hành.")
    return Finding("gh.storage", GROUP, title, "SKIP", "Phiên bản gh này không cho biết cách lưu phiên.")


def _fingerprint(public_line: str) -> str | None:
    parts = public_line.split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        return None
    if (len(blob) <= 4 + len(parts[0]) or int.from_bytes(blob[:4], "big") != len(parts[0])
            or blob[4:4 + len(parts[0])] != parts[0].encode()):
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return "SHA256:" + digest


def _ssh_keys(login: str) -> Finding:
    title = "Khoá SSH đăng nhập GitHub"
    try:
        remote = list(_pages(f"users/{login}/keys", "{key}"))
    except Unavailable as err:
        return Finding("gh.keys", GROUP, title, "SKIP", str(err))
    if not remote:
        return Finding("gh.keys", GROUP, title, "OK", "GitHub không liệt kê khoá SSH đăng nhập.")
    ssh = HOME / ".ssh"
    entries, blocked = safe_iterdir(ssh) if not ssh.is_symlink() else ([], True)
    local = set()
    for path in entries:
        if path.suffix != ".pub":
            continue
        if path.is_symlink():
            blocked = True
            continue
        try:
            contents, unreadable = safe_read_text_status(path, max_bytes=16_384)
        except PermissionError:
            blocked = True
            continue
        fingerprint = _fingerprint(contents or "")
        if unreadable or not fingerprint:
            blocked = True
        else:
            local.add(fingerprint)
    fingerprints = [_fingerprint(str(row.get("key", ""))) for row in remote]
    if None in fingerprints:
        return Finding("gh.keys", GROUP, title, "SKIP", "Không nhận diện được định dạng khoá GitHub.")
    unmatched = [fp for fp in fingerprints if fp not in local]
    summary = f"{len(remote) - len(unmatched)}/{len(remote)} khoá GitHub khớp với tệp .pub đã đọc trên máy."
    if blocked:
        summary += " Có tệp hoặc thư mục bị bỏ qua."
    return Finding(
        "gh.keys", GROUP, title, "SKIP" if blocked else ("WARN" if unmatched else "OK"),
        summary, details=limit_list(unmatched),
        how_to_check="Đối chiếu dấu vân tay với các máy khác tại https://github.com/settings/keys" if unmatched else "",
    )


def _identity() -> tuple[str, Finding]:
    user = _get("user", "{login, two_factor_authentication}")
    login = user.get("login")
    if not isinstance(login, str) or not _LOGIN.fullmatch(login):
        raise Unavailable("Không xác định được tài khoản GitHub đang đăng nhập.")
    two_factor = user.get("two_factor_authentication")
    if two_factor is True:
        severity, summary = "OK", "Đã bật xác thực hai bước."
    elif two_factor is False:
        severity, summary = "HIGH", "GitHub báo chưa bật xác thực hai bước."
    else:
        severity, summary = "SKIP", "API không trả trạng thái xác thực hai bước. Kiểm tra https://github.com/settings/security"
    return login, Finding("gh.2fa", GROUP, f"Xác thực hai bước của {login}", severity, summary)


def _repository(login: str, name: str) -> list[Finding]:
    base = f"repos/{login}/{name}"
    details, warnings, missing = [], [], []

    def rows(label, path, fields):
        try:
            return list(_pages(f"{base}/{path}", fields))
        except Unavailable as err:
            missing.append(f"{label} · {err}")
            return None

    def settings(label, path, fields):
        try:
            data = _get(f"{base}{path}", fields)
        except Unavailable as err:
            missing.append(f"{label} · {err}")
            return {}
        if not data:
            missing.append(label)
        return data

    users = rows("Cộng tác viên", "collaborators", "{login, role_name, push: .permissions.push}")
    if users is not None:
        writers = []
        for user in users:
            who = user.get("login")
            if not isinstance(who, str) or not _LOGIN.fullmatch(who):
                missing.append("Cộng tác viên không xác định")
                continue
            if who.casefold() == login.casefold():
                continue
            role = user.get("role_name")
            if role in _PERMISSIONS or user.get("push") is True:
                writers.append(f"{who} ({role if role in _PERMISSIONS else 'write'})")
            elif user.get("push") is not False and role not in ("read", "triage"):
                missing.append("Không xác định được quyền của cộng tác viên")
        if writers:
            warnings.append("Có quyền ghi ngoài chủ repo · " + ", ".join(writers))
        else:
            details.append("Không thấy người khác có quyền ghi trong dữ liệu đã đọc.")

    keys = rows("Deploy key", "keys", "{read_only}")
    if keys is not None:
        writable = sum(k.get("read_only") is False for k in keys)
        if any(type(k.get("read_only")) is not bool for k in keys):
            missing.append("Quyền deploy key")
        (warnings if writable else details).append(f"Deploy key · {len(keys)} khoá, {writable} có quyền ghi")

    hooks = rows("Webhook", "hooks", "{active}")
    if hooks is not None:
        active = sum(h.get("active") is True for h in hooks)
        if any(type(h.get("active")) is not bool for h in hooks):
            missing.append("Trạng thái webhook")
        (warnings if active else details).append(f"Webhook · {active}/{len(hooks)} đang bật")

    for label, path in (("Workflow", "/actions/workflows"), ("Actions secret", "/actions/secrets")):
        count = settings(label, path, "{total_count}").get("total_count")
        if type(count) is int:
            details.append(f"{label} · {count}")
        elif not any(x.startswith(label) for x in missing):
            missing.append(label)

    permissions = settings("Quyền workflow", "/actions/permissions/workflow",
                           "{default_workflow_permissions, can_approve_pull_request_reviews}")
    access = permissions.get("default_workflow_permissions")
    approve = permissions.get("can_approve_pull_request_reviews")
    if access in ("read", "write") and type(approve) is bool:
        (warnings if access == "write" or approve else details).append(
            f"GITHUB_TOKEN mặc định · {access}. Workflow {'có' if approve else 'không có'} quyền duyệt PR."
        )
    elif permissions:
        missing.append("Quyền mặc định của workflow")

    protection = settings("Cài đặt bảo mật", "", "{scan:.security_and_analysis.secret_scanning.status,"
                          "push:.security_and_analysis.secret_scanning_push_protection.status,"
                          "updates:.security_and_analysis.dependabot_security_updates.status}")
    for field, label in (("scan", "Secret Scanning"), ("push", "Push Protection"), ("updates", "Dependabot security updates")):
        state = protection.get(field)
        if field == "updates" and state is None:
            fallback = settings(label, "/automated-security-fixes", "{enabled}")
            if type(fallback.get("enabled")) is bool:
                state = "enabled" if fallback["enabled"] else "disabled"
        if state == "enabled":
            details.append(f"{label} · bật")
        elif state == "disabled":
            (warnings if field != "updates" else details).append(f"{label} · tắt")
        elif not any(x.startswith(label) for x in missing):
            missing.append(label)

    results = []
    if details or warnings:
        results.append(Finding(
            f"gh.repo.{redact_text(name)}", GROUP, f"Quyền và cấu hình · {name}", "WARN" if warnings else "INFO",
            f"{len(warnings)} mục cần đối chiếu. Chỉ tính dữ liệu API trả về.",
            details=warnings + details,
            how_to_check="Xác nhận người có quyền ghi và các tích hợp do bạn hoặc nhóm chủ động cấp." if warnings else "",
        ))
    if missing:
        results.append(Finding(
            f"gh.missing.{redact_text(name)}", GROUP, f"Chưa kiểm tra đủ · {name}", "SKIP",
            "GitHub không trả một số mục. Có thể do quyền, gói dịch vụ hoặc tính năng chưa được hỗ trợ.",
            details=missing,
        ))
    return results


def run(fast: bool = False) -> list[Finding]:
    manual = Finding(
        "gh.manual", GROUP, "Token, ứng dụng và lịch sử đăng nhập", "INFO",
        "Cần đối chiếu trực tiếp trong GitHub Settings. Phiên gh không liệt kê đầy đủ các quyền này.",
        details=[
            "Token classic · https://github.com/settings/tokens",
            "Token fine-grained · https://github.com/settings/personal-access-tokens",
            "OAuth · https://github.com/settings/applications",
            "GitHub Apps được uỷ quyền · https://github.com/settings/apps/authorizations",
            "GitHub Apps đã cài · https://github.com/settings/installations",
            "Phiên đăng nhập · https://github.com/settings/sessions",
            "Nhật ký · https://github.com/settings/security-log",
        ],
    )
    results = [manual]
    try:
        _scan(results)
    except Unavailable as err:
        results.append(Finding("gh.session", GROUP, "Không truy cập được GitHub.com", "SKIP", str(err),
                               how_to_check="Dùng GitHub CLI đã đăng nhập. Không gửi token trong báo cáo."))
    except ScanStopped as err:
        results.append(Finding("gh.stopped", GROUP, "Chưa kiểm tra hết GitHub", "SKIP",
                               f"{err} Báo cáo chỉ có kết quả hoàn tất trước khi dừng."))
    return results


def _scan(results: list[Finding]) -> None:
    login, two_factor = _identity()
    results.append(two_factor)
    results.append(_storage())
    results.append(_ssh_keys(login))
    names, public = [], []
    try:
        for repo in _pages("user/repos?affiliation=owner&sort=full_name",
                           "{name, owner: .owner.login, private}"):
            name = repo.get("name")
            if (not isinstance(name, str) or not _REPO.fullmatch(name) or name in (".", "..")
                    or repo.get("owner") != login or type(repo.get("private")) is not bool):
                raise Unavailable("Có bản ghi repo không xác minh được chủ sở hữu hoặc chế độ hiển thị.")
            names.append(name)
            if not repo["private"]:
                public.append(name)
    except Unavailable as err:
        results.append(Finding("gh.repo_list", GROUP, "Danh sách repo chưa đầy đủ", "SKIP", str(err)))
    results.append(Finding(
        "gh.visibility", GROUP, f"Repo cá nhân của {login}", "INFO",
        f"Trong {len(names)} repo nhìn thấy có {len(public)} repo công khai. Không kiểm tra repo tổ chức.",
        details=public,
        how_to_check="Đối chiếu danh sách công khai với chủ ý của bạn." if public else "",
    ))
    for index, name in enumerate(names, 1):
        if sys.stderr.isatty():
            print(f"Đang kiểm tra repo GitHub {index}/{len(names)}…", file=sys.stderr)
        results.extend(_repository(login, name))
