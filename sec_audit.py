#!/usr/bin/env python3
"""Sec-Audit: Công cụ kiểm tra bảo mật & săn dấu hiệu bị hack / tool lạ cho macOS & Windows.

- Chỉ đọc. Mặc định offline, chỉ gọi GitHub.com khi chọn --github.
- Thuần thư viện chuẩn Python 3 (không cần pip install).
- Tự động che chuỗi giống token/JWT/password và chặn đọc nội dung private key.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import webbrowser
from pathlib import Path

from checks import Finding, developer, github, live_hunt, os_defenses, persistence, redact_text, tools_integrity
from report import build_metadata, print_terminal, write_html_report, write_json_report

MODULES = {
    "live": live_hunt.run,
    "persistence": persistence.run,
    "tools": tools_integrity.run,
    "defenses": os_defenses.run,
    "dev": developer.run,
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Kiểm tra bảo mật toàn diện & săn dấu hiệu bất thường trên macOS / Windows (chỉ đọc)."
    )
    parser.add_argument(
        "--only",
        help="Chọn nhóm live,persistence,tools,defenses,dev. Dùng --only github cùng --github để chỉ xem GitHub.",
    )
    parser.add_argument(
        "--github", action="store_true",
        help="Thêm kiểm tra GitHub.com qua GitHub CLI đã đăng nhập. Chỉ đọc repo cá nhân.",
    )
    parser.add_argument(
        "--repo", type=Path, metavar="DIR",
        help="Quét lịch sử Git trong thư mục gốc của một bản clone local bằng Gitleaks.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Chế độ nhanh (bỏ qua kiểm chữ ký toàn bộ /Applications hoặc chữ ký tiến trình Windows).",
    )
    parser.add_argument(
        "--html",
        type=Path,
        help="Đường dẫn HTML mới. Mặc định mỗi lần chạy dùng một thư mục tạm riêng.",
    )
    parser.add_argument(
        "--no-html",
        action="store_true",
        help="Không xuất file báo cáo HTML.",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Xuất file HTML nhưng không tự mở trình duyệt.",
    )
    parser.add_argument(
        "--json",
        type=Path,
        help="Xuất thêm tệp JSON mới (quyền 0600 trên macOS).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Tắt màu ANSI khi in ra terminal.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="In đầy đủ mọi danh sách chi tiết ra terminal (mặc định in gọn, xem đủ trong HTML).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    modules = dict(MODULES)
    if args.github:
        modules["github"] = github.run
    if args.only is not None:
        selected = list(dict.fromkeys(x.strip() for x in args.only.split(",") if x.strip()))
        if "github" in selected and not args.github:
            print("Thêm --github để cho phép truy vấn GitHub.com.", file=sys.stderr)
            return 2
        invalid = [x for x in selected if x not in modules]
        if invalid or not selected:
            print(f"Chọn ít nhất một nhóm hợp lệ trong {', '.join(modules)}.", file=sys.stderr)
            return 2
        if args.github and "github" not in selected:
            selected.append("github")
    else:
        selected = list(modules)

    if args.html and args.no_html:
        print("Chỉ chọn một trong hai tuỳ chọn --html và --no-html.", file=sys.stderr)
        return 2
    if args.html and args.json and args.html.absolute() == args.json.absolute():
        print("Cần hai đường dẫn khác nhau cho HTML và JSON.", file=sys.stderr)
        return 2
    if any(path and os.path.lexists(path) for path in (args.html, args.json)):
        print("Đường dẫn báo cáo đã tồn tại. Hãy chọn tên tệp mới.", file=sys.stderr)
        return 2

    findings: list[Finding] = []
    failed = False
    for name in selected:
        try:
            findings.extend(modules[name](fast=args.fast))
        except Exception as exc:  # noqa: BLE001 — lỗi 1 module không làm sập cả đợt quét
            failed = True
            findings.append(Finding(
                id=f"{name}.error",
                group=name,
                title=f"Lỗi khi chạy nhóm kiểm tra {name}",
                severity="SKIP",
                summary=f"Chưa hoàn thành nhóm này ({type(exc).__name__}).",
            ))

    if args.repo is not None:
        findings.extend(developer.check_git_config(args.repo))
        findings.append(developer.check_history(args.repo))

    meta = build_metadata()
    use_color = (not args.no_color) and sys.stdout.isatty()
    print_terminal(findings, meta, use_color=use_color, verbose=args.verbose)

    html_path = args.html
    try:
        if not args.no_html:
            if html_path is None:
                html_path = Path(tempfile.mkdtemp(prefix="sec-audit-")) / "report.html"
            write_html_report(html_path, findings, meta)
            print("Báo cáo HTML đã lưu tại", redact_text(str(html_path.absolute())))
        if args.json:
            write_json_report(args.json, findings, meta)
            print("Báo cáo JSON đã lưu tại", redact_text(str(args.json.absolute())))
    except FileExistsError:
        print("Đường dẫn báo cáo đã tồn tại. Hãy chọn tên tệp mới.", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"Không thể lưu báo cáo ({type(exc).__name__}). Hãy kiểm tra thư mục và quyền ghi.", file=sys.stderr)
        return 2

    if html_path and not args.no_open:
        try:
            opened = webbrowser.open(html_path.absolute().as_uri())
        except Exception:
            opened = False
        if not opened:
            print("Không thể tự mở trình duyệt. Hãy mở tệp HTML đã lưu.")

    if failed:
        return 2
    has_critical = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
    return 1 if has_critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
