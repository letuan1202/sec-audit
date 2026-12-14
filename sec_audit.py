#!/usr/bin/env python3
"""Sec-Audit: Công cụ kiểm tra bảo mật & săn dấu hiệu bị hack / tool lạ cho macOS & Windows.

- 100% chỉ đọc (read-only), không tự sửa/xoá hệ thống, không gọi mạng.
- Thuần thư viện chuẩn Python 3 (không cần pip install).
- Tự động che chuỗi giống token/JWT/password và chặn đọc nội dung private key.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import webbrowser
from pathlib import Path

from checks import Finding, live_hunt, os_defenses, persistence, tools_integrity
from report import build_metadata, print_terminal, write_html_report, write_json_report

MODULES = {
    "live": live_hunt.run,
    "persistence": persistence.run,
    "tools": tools_integrity.run,
    "defenses": os_defenses.run,
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Kiểm tra bảo mật toàn diện & săn dấu hiệu bất thường trên macOS / Windows (chỉ đọc)."
    )
    parser.add_argument(
        "--only",
        help="Chỉ chạy một số nhóm, cách nhau bởi dấu phẩy: live,persistence,tools,defenses",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Chế độ nhanh (bỏ qua kiểm chữ ký toàn bộ /Applications hoặc chữ ký tiến trình Windows).",
    )
    parser.add_argument(
        "--html",
        type=Path,
        help="Đường dẫn lưu báo cáo HTML (mặc định lưu vào thư mục tạm và tự mở trình duyệt).",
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
        help="Xuất thêm báo cáo JSON (quyền 0600 trên macOS).",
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
    if args.only:
        selected = [x.strip() for x in args.only.split(",") if x.strip()]
        invalid = [x for x in selected if x not in MODULES]
        if invalid:
            print(f"Nhóm không hợp lệ: {', '.join(invalid)}. Hợp lệ: {', '.join(MODULES)}", file=sys.stderr)
            return 2
    else:
        selected = list(MODULES.keys())

    findings: list[Finding] = []
    for name in selected:
        try:
            findings.extend(MODULES[name](fast=args.fast))
        except Exception as exc:  # noqa: BLE001 — lỗi 1 module không làm sập cả đợt quét
            findings.append(Finding(
                id=f"{name}.error",
                group=name,
                title=f"Lỗi khi chạy nhóm kiểm tra {name}",
                severity="SKIP",
                summary=f"{type(exc).__name__}: {exc}",
            ))

    meta = build_metadata()
    use_color = (not args.no_color) and sys.stdout.isatty()
    print_terminal(findings, meta, use_color=use_color, verbose=args.verbose)

    if not args.no_html:
        html_path = args.html if args.html else (Path(tempfile.gettempdir()) / "sec-audit-report.html")
        write_html_report(html_path, findings, meta)
        resolved = html_path.resolve()
        opened = False
        if not args.no_open:
            try:
                opened = bool(webbrowser.open(resolved.as_uri()))
            except Exception:  # noqa: BLE001
                opened = False
        status_note = " (đã tự mở trên trình duyệt)" if opened else ""
        print(f"Báo cáo HTML đầy đủ: {resolved}{status_note}")
    if args.json:
        write_json_report(args.json, findings, meta)
        print(f"Đã xuất báo cáo JSON: {args.json.resolve()}")

    has_critical = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
    return 1 if has_critical else 0


if __name__ == "__main__":
    raise SystemExit(main())
