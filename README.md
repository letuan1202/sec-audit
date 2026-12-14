# Sec-Audit (macOS & Windows)

Công cụ cá nhân thuần Python 3 (không cần `pip install`) để rà độ sạch phần mềm/tool đã cài và săn dấu hiệu bất thường (mã độc, backdoor, tunnel, extension nguy hiểm, lá chắn bị tắt).

- **100% chỉ đọc (read-only):** không tự sửa/xoá hệ thống, không gọi mạng.
- **Chống lộ bí mật:** chặn đọc private key (`~/.ssh/id_*`, `*.pem`, `*.key`), không đọc Keychain / Credential Manager, tự che token/JWT/password trước khi hiển thị.
- **Báo cáo gọn & tiện:** Terminal in tóm tắt ngắn gọn; chạy xong **tự xuất và tự mở báo cáo HTML** (có nút lọc theo mức độ, tìm kiếm, danh sách thu gọn và nút **Copy** lệnh xử lý gợi ý).

## Cách chạy

### macOS
```bash
# Quét đầy đủ + tự mở báo cáo HTML trên trình duyệt:
python3 ~/dev/sec-audit/sec_audit.py

# Quét nhanh (bỏ qua codesign toàn bộ /Applications):
python3 ~/dev/sec-audit/sec_audit.py --fast

# Không tự mở trình duyệt / in đầy đủ chi tiết ra Terminal:
python3 ~/dev/sec-audit/sec_audit.py --no-open --verbose
```

### Windows
- **Cách nhanh nhất:** Bấm đúp `run_windows.bat` *(hoặc click chuột phải → **Run as administrator** để đọc thêm BitLocker & Defender Exclusions)* — chạy xong tự mở báo cáo HTML.
- **Hoặc chạy trong PowerShell:**
```powershell
python .\sec_audit.py
# Quét nhanh:
python .\sec_audit.py --fast
```
*(Nếu máy chưa cài Python 3, chạy 1 dòng: `winget install -e --id Python.Python.3.12` rồi mở lại PowerShell.)*

### Tuỳ chọn nâng cao
- `--only live,persistence` — chỉ chạy một số nhóm (`live`, `persistence`, `tools`, `defenses`).
- `--html <path>` — chọn đường dẫn lưu báo cáo HTML riêng.
- `--no-html` — không xuất file HTML.
- `--no-open` — vẫn xuất HTML nhưng không tự mở trình duyệt.
- `--json <path>` — xuất thêm file JSON.
- `--verbose` — in đầy đủ mọi danh sách chi tiết ra Terminal.

## Chạy unit test
```bash
python3 -m unittest discover -s ~/dev/sec-audit -v
```
