# Sec-Audit (macOS & Windows)

Công cụ cá nhân thuần Python 3 (không cần `pip install`) để rà độ sạch phần mềm/tool đã cài và săn dấu hiệu bất thường (mã độc, backdoor, tunnel, extension nguy hiểm, lá chắn bị tắt).

- **100% chỉ đọc (read-only):** không sửa/xoá hệ thống, không gọi mạng.
- **Chống lộ bí mật:** không đọc nội dung private key (`~/.ssh/id_*`, `*.pem`, `*.key`), không truy cập Keychain / Windows Credential Manager, tự động che token/JWT/password trước khi in hoặc xuất tệp.

## Cách chạy

### macOS
```bash
python3 ~/dev/sec-audit/sec_audit.py
# Chế độ nhanh (bỏ qua codesign toàn bộ /Applications):
python3 ~/dev/sec-audit/sec_audit.py --fast
# Xuất báo cáo HTML để mở bằng trình duyệt:
python3 ~/dev/sec-audit/sec_audit.py --html /tmp/sec-report.html && open /tmp/sec-report.html
```

### Windows — KHÔNG cần cài Python (khuyên dùng)
Chỉ cần copy 2 file `sec_audit.ps1` và `run_windows.bat` sang máy Windows (chạy được sẵn trên mọi Windows 10/11):
- **Cách dễ nhất:** Bấm đúp `run_windows.bat` *(hoặc click chuột phải → **Run as administrator** để đọc đủ BitLocker, WMI và Defender Exclusions)* — tự quét và mở báo cáo `sec-report.html`.
- **Hoặc chạy trực tiếp trong PowerShell:**
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\sec_audit.ps1 -HtmlPath .\sec-report.html -OpenReport
# Quét nhanh (bỏ qua kiểm chữ ký số từng tiến trình):
powershell -NoProfile -ExecutionPolicy Bypass -File .\sec_audit.ps1 -Fast
# Chỉ chạy một vài nhóm:
powershell -NoProfile -ExecutionPolicy Bypass -File .\sec_audit.ps1 -Only live,defenses
```

### Windows — Nếu đã cài sẵn Python
```powershell
python sec_audit.py --html .\sec-report.html
Start-Process .\sec-report.html
```

### Chỉ chạy một vài nhóm
```bash
python3 ~/dev/sec-audit/sec_audit.py --only live,persistence
```
Các nhóm hợp lệ: `live`, `persistence`, `tools`, `defenses`.

## Chạy unit test
```bash
python3 -m unittest discover -s ~/dev/sec-audit -v
```
