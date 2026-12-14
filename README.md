# Sec-Audit (macOS & Windows)

Công cụ cá nhân thuần Python 3 (không cần `pip install`) để rà độ sạch phần mềm/tool đã cài và săn dấu hiệu bất thường (mã độc, backdoor, tunnel, extension nguy hiểm, lá chắn bị tắt).

- **100% chỉ đọc (read-only):** không tự sửa/xoá hệ thống, không gọi mạng.
- **Chống lộ bí mật:** chặn đọc private key (`~/.ssh/id_*`, `*.pem`, `*.key`), không đọc Keychain / Credential Manager, tự che token/JWT/password trước khi hiển thị.
- **Báo cáo gọn & tiện:** Terminal in tóm tắt ngắn gọn; chạy xong **tự xuất và tự mở báo cáo HTML** (có nút lọc theo mức độ, tìm kiếm, danh sách thu gọn và nút **Copy** lệnh xử lý gợi ý).

## Cách chạy

### macOS
- **Cách 1 — Chạy nhanh 1 dòng (không cần quan tâm thư mục lưu):**
```bash
rm -rf /tmp/sec-audit && git clone --depth 1 https://github.com/letuan1202/sec-audit.git /tmp/sec-audit && python3 /tmp/sec-audit/sec_audit.py
```
- **Cách 2 — Tải ZIP giải nén ở bất kỳ thư mục nào (`Downloads`, `Desktop`, `work`…):**
  - Bấm đúp **`run_mac.command`** *(tự tìm đúng thư mục hiện tại và tự mở báo cáo HTML)*.
  - Hoặc mở Terminal ngay trong thư mục đó và chạy:
```bash
python3 sec_audit.py
# Quét nhanh (bỏ qua codesign toàn bộ /Applications):
python3 sec_audit.py --fast
```
*(Mẹo: nếu tải ZIP từ trình duyệt mà macOS báo không cho mở `run_mac.command` khi bấm đúp, click chuột phải → **Open**, hoặc mở Terminal gõ `python3 ` rồi kéo thả file `sec_audit.py` vào cửa sổ Terminal.)*

### Windows
- **Cách 1 — Chạy nhanh 1 dòng trong PowerShell (không cần quan tâm thư mục, không cần cả `git`):**
```powershell
$d="$env:TEMP\sec-audit"; Remove-Item $d -Recurse -Force -EA 0; Invoke-WebRequest https://github.com/letuan1202/sec-audit/archive/refs/heads/main.zip -OutFile "$d.zip"; Expand-Archive "$d.zip" $d -Force; python "$d\sec-audit-main\sec_audit.py"
```
- **Cách 2 — Tải ZIP giải nén ở bất kỳ thư mục nào (`Downloads`, `Desktop`, `work`…):**
  - Bấm đúp **`run_windows.bat`** *(hoặc click chuột phải → **Run as administrator** để đọc thêm BitLocker & Defender Exclusions)* — chạy xong tự mở báo cáo HTML.
  - Hoặc mở PowerShell ngay trong thư mục vừa giải nén:
```powershell
python .\sec_audit.py
# Quét nhanh:
python .\sec_audit.py --fast
```
*(Nếu máy chưa cài Python 3, chạy 1 dòng: `winget install -e --id Python.Python.3.12` rồi mở lại PowerShell.)*

### Tuỳ chọn nâng cao
- `--only live,persistence` — chỉ chạy một số nhóm (`live`, `persistence`, `tools`, `defenses`).
- `--fast` — bỏ qua kiểm chữ ký số toàn bộ app/tiến trình để chạy cực nhanh.
- `--html <path>` — chọn đường dẫn lưu báo cáo HTML riêng.
- `--no-html` — không xuất file HTML.
- `--no-open` — vẫn xuất HTML nhưng không tự mở trình duyệt.
- `--json <path>` — xuất thêm file JSON.
- `--verbose` — in đầy đủ mọi danh sách chi tiết ra Terminal.

## Chạy unit test
```bash
python3 -m unittest discover -v
```
