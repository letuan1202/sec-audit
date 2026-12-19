# Sec-Audit (macOS & Windows)

Sec-Audit rà soát tiến trình, kết nối, ứng dụng, extension, cấu hình tự khởi động và các lớp bảo vệ hệ điều hành. Chạy bằng Python 3.9 trở lên, chỉ dùng thư viện chuẩn. Python 3.11 trở lên hỗ trợ đọc cấu hình TOML của Codex.

Công cụ kiểm tra tại máy, không gửi báo cáo đi và không tự chạy lệnh sửa. Mỗi lần quét mặc định tạo một báo cáo HTML trong thư mục tạm riêng, rồi mở bằng trình duyệt. Dùng `--no-html` để chỉ xem kết quả trong terminal.

**Giữ báo cáo riêng tư.** Báo cáo có thể chứa tên máy, tài khoản, địa chỉ mạng và đường dẫn. Công cụ phân tích tham số lệnh trong bộ nhớ, chỉ nêu metadata của tiến trình, tác vụ và MCP trong báo cáo. Bộ lọc chỉ che các mẫu bí mật đã biết. Hãy kiểm tra trước khi chia sẻ và xoá báo cáo khi không dùng nữa.

## Cách chạy

[Tải mã nguồn dạng ZIP](https://github.com/letuan1202/sec-audit/archive/refs/heads/main.zip), giải nén vào thư mục mới và xem lại mã nguồn trước khi chạy. Không cần mở terminal với quyền quản trị để bắt đầu.

### macOS

Bấm đúp **run_mac.command** hoặc mở Terminal trong thư mục vừa giải nén.

```bash
python3 sec_audit.py
```

Nếu đã có Git và muốn chạy nhanh từ bản mới nhất trên GitHub, lệnh sau tải mã vào một thư mục tạm mới.

```bash
d="$(mktemp -d)" && git clone --depth 1 https://github.com/letuan1202/sec-audit.git "$d" && python3 "$d/sec_audit.py"
```

### Windows

Bấm đúp **run_windows.bat** hoặc mở PowerShell trong thư mục vừa giải nén.

```powershell
python .\sec_audit.py
```

Để chạy nhanh từ bản mới nhất trên GitHub, có thể dán khối sau vào PowerShell. Mỗi lần chạy tạo một thư mục mới.

```powershell
$d = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
Invoke-WebRequest https://github.com/letuan1202/sec-audit/archive/refs/heads/main.zip -OutFile "$d\source.zip" -ErrorAction Stop
Expand-Archive "$d\source.zip" -DestinationPath $d -ErrorAction Stop
python "$d\sec-audit-main\sec_audit.py"
```

Nếu chưa có Python, cài [Python cho Windows](https://www.python.org/downloads/windows/) rồi mở lại PowerShell.

## Kiểm tra tài khoản GitHub

Cài [GitHub CLI](https://cli.github.com/) và dùng tài khoản đã đăng nhập trên github.com. Để thêm GitHub vào lần quét thông thường, chạy

```bash
python3 sec_audit.py --github
```

Để chỉ chạy phần GitHub và xem trong terminal, chạy

```bash
python3 sec_audit.py --github --only github --no-html --verbose
```

Trên Windows, dùng `python` thay cho `python3`. Công cụ chỉ gửi yêu cầu GET tới GitHub.com khi có `--github`. Nó dùng phiên đã lưu của gh và bỏ qua token từ biến môi trường cho tiến trình gh. Không cần dán token vào lệnh. Báo cáo và nội dung repo tại máy không được tải lên.

- **Tài khoản** — Đối chiếu khoá SSH với tệp `.pub` trong `~/.ssh`. Khoá không khớp có thể thuộc máy khác của bạn. Kiểm tra nguồn lưu phiên gh và trạng thái 2FA nếu API cho phép.
- **Repo cá nhân** — Liệt kê repo công khai, cộng tác viên có quyền ghi, số deploy key, webhook, workflow và Actions secret. Kiểm tra quyền mặc định của workflow, Secret Scanning, Push Protection và tự động cập nhật bảo mật Dependabot. Kết quả chỉ bao gồm repo của tài khoản mà phiên gh xem được. Repo của tổ chức nằm ngoài phạm vi.
- **Đọc kết quả** — Repo công khai và cộng tác viên có thể do bạn chủ động thiết lập. `SKIP` nghĩa là thiếu dữ liệu. Trạng thái tính năng không cho biết có bao nhiêu cảnh báo đang mở. Quyền từng workflow có thể khác quyền mặc định.
- **Cần xem trên web** — Báo cáo HTML có liên kết tới token cá nhân, OAuth, GitHub Apps, phiên đăng nhập và nhật ký. Công cụ không liệt kê đầy đủ các quyền này, không tự cấp thêm quyền và không thu hồi quyền.

## Kiểm tra công cụ lập trình tại máy

Nhóm `dev` chạy mặc định. Dùng `python3 sec_audit.py --only dev` để chỉ chạy nhóm này. Công cụ kiểm tra các vị trí mặc định của GitHub CLI, GitLab CLI, npm, Docker, AWS và Git, cùng tên các biến xác thực phổ biến. Công cụ chỉ xem thông tin tệp, không mở kho mật khẩu hoặc thử token. Trên macOS, công cụ cũng kiểm tra chủ sở hữu và quyền đọc, ghi. Windows chưa kiểm tra ACL. Biến môi trường hoặc tệp cấu hình tồn tại không chứng minh có lộ khoá.

Đối với cấu hình Git, công cụ rà các dòng trực tiếp trong `~/.gitconfig` và `~/.config/git/config` để phát hiện lưu dạng văn bản, thông tin xác thực trong URL hoặc header. Báo cáo chỉ nêu loại dấu hiệu và vị trí. Không chạy credential helper hoặc đọc tệp được dẫn qua Include.

### Quét lịch sử một repo đã clone

Cài Git và [Gitleaks](https://github.com/gitleaks/gitleaks) nếu muốn quét commit. Ví dụ sau quét thư mục gốc của bản clone đang mở trong terminal.

```bash
python3 /path/to/sec-audit/sec_audit.py --only dev --repo . --no-html
```

Có thể dùng `--repo` cùng `--github`. Công cụ chỉ quét lịch sử Git khi bạn chọn thư mục bằng `--repo`, không tự clone hay fetch. Nó rà thêm `.git/config` nếu có. Các nhánh chưa tải và thay đổi chưa commit không nằm trong lịch sử tại máy. Nếu thiếu Git, Gitleaks hoặc bản clone không đủ lịch sử, xem ghi chú trong báo cáo.

Khi Gitleaks báo khớp, đối chiếu mã commit, quy tắc, tên tệp và dòng trên máy. Dữ liệu kiểm thử cũng có thể khớp. Công cụ không in đoạn mã hoặc giá trị khớp. Nếu xác nhận đã lộ bí mật thật, thu hồi tại nơi cấp và thay mới.

## Cách đọc kết quả

- Xem `CRITICAL` và `HIGH` trước, rồi đối chiếu các mục `WARN` với phần mềm và cấu hình bạn đã chủ động dùng. Cảnh báo không tự chứng minh máy bị xâm nhập.
- `SKIP` nghĩa là chưa có kết quả cho mục đó. Nguyên nhân có thể là thiếu quyền, dữ liệu không đọc được hoặc chế độ `--fast`.
- Trong nhóm `defenses`, Sec-Audit kiểm tra `NODE_TLS_REJECT_UNAUTHORIZED` và `GIT_SSL_NO_VERIFY` của phiên chạy. Muốn kiểm tra terminal của IDE, hãy chạy từ chính terminal đó. Lệnh gợi ý chỉ tác động tới phiên hiện tại.
- Cảnh báo `ForwardAgent` chỉ nêu số dòng trong `~/.ssh/config`. Hãy đối chiếu với `Host` và `Match` tương ứng. Công cụ không chạy SSH, không mở tệp `Include` và không xác nhận kết nối nào đang chuyển tiếp agent.
- Các bản cài extension ở từng hồ sơ trình duyệt được xét riêng. Nguồn cập nhật và quyền khai báo là dấu hiệu để rà soát.

## Tuỳ chọn nâng cao
- `--only live,persistence` — chọn nhóm tại máy (`live`, `persistence`, `tools`, `defenses`, `dev`).
- `--github` — thêm kiểm tra GitHub.com qua gh. Dùng thêm `--only github` để bỏ qua các nhóm tại máy.
- `--repo <thư mục>` — thêm kiểm tra cấu hình và lịch sử Git của bản clone local.
- `--fast` — bỏ qua kiểm chữ ký số toàn bộ app/tiến trình để chạy cực nhanh.
- `--html <path>` — chọn tên tệp HTML mới.
- `--no-html` — không xuất file HTML.
- `--no-open` — vẫn xuất HTML nhưng không tự mở trình duyệt.
- `--json <path>` — xuất thêm tệp JSON mới. Cả hai định dạng đều từ chối ghi đè. Trên macOS, quyền tệp là 0600.
- `--verbose` — in các chi tiết có trong báo cáo ra terminal. Một số danh sách dài được giới hạn ở cả ba định dạng.

Khi chạy trực tiếp bằng Python, mã thoát 2 báo tham số sai, nhóm kiểm tra gặp lỗi bất ngờ hoặc ghi báo cáo thất bại. Nếu không có lỗi này, mã 1 báo có HIGH hoặc CRITICAL. Mã 0 vẫn có thể có WARN hoặc SKIP.

## Chạy unit test
```bash
python3 -m unittest discover -v
```
