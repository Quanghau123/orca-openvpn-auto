# VPN Auto (`openvpn-auto`)

Plugin gọn nhẹ cho **Orca** giúp kết nối OpenVPN, tích hợp sẵn trình đọc ảnh mã QR và sinh mã TOTP (RFC 6238) để tự động đăng nhập lại khi hết phiên mà không cần mở app VPN GUI hay trình quản lý mật khẩu bên ngoài.

## Tính năng chính

- **Đọc trực tiếp ảnh mã QR TOTP:** Bấm **Dán QR từ Clipboard** (sau khi chụp màn hình / Copy ảnh QR) hoặc chọn **file ảnh `.png`/`.jpg`** — tự trích xuất `otpauth://totp/...`, thuật toán, số chữ số, chu kỳ và gợi ý username.
- **Tự sinh mã TOTP nội bộ (`node:crypto`):** Hỗ trợ Base32, `otpauth://totp/...`, `SHA-1` / `SHA-256` / `SHA-512`, `6–8` chữ số.
- **Tự động ghép & đăng nhập lại khi hết hạn:** Hỗ trợ `Password + OTP`, `OTP + Password`, nhập OTP thủ công, hoặc chỉ dùng Password. Khi OpenVPN yêu cầu xác thực lại (`--management-query-passwords`) hoặc rớt kết nối, plugin tự sinh mã OTP mới và tự kết nối lại theo số lần retry cấu hình.
- **Bảo mật:** Mật khẩu tĩnh và khóa TOTP được mã hóa qua `orca.secrets` (OS keyring / Windows Credential Manager), không lưu plain text.
- **Status bar:** Hiển thị trực tiếp trạng thái `VPN: Đã kết nối` / `Đang tự kết nối lại` / `Chưa kết nối` ở thanh dưới cùng của Orca.

## Yêu cầu cài đặt OpenVPN CLI (tùy hệ điều hành)

- **Windows (`winget`):** `winget install OpenVPNTechnologies.OpenVPN`
- **macOS (`Homebrew`):** `brew install openvpn`
- **Linux (`Ubuntu/Debian`):** `sudo apt install openvpn`

## Cài đặt plugin trong Orca

Cài từ Git repository (ví dụ sau khi đẩy lên GitHub):

```bash
orca plugin install Quanghau123/orca-openvpn-auto
```

Sau khi xem danh sách quyền (`storage:own`, `secrets:own`, `notifications:show`, `trusted-worker`), duyệt cài đặt theo lệnh `--approve ...` mà Orca hiển thị.

## Kiểm thử phát triển

```bash
orca plugin validate . --json
orca plugin test . --json
orca plugin check . --json
```
