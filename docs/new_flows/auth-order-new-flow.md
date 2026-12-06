# New Flow: Chuỗi PASSWORD/TOTP và đăng nhập lại

## Metadata
- File: docs/new_flows/auth-order-new-flow.md
- Artifact group slug: auth-order
- Ngày tạo/cập nhật: 2026-12-06
- Status: Active; giới hạn live click ở mục 13.
- Scope: openvpn-auto, task_496dba6813ba; owner/agent: Gengar.
- Nguồn chính: docs/tdq/spec/auth-order.md, docs/tdq/plan/auth-order.md, src/html-panel.ts, src/worker.ts, src/openvpn.ts.

## 1. Mục Đích Và Phạm Vi
Người dùng sắp PASSWORD/TOTP bằng kéo thả hoặc nút bàn phím; worker ghép đúng thứ tự, giữ OTP tay. Profile mới không tự đăng nhập lại. Không ENTER, bundle hay kết nối thật trong QC.

## 2. Nguồn Và File Liên Quan
Spec/plan nêu trên đã xác minh theo item 7 e96 và coordinator msg_03a87cb8ae42. Manifest đăng ký panel/index.html. Protocol chứa validation và chuyển legacy. auth-order.test.ts, openvpn.test.ts và scripts/test-panel.mjs là test; delivery report cùng slug là kết quả.

## 3. Actor, Entrypoint, Permission
Người dùng → panel HTML chính → orca.plugin.request → worker handle vpn.saveProfile/vpn.connect. Quyền cũ storage:own, secrets:own, notifications:show; không thêm quyền. Panel không gọi secrets.get. Management chỉ localhost do worker quản lý.

## 4. Flow Chính Từng Bước
1. Panel nghe vpn.snapshot và gọi vpn.getSnapshot; dữ liệu hiển thị bằng textContent.
2. Create dùng PASSWORD → TOTP, autoReconnect=false. Edit lấy authOrder từ summary; secret field trống, retry giữ giá trị cũ.
3. Drag/drop chỉ nhận token nội bộ; validateAuthOrder chặn duplicate/unknown ở API. Nút ↑/↓ dùng cùng thứ tự draft. Preview chỉ tên token.
4. Submit gửi draft + secret mới nhập nếu có. Worker đọc existing, chuyển legacy flags/mode hoặc ưu tiên authOrder; input bỏ retry/reconnect khi edit giữ existing. New thiếu reconnect → false.
5. Worker ghi profile JSON canonical và secret qua keyring riêng. Snapshot chỉ hasPassword/hasTotpSecret; panel xóa draft secret sau lưu/đóng.
6. Khi người dùng kết nối, worker lấy secret, sinh TOTP hoặc nhận OTP tay, ghép theo otpFirst derived từ order. Management Need Auth thường nhận username/password qua protocol.
7. Sau CONNECTED, OFF hoặc OTP tay gặp yêu cầu credential/RECONNECTING → chặn credential và dừng phiên, yêu cầu bấm Kết nối. Không schedule retry. ON + TOTP tự sinh vẫn dùng retry burst/cooldown như cũ.
8. Prompt Private Key/SC/CRV1/challenge/NEED-OK chưa hỗ trợ bị dừng an toàn, không gửi PASSWORD/TOTP nhầm và không retry unsupported prompt. Token/prompt thô không xuất log.

## 5. Sequence Dạng Text
```text
User drag/drop → HTML draft order → saveProfile → validate/order migration
→ storage profile + encrypted secrets → snapshot summary → edit/reopen
User connect → worker credentials → OpenVPN management Auth → CONNECTED
OFF + expiration/credential/restart → stopForManualLogin → disconnected
```

## 6. Rule Nghiệp Vụ Và Nơi Enforce
protocol.validateAuthOrder: tối đa hai token duy nhất. worker.resolveAuthFlags/normalizeProfile: legacy migration, giữ explicit reconnect và effective true khi legacy thiếu. worker.saveProfile: new OFF, edit preserve. worker.connectProfile callbacks: stop hậu CONNECTED, không replay OTP tay. openvpn.ts: Auth prompt allowlist và log redaction. UI add/remove/drag + preview không chứa secret.

## 7. State Transition
disconnected → connecting khi bấm Kết nối; connecting → connected khi management CONNECTED/SUCCESS. connected → disconnected + thông báo đăng nhập tay khi OFF hoặc OTP tay cần reauth/restart. Unexpected close + ON/auto TOTP → reconnecting với timer burst/cooldown cũ. OFF unexpected close → error, không timer. TLS rekey không yêu cầu credential không bị chặn.

## 8. Data Read/Write Và Projection
vpn.profiles.v1: đọc JSON, normalize xác định; chỉ ghi canonical authOrder/flags và reconnect khi save. Secret key profile:<id>:password/totpSecret giữ nguyên nếu input trống. Snapshot projection chỉ cờ tồn tại secret; không trả password/secret. Không ORM/AutoMapper.

## 9. Integration, Idempotency, Retry
Orca frame bridge request timeout 30s, picker 120s. AbortSignal khi hủy picker/unload; form epoch bỏ response cũ; dispose subscription pagehide. Legacy đọc không tự ghi; normalize lặp giữ hành vi. Một picker active theo helper cũ. OFF không schedule login timer; manual OTP không tự thử lại. Synthetic tests dùng mock bridge và TCP localhost, launcher giả, không executable VPN.

## 10. Config Và Dependency
Runtime HTML/CSS/JS local, không CDN/DnD package. npm run build:panel sinh JS từ TS strict; test:ui kiểm generated không stale. Playwright chỉ dev dependency, dùng Edge/Chrome đã cài trên Windows hoặc ORCA_TEST_BROWSER. CSP script self; style cho inline vì Orca chèn theme stylesheet; connect none, base/form none. Không đổi capabilities/version.

## 11. Test Coverage Và Verify Nhanh
npm run typecheck; npm run build:panel; orca plugin test . --json; npm run test:ui; orca plugin validate/check. UI test dùng mock không profile thật, actual mouse HTML5 drag cả hai chiều, bàn phím, save/reopen, picker selected/cancel/error/abort, QR/TOTP/manual/status/logs/theme/320px. Evidence trong docs/report/auth-order-evidence/.

## 12. Migration / Schema Note
Thêm authOrder JSON, giữ flags/mode tương thích. Không migration ORM/file DB; user không phải chạy lệnh. Legacy thiếu reconnect giữ true, chỉ profile tạo mới false. Stored authOrder hỏng fallback legacy để snapshot còn đọc được; API mới reject giá trị hỏng.

## 13. Open Items Và Giới Hạn
Live HTML/worker chạy, screenshot không frame errors, không VPN process. Live native click/drag chưa xác minh do antivirus chặn runtime orca computer; không đổi policy. Thao tác thật đã chứng minh trên isolated Windows Chromium. Chưa macOS/Linux/máy đồng nghiệp, chưa kết nối VPN thực. Bundle/ENTER ngoài scope; chưa commit/push/phát hành. Native component source giữ làm reference inactive, không phải UI hiện hành.

## 14. Checklist Trước Khi Lưu
- [x] Tên và slug thống nhất; nguồn, flow, rule, data, retry và permission đã ghi.
- [x] Có test, migration, giới hạn và bước verify độc lập.
