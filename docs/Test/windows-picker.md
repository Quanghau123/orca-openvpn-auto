# Kiểm thử picker Windows

Chạy trong bản sao cô lập, không dùng `orca plugin dev load/reload/shot` với plugin VPN live.

## Chuẩn bị

Generated Orca typings ở `.orca/types` cần có (dùng `orca plugin types .` trong checkout mới, không cần load plugin). `npm ci --ignore-scripts` cài duy nhất dev compiler và typings từ lock. Không cần VPN config, account, QR hoặc OpenVPN server.

## Lệnh và expected result

| Lệnh | Expected |
|---|---|
| `orca plugin validate . --json` | valid=true, errors=[] |
| `orca plugin test . --json` | 33 tests pass, gồm18 regression ban đầu và15 case mới |
| `npm run typecheck` | exit0, strict kế thừa SDK vẫn bật, không skipLibCheck/noImplicitAny=false |
| `orca plugin check . --json` | Empty/configured render, issues/warnings rỗng |
| `node --disable-warning=ExperimentalWarning docs/Test/windows-picker-smoke.cjs` | 5 native cases pass, JSON evidence được ghi |

## Các case mới

Adapter: PATH thiếu, case-insensitive SystemRoot, SystemRoot relative/traversal reject, Sysnative cho WOW64; selected Unicode/spaces, cancel, error whitelist; malformed/empty/version lạ/relative/CRLF/unknown code reject; stderr lỗi/CLIXML progress/oversize; exec flags/timeout/owner; ENOENT/permission/exit/timeout; nonzero structured error; abort idempotent, giữ lock tới callback và nhả lock; pre-abort không spawn, sync spawn failure nhả lock.

Worker: không truyền raw command error; one-active; cleanup truyền abort và không nhận selected muộn. Panel: error cạnh nút và ở form;120s timeout option; cancel busy và bỏ selected muộn; native cancel yên lặng và request timeout được làm sạch. Existing auth/reconnect/QR/TOTP tests giữ nguyên hành vi.

## Native evidence

`docs/Test/evidence/windows-picker-native.json` ghi actual results: selected đúng tên file giả tiếng Việt/khoảng trắng; dialog visible/in-screen; cancel; abort sau khi dialog visible; timeout; nonterminating init error được EAP Stop chuyển typed error. Các child được kiểm đã thoát trước khi helper hoàn tất. Select/cancel/abort có child PATH thiếu PowerShell và ELECTRON_RUN_AS_NODE=1.

Harness chỉ dùng thư mục tạm do chính nó tạo, file `.ovpn` rỗng, enum cửa sổ cùng PID và auto close/OK; không đọc file VPN thật/secret, không đổi route/policy, không load plugin. Timeout native đặt50ms để kiểm kill/callback, không đợi110s. Production timeout110s được kiểm riêng qua injected runner; panel deadline120s có assertion.

## Chưa thực hiện

Đồng nghiệp PC/catalog runtime, AppLocker/WDAC/ConstrainedLanguage, nhiều màn hình/DPI/RDP, native macOS/Linux, pixel screenshot panel live và E2E click thật qua Orca chưa chạy. Check/test render là actual Orca components runtime trong Node stand-in, không phải screenshot. Áp dụng source vào watched root có thể auto-reload và ngắt VPN; chỉ làm sau khi có thời điểm an toàn.
