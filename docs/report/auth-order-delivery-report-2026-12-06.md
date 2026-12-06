# Báo Cáo Giao Việc: PASSWORD/TOTP kéo thả và reconnect OFF — 2026-12-06

## Metadata
- File: docs/report/auth-order-delivery-report-2026-12-06.md
- Artifact group slug: auth-order
- Ngày tạo/cập nhật: 2026-12-06
- Status: Partial — implementation và QC tự động xong; live native thao tác/OS còn giới hạn bên dưới.
- Task/phase: task_496dba6813ba / report; repo openvpn-auto; agent Gengar.
- Tiếp tục từ: giới hạn nghiệm thu live ở mục 5 và new flow cùng slug.

## 1. Trạng Thái Tổng Quan
Đã triển khai drag/drop PASSWORD/TOTP ngay trong form, nút bàn phím, lưu thứ tự đúng cả OTP tay; profile mới reconnect OFF. Worker chặn cấp credential/restart sau CONNECTED khi OFF. Không sửa profile thật để kiểm thử, không kết nối VPN, không commit/push/tag/publish. Giữ bản sửa Windows picker Dec4. Bản đang dev-loaded đã tự reload, running 0.1.3; không reload các plugin khác.

## 2. Nguồn Đã Dùng
Đã đọc item 7 version23/e96, AGENTS của người dùng/home, TDQ intake/conventions, AIAgent flow và template report/new flow. Đã khảo sát code panel/worker/protocol/OpenVPN, SDK mới Orca 1.4.291 và scaffold panel HTML chính thức trong staging. LSP blast radius trước sửa code, Graphify concept query; LSP diagnostics không có publication nên không coi là chứng minh sạch, dùng compiler strict.
OpenVPN management [tài liệu chính thức](https://openvpn.net/community-docs/management-interface/) xác nhận Need Auth dùng username/password command, phân biệt Private Key và RECONNECTING; không gửi phím Enter. Không đọc .ovpn/cert/key của chủ máy. Máy đồng nghiệp chưa xác minh.

## 3. Phạm Vi Task/Phase
Owner item 7 e96 duyệt kéo thả và new OFF. Coordinator msg_03a87cb8ae42 duyệt HTML chính trong scope vì components SDK không DOM/drag API; không panel phụ, không quyền mới. AC: real drag hai chiều + keyboard; reverse roundtrip/credential; manual OTP; migration/retry/secret giữ nguyên; OFF không hidden reauth/retry. ENTER/bundle/phát hành ngoài scope. Root trước và sau disconnected, không openvpn.exe; dịch vụ openvpnserv cài sẵn không phải phiên VPN đang chạy.

## 4. Công Việc Đã Hoàn Thành
| Hạng mục | File/module | Verify | Ghi chú |
|---|---|---|---|
| HTML main, feature parity | src/html-panel.ts, panel/index.html, panel/panel.css, orca-plugin.json | UI 8 nhóm pass, live render pass | Không heavy runtime dependency; secrets lưu cũ không đọc về form |
| Canonical authOrder và legacy projection | src/protocol.ts, src/worker.ts | Unit pass | Reject duplicate/unknown; order không bị reset khi edit |
| New OFF / legacy preserve / retry preserve | src/worker.ts | API/UI + timer test pass | New omission false; edit omission giữ; legacy missing true |
| OFF hậu CONNECTED và OTP tay | worker callbacks, openvpn.ts | Worker + synthetic TCP pass | Chặn reauth và daemon RECONNECTING; không can thiệp TLS rekey không credential |
| Safe management prompt/log | src/openvpn.ts, src/openvpn.test.ts | TCP fake launcher pass | Không chạy OpenVPN executable; Private Key/SC/challenge không nhận credential |
| Build local JS kiểm stale | scripts/build-panel.mjs, package.json/lock | Build/typecheck/test:ui pass | TypeScript/Node typings giữ strict; Playwright chỉ dev |
| Lịch sử picker | src/file-picker.ts và tests cũ giữ nguyên | Regression pass | Native components source/tests còn inactive reference, không đăng ký ở manifest |

## 5. Công Việc Chưa Hoàn Thành
| Hạng mục | Lý do | Cần gì tiếp | Mức độ |
|---|---|---|---|
| Click/drag/picker qua chính panel live bằng GUI Windows | orca computer get-app-state và capabilities bị antivirus từ chối runtime.ps1 với ScriptContainedMaliciousContent | Chủ máy kiểm tra bằng tay hoặc công cụ automation hợp lệ hoạt động; không cần đổi policy cho task | Medium |
| Live chọn dummy file đầy đủ và hủy qua GUI mới | UI bridge synthetic pass; native live request timeout cố ý không chứng minh click/chọn | Chạy smoke bằng file dummy, không save profile thật | Medium |
| OS/colleague test | Không có máy Linux/macOS/Windows đồng nghiệp trong task | Kiểm bản này khi có môi trường | Medium |
| ENTER/bundle và phân phối bản sửa | Ngoài scope duyệt | Quyết định riêng; chưa đánh dấu toàn item hoàn tất | N/A |
| Đính kèm kết quả vào item | CLI từ worker trả Only a bot writes items, from one of its own chats | Coordinator cần comment/attach báo cáo và evidence từ chat bot | Low |

## 6. Build/Test Đã Chạy
| Command | Kết quả | Evidence | Ghi chú |
|---|---|---|---|
| npm run typecheck | Pass | tsc strict không lỗi | Không giảm strict |
| npm run build:panel | Pass | Local JS sinh từ TS | test:ui kiểm byte-consistency |
| orca plugin test . --json | 40/40 pass | auth-tests-final-20261206.txt trong staging | Gồm legacy native reference tests; active HTML có bộ UI riêng |
| npm run test:ui | 8/8 nhóm pass | auth-order-evidence/ui.json và screenshots | Windows Edge headless, actual pointer HTML5 drag, mock bridge |
| orca plugin validate/check . --json | Pass | Không manifest errors | check không render HTML; render xác minh riêng qua browser/shot |
| orca plugin shot local.openvpn-auto | Pass, settled true, errors [] | auth-order-evidence/runtime.json | Live theme dark, không attach ảnh có metadata profile chủ máy |
| git diff --check | Pass | Không whitespace errors | Dirty trước task giữ nguyên |
| live vpn.pickFile --timeout-ms 3000 | Expected timeout | Host trả requestCode timeout; snapshot sau disconnected | Cố ý abort, không coi là chọn file thành công; không còn window chọn file sau đó |

## 7. Manual Verification
Inventory/parity đã ghi trước chuyển trong spec. Trình duyệt cô lập dùng profile Dummy để kiểm trạng thái/logs/install hints, tạo/sửa/xóa và path Unicode. Picker cancel/error/abort bỏ response muộn; QR clipboard/file và TOTP parameters/explicit preview hoạt động. Manual OTP không mất khi log update, retry values được giữ, secret field masked/trống khi edit. Theme dark/light 420/320px không overflow. Payload tên chứa HTML được hiển thị text, không tạo node img. Drag thực 3 lần có dragstart/drop, đổi cả hai chiều; nút Enter/Space hoạt động; không thao tác owner storage. Screenshots chỉ dummy/blank form.
Native/live GUI chưa xác minh vì blocker mục 5; không báo thao tác unverified là pass. Live screenshot và worker canonicalAuthOrder chứng minh code mới thực sự đang chạy; không chỉ test source.

## 8. Unit Test / Coverage Note
src/auth-order.test.ts thêm canonical/duplicate, reverse manual credentials, partial edit, retry/secrets, legacy missing/explicit, hai order TOTP thực, OFF sau CONNECTED/close/RECONNECTING và manual ON không replay. src/openvpn.test.ts thêm socket TCP thật localhost với launcher giả cho Auth/private key/SC/challenge và token redaction. Test timers đợi hơn retryDelay 2s xác nhận không restart OFF. UI test log không chứa password/OTP/secret; chỉ tên semantic token. Chưa test daemon OpenVPN/server thật hoặc OS khác.

## 9. Migration / Schema Note
Thêm authOrder ở profile JSON; vẫn lưu flags/authMode để tương thích. Read normalize idempotent, không tự ghi lại profile thật. Secret keys giữ nguyên; input trống không ghi đè. Legacy thiếu autoReconnect giữ true; explicit true/false giữ; profile mới false cả UI/API. Stored order malformed fallback legacy; API reject malformed. Không DB/ORM migration; user không phải chạy migration.

## 10. Rủi Ro Và Ảnh Hưởng Hệ Thống
HTML khác công nghệ UI nên dùng inventory parity + actual browser events, giữ native reference để đối chiếu. Manifest quyền/version không đổi. CSP script self, network/base/form bị chặn; style inline chỉ để Orca chèn theme stylesheet (CSP style self đơn thuần đã tái hiện hai lỗi live, điều chỉnh xong shot errors []). Không lấy secret đã lưu từ panel, không HTML interpolation; event/drop allowlist và bridge typed; pagehide abort tất cả request/dispose listener/xóa draft, form epoch bỏ kết quả cũ, picker cleanup cũ giữ.
Preview thứ tự chỉ PASSWORD/TOTP; explicit Xem OTP/Thử sinh mã giữ tính năng cũ theo chủ ý người dùng, mã tự ẩn khi hết hạn/đóng, không xuất log/debug. OFF chặn app cung cấp credential và restart sau CONNECTED; OpenVPN có thể TLS rekey nội bộ không cần credential, vẫn giữ negotiation correctness.

### Cảnh Báo Hàm / Logic Tái Sử Dụng Có Vấn Đề Tiềm Ẩn (Reused Code Latent Issues)
| File / Method | Vấn đề | Ảnh hưởng | Trạng thái | Tiếp theo |
|---|---|---|---|---|
| Native openEditForm/readFormAuthFlags | Hardcode otpFirst=false, retry 3/10 | Mất reverse/retry khi save | HTML mới dùng canonical và giá trị existing; legacy source inactive | Có thể dọn reference sau nghiệm thu |
| worker.getCredentials/onClosed | Cũ chỉ chặn process restart, vẫn cấp credential khi daemon reauth | OFF chưa đúng nghĩa | Đã thêm latch/token invalidation/RECONNECTING guard | E2E server thật khi có môi trường |
| openvpn management Need | Cũ trả Auth cho mọi kiểu password prompt và log prompt thô | Nhầm private key/challenge, lộ auth-token | Allowlist và redaction/terminal rejection đã test synthetic | Kiểu challenge riêng cần spec khác |
| createManagementCommander | ACK ERROR/timeout vẫn đẩy queue như cũ | Chưa phân biệt ACK thành công ở callback log | Không thay queue semantics để tránh mở scope | Review protocol ACK riêng nếu cần |
| Certificate-only form | Worker/UI vẫn đòi username như trước | Chế độ chỉ chứng chỉ chưa tối ưu | Ngoài scope hiện tại, không tự đổi | Quyết định riêng nếu cần |

## 11. Artifact Liên Quan Đã Cập Nhật
Spec docs/tdq/spec/auth-order.md; plan docs/tdq/plan/auth-order.md; state approval ghi nguyên căn cứ e96/msg_03a87cb8ae42, không hỏi lại; new flow docs/new_flows/auth-order-new-flow.md; report này; safe evidence directory cùng slug. Worklog qua tdq_finish ở docs/workinglog/2026-12-06.md. Các báo cáo picker cũ giữ nguyên, không thay lịch sử.
Review patch ngoài root: C:/Users/quanghau/.orca/bots/gengar/staging/auth-order-20261206-review.patch. Patch để review gồm cả picker chưa commit từ Dec4; git index không thay đổi. Evidence không chứa owner profile metadata.

## 12. Artifact Consistency / Clarification Sync
Approval đã sync đúng HTML main là quyết định kỹ thuật trong drag scope, không approval quyền mới. Manual OTP, legacy missing true, new false, OFF hậu CONNECTED và no ENTER/bundle nhất quán spec/plan/code/test. Src native panel inactive, không được coi là UI chính. Template report/new-flow giữ các mục; QC live hạn chế ghi rõ, không đánh dấu toàn bộ item done.

## 13. Git Status Tóm Tắt
Nhánh feature/portable-auth-proposal, HEAD 42c32a34d783601733a2857d8183ef36fe69e3b5. Dirty trước task: panel/protocol/worker tests+source, tsconfig; docs/graphify/package/lock/file-picker untracked từ picker Dec4. Task này thêm manifest entry HTML, html-panel.ts/panel assets/build+UI test, auth-order.test.ts, openvpn/test và docs auth-order; sửa protocol/worker và test fixture native default types. Không xóa/reset/stash/unrelated plugin/home files. Không commit/push/tag/publish; version 0.1.3 giữ.

## 14. Kết Luận Và Bước Tiếp Theo
Implementation có kiểm thử tự động và render live, sẵn sàng review diff trong workspace này. Bước tối thiểu: nghiệm thu native GUI live bằng file dummy khi có công cụ hợp lệ hoặc người dùng kiểm tra tay; sau đó test máy đồng nghiệp. Không cần duyệt lại logic đã duyệt, không tự thay antivirus/policy. Item lớn còn giới hạn OS và phạm vi bundle/ENTER chưa chốt; chưa phát hành sang máy khác.

## 15. Checklist Trước Khi Lưu
- [x] Đúng tên/slug, tiếng Việt; approval và các giới hạn rõ ràng.
- [x] Có test evidence, migration, reused issues, dirty state và next action.
- [x] Không nhận Done cho native GUI/OS chưa test; không chứa secret hay ảnh profile chủ máy.
