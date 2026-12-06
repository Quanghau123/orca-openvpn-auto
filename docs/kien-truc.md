# Kiến trúc VPN Auto — dự thảo khảo sát

## Tầng

- `src/panel.tsx`: components/atoms Orca và tương tác form, requests, snapshot events.
- `src/protocol.ts`: hợp đồng kiểu, auth flags/mode và mô tả gửi giữa panel/worker.
- `src/worker.ts`: persistence qua Orca storage/secrets, native picker subprocess, kết nối/retry/state.
- `src/openvpn.ts`: phát hiện binary, launch service/direct, TCP management và process cleanup.
- `src/totp.ts`, `src/qr.ts`, `src/vendor`: sinh mã/đọc QR, các test tương ứng.

## Luật gọi

- Đề xuất giữ panel chỉ gửi requests và xử lý UI; không đọc certificate/private key hoặc spawn process từ panel.
- Worker gọi runtime OpenVPN/TOTP/QR; runtime không phụ thuộc form atoms hoặc UI.
- Contract chung không chứa giá trị secret trong snapshot/token sequence; secret đọc/ghi qua Orca secrets.
- Các dòng trên là đề xuất ranh giới theo imports/call trace thật, chưa là quy tắc mới đã duyệt của chủ sở hữu.

## Hub

- Chưa đo degree: `graphify query` báo thiếu `graphify-out/graph.json`; không có dữ liệu để liệt kê top 5 hub hay bịa số kết nối.
- LSP find_references xác nhận `flagsToAuthMode` có caller trong panel và worker; `blast_radius` trả 0 symbol nên không dùng để kết luận không có ảnh hưởng.
- Bề mặt cần kiểm khi triển khai: contract, worker, panel, runtime OpenVPN và tests. Không chỉnh TOTP/QR/vendor nếu không phát sinh bằng chứng cần thiết.

## Đã chốt

- 2026-12-04: task hiện tại chỉ điều tra và đề xuất; không sửa implementation trước duyệt, không commit/push/tag/publish/PR.
- 2026-12-04: mặc định tự đăng nhập lại của profile mới phải OFF; giữ explicit preference profile cũ trừ khi chủ sở hữu chọn khác.
- Các phương án token/ENTER/bundle và migration record thiếu field vẫn là dự thảo; xem brief `docs/tdq/brief/2026-12-04-1111-portable-vpn-auth.md`.
