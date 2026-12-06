# Luồng chọn file Windows sau bản sửa

Phạm vi được duyệt item7/e86; code đã kiểm trong staging, chưa áp dụng live.

1. Panel bắt đầu request với AbortController, deadline120s, busy và nút hủy cạnh file field.
2. Worker nhận context.signal; từ chối typed busy nếu picker trước chưa kết thúc. Windows chuyển sang adapter riêng; macOS/Linux giữ provider cũ.
3. Adapter kiểm SystemRoot absolute, System32/Sysnative và regular executable; không lookup PATH. Nếu thiếu trả version1/error/unavailable.
4. PowerShell STA dùng script UTF-16LE, stdout UTF-8; EAP Stop, progress im lặng, owner trong working area/ẩn taskbar/opacity0, giữ owner đến cuối ShowDialog.
5. Script trả JSON version1 selected/path, cancelled/null, hoặc error/init_failed; dispose dialog/owner trong finally. Adapter whitelist result, bỏ raw message/fields lạ; lỗi stderr không thành cancel.
6. Child timeout110s, abort từ request/panel đóng/hủy/deactivate kill child; chờ execFile callback kết thúc để nhả lock. Một yêu cầu mới trước callback nhận busy.
7. Panel bỏ selected muộn sau abort; cancel không báo lỗi. Error hiển thị nhãn cố định ở đầu form và ngay field liên quan; busy reset khi request kết thúc.

Persistence không đổi. Không đọc nội dung file, không kết nối VPN, không thay auth/reconnect/default hoặc export/import.
