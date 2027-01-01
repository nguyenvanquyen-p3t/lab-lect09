# Báo cáo thiết kế - Secure RPC & KDC Authentication Proxy

## 1. Yêu cầu và kiến trúc

Slide 39-40 (trang 45-46 PDF) yêu cầu ba socket process, cấp vé Needham-Schroeder, AES-CBC, HMAC-SHA256 và kiểm tra nonce chống replay. Mô hình triển khai:

```text
Trình duyệt HTML/CSS/JS
          | HTTP quản trị cục bộ
  Web Controller (server.py / lab.py)
          | TCP control
    Client App - Alice --------------------------+
          |                                     |
       TCP ISSUE                           TCP AUTH / RPC
          |                                     |
       KDC Daemon                        Resource Server - Bob
    K_A và K_B                                  K_B
```

Client, KDC và Resource Server có PID, TCP server và RAM riêng nhờ multiprocessing spawn. HTTP controller là tiến trình quản trị bổ sung; không thực hiện thay các bước mã hóa/bắt tay của actor. Log chuyển về controller qua Queue; dữ liệu giao thức đi qua TCP JSON-lines.

K_A, K_B là 32 byte ngẫu nhiên, được cấp cho đúng actor khi spawn: Client có K_A; Resource có K_B; KDC có cả hai. Ba actor có control token riêng để bảo vệ các lệnh quan sát/điều khiển trên loopback. Frontend không nhận token hoặc khóa.

## 2. Luồng cấp vé và xác thực

1. Alice tạo nonce R_A 128 bit, gửi (Alice, Bob, R_A) đến KDC.
2. KDC tạo K_AB 256 bit, session ID và thời hạn vé 300 giây.
3. KDC tạo `Ticket_Bob = E_KB(Alice, Bob, K_AB, sid, issued_at, expires_at)`. Thông tin trả Alice gồm R_A, Bob, K_AB và ticket, được mã hóa/xác thực dưới K_A.
4. Alice giải mã bằng K_A, kiểm tra R_A và Bob, chuyển Ticket_Bob cùng authenticator mã hóa dưới K_AB cho Resource Server.
5. Bob mở ticket bằng K_B, kiểm tra client/server/thời gian/sid, giải mã authenticator bằng K_AB rồi tạo challenge R_B. Phản hồi mã hóa dưới K_AB chứa R_A, R_B và Bob.
6. Alice kiểm tra challenge, trả R_B-1 mã hóa dưới K_AB.
7. Bob kiểm tra R_B-1, chuyển phiên từ pending sang established và trả xác nhận mã hóa. Alice kiểm tra sid và R_B trước khi đánh dấu connected.

Đây là luồng Needham-Schroeder khóa đối xứng, có bổ sung thời hạn ticket và quy tắc một ticket thiết lập một phiên. Nó không phải Kerberos v5 đầy đủ. Server không dùng AUTH_INIT lặp để thay mới cache nonce của một phiên đã tồn tại.

## 3. Envelope AES-CBC + HMAC

Mỗi packet bảo vệ có bốn trường:

```json
{
  "header": {"kind":"RPC_REQ", "session_id":"...", "nonce":"..."},
  "iv": "base64, 16 bytes",
  "ciphertext": "base64, PKCS7-padded AES-CBC ciphertext",
  "hmac": "hex HMAC-SHA256"
}
```

Sử dụng thư viện cryptography cho AES-256-CBC và PKCS7. Từ master key K_A/K_B/K_AB, HKDF-SHA256 sinh 64 byte và tách thành khóa mã hóa 32 byte + khóa MAC 32 byte. Tham số info chứa loại thông điệp để tách khóa theo bước và chiều. RPC_REQ và RPC_RESP dùng các khóa dẫn xuất khác nhau.

Mỗi lần seal sinh IV ngẫu nhiên 16 byte. Payload JSON được canonicalize, padding PKCS7 rồi mã hóa. HMAC ký canonical JSON của header, IV và ciphertext. MAC so bằng `hmac.compare_digest`; nếu không đúng thì từ chối ngay, chưa gọi AES decrypt hoặc unpad.

Các envelope ở bước KDC/ticket/challenge/proof cũng dùng cơ chế này. Thông điệp ISSUE đầu tiên chứa danh tính và nonce công khai theo luồng cấp vé; các lệnh quản trị loopback thuộc mặt phẳng điều khiển riêng.

Tài liệu kỹ thuật được đối chiếu với [symmetric encryption](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/), [HKDF](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#hkdf) và [HMAC](https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/) của cryptography. Phiên bản chạy thử được ghi trong requirements.txt.

## 4. RPC và chống replay

Payload Write minh họa: `{operation: write, key: Balance, value: 500, request_nonce: ...}`. Read trả số dư hiện tại. Server chỉ hỗ trợ key Balance, số nguyên từ 0 đến 1000000, giúp phần nghiệp vụ gọn để tập trung vào bảo vệ RPC.

Pipeline xử lý:

```text
session tồn tại, còn hạn
    -> kiểm tra HMAC
    -> giải mã AES / bỏ padding
    -> kiểm tra loại gói, session, nonce trong header khớp payload
    -> nonce chưa xuất hiện trong phiên
    -> kiểm tra operation/key/value
    -> thêm nonce vào cache và thực thi
    -> phản hồi AES-CBC + HMAC
```

Handler giữ mutex của actor trong toàn bộ thao tác kiểm tra nonce, ghi nhớ và thực thi. Hai kết nối TCP gửi cùng một gói đồng thời chỉ có một gói được thực thi; gói còn lại nhận REPLAY. Nonce cache không được đánh dấu bởi gói HMAC sai.

Mọi phản hồi RPC của một phiên đã biết, kể cả từ chối REPLAY/INTEGRITY, đều được mã hóa và HMAC. Phản hồi có nonce riêng và request_nonce để gắn với request; Client xác minh HMAC, session, request_nonce và cache nonce phản hồi. Session chưa tồn tại/hết hạn trả lỗi giao thức vì chưa có khóa phiên hợp lệ để bảo vệ phản hồi.

## 5. Các tình huống minh họa

| Thao tác | Kết quả | Trạng thái server |
| --- | --- | --- |
| Bắt tay KDC | Ticket/challenge/proof hợp lệ, phiên được thiết lập | Chưa có RPC nghiệp vụ |
| Write Balance=500 | HMAC đúng, nonce mới | Balance=500, executed=1 |
| Replay nguyên gói Write | HMAC đúng, nonce cũ -> REPLAY | Balance=500, executed=1 |
| Sửa 1 bit ciphertext, giữ HMAC | INTEGRITY trước giải mã | Balance=500, executed=1 |
| Read/Write mới | IV/nonce mới, chấp nhận | executed tăng |

Client giữ một bản gói hợp lệ gần nhất. Replay gửi đúng bản gốc; tamper dùng bản sao và đổi một bit ciphertext, không tính lại HMAC. Vì vậy hai tình huống được quyết định bởi Resource Server thật, không được dựng kết quả giả ở lớp HTTP.

Tab packet hiển thị payload trước mã hóa do Client cung cấp riêng cho quan sát và envelope thực tế sau mã hóa. Resource Server chỉ nhận envelope, không nhận plaintext qua kênh RPC. Các khóa không xuất hiện trong state hoặc log.

## 6. Kiểm thử và log

`test_protocol.py` kiểm tra:

- AES round-trip với Unicode, PKCS7, IV mới, định dạng ciphertext và HMAC.
- Đổi header/IV/ciphertext/MAC bị chặn trước decrypt, sai master key/chiều thông điệp bị từ chối.
- KDC echo R_A, ticket có đúng danh tính/session/time; sai R_A, vé giả/hết hạn/sai server, sai R_B-1 không xác thực.
- Ticket dùng lại không xóa replay cache; request replay không làm chạy nghiệp vụ lần hai.
- Tamper không tiêu thụ nonce hoặc thay đổi Balance; phản hồi cũng được mã hóa/HMAC.
- Client từ chối phản hồi không khớp request và phản hồi lặp.
- Hai gói trùng song song trên TCP chỉ thực thi đúng một lần.
- Ba tiến trình có PID/cổng riêng, bắt tay và Read/Write qua socket, reset vô hiệu gói cũ.
- API không lộ khóa/token; điều khiển actor không có token bị từ chối; HTTP/static/đầu vào sai.

`sample_trace.log` sinh từ một lần chạy thật, gồm bắt tay, Write, replay, tamper và Read; có kiểm chứng Balance và bộ đếm không đổi sau khi từ chối. Chạy `python -m unittest -v` không cần mở server trước và tự thu dọn tiến trình.

## 7. Phạm vi và vòng đời

Ứng dụng cục bộ, danh tính cố định, KDC được tin cậy. HTTP controller và token điều khiển là mặt phẳng quản trị loopback; phần được bảo vệ bằng AES/HMAC trong bài là giao thức giữa các actor. Không triển khai TLS cho trình duyệt hoặc phân phối khóa dài hạn qua mạng.

Ticket/session có hạn 5 phút, cache nonce tồn tại trong RAM đến hết hạn. Server khởi động lại nhận K_B mới; phiên/ticket cũ không dùng lại. Tạo phiên mới xin ticket mới, không xóa Balance. Đặt lại đóng ba process và tạo mới cả khóa, process, Balance và cache. Log giữ tối đa các sự kiện gần nhất.

KDC tin cậy bị xâm phạm hoặc khóa phiên lộ vẫn nằm ngoài mô hình chống gói phát lại thông thường; thời hạn vé không thay thế quản lý khóa của hệ thống thực tế. Thiết kế là simulator có các primitive mã hóa thật để minh họa đề lab, không tuyên bố là một bộ triển khai xác thực sản xuất.
