# Lab 09 — Secure RPC & KDC Authentication Proxy

## 1. Thông tin chung

- **Thông tin trường**: Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông - Phân viện Thành phố Hồ Chí Minh.
- **Thông tin môn học phần**: INT1405 Hệ thống Phân tán

## 2. Thông tin sinh viên

| Họ và tên | Mã sinh viên | Lớp | Email trường |
|---|---|---|---|
| Nguyễn Văn Quyến | N23DCCN049 | D23CQCNPM01 | n23dccn049@student.ptithcm.edu.vn |

## 3. Đề bài và mục tiêu

**Bài thực hành thuộc Chương 9 — Bảo mật trong hệ thống phân tán — Khái niệm và thiết kế**  
*Security in Distributed Systems — Concepts & Design*

Mô phỏng ba tiến trình KDC, client và server. Thiết lập khóa phiên theo Needham–Schroeder, mã hóa RPC bằng AES-CBC, xác thực bằng HMAC-SHA256 và kiểm tra nonce.

**Vị trí đề bài** — Trang 45–46 của tệp PDF bài giảng (slide 39–40).

Backend Python; giao diện HTML/CSS và JavaScript thuần. AES dùng thư viện **cryptography**, không tự viết thuật toán mã hóa.

### Đối chiếu đề và rubric

| Yêu cầu slide | Phần thực hiện |
| --- | --- |
| 3 socket processes: KDC, Client App, Resource Server | `multiprocessing` chế độ spawn và ba TCP server; các bước bắt tay/RPC trao đổi qua TCP |
| Needham-Schroeder ticket granting - 35% | R_A, phản hồi KDC mã hóa cho Alice, Ticket_Bob mã hóa cho Bob, challenge R_B và proof R_B-1 |
| AES-CBC + HMAC channel - 30% | AES-256-CBC, IV ngẫu nhiên, PKCS7, HMAC-SHA256 Encrypt-then-MAC; cả yêu cầu và phản hồi RPC |
| Nonce replay mitigation - 25% | Nonce ngẫu nhiên 128 bit; cache theo phiên; kiểm tra rồi ghi nhớ và thực thi dưới cùng lock |
| Documentation / code structure - 10% | README, `design_report.md`, log thật `sample_trace.log`, phân tách crypto / giao thức / vòng đời / HTTP |

Vé còn có thời điểm cấp/hết hạn 5 phút. Mỗi vé được dùng để thiết lập một phiên, không dùng lại để xóa cache replay. Client cũng kiểm tra nonce của phản hồi và ràng buộc phản hồi với yêu cầu ban đầu.

## 4. Kiến trúc và nguyên lý hoạt động

### Cách bảo vệ gói tin

```text
Session key K_AB
  -> HKDF-SHA256, tách khóa AES và khóa MAC theo loại/chiều thông điệp
  -> Payload JSON -> PKCS7 -> AES-256-CBC với IV ngẫu nhiên 16 byte
  -> HMAC-SHA256(header + IV + ciphertext)

Server: xác định phiên -> kiểm tra HMAC -> giải mã -> kiểm tra nonce
        -> ghi nhớ nonce -> thực thi -> trả phản hồi AES/HMAC
```

Header được MAC bảo vệ bao gồm loại thông điệp, session ID và nonce. Nonce công khai giúp phát hiện gói lặp, không phải khóa mã hóa. Phản hồi chứa request_nonce để Client không nhận nhầm kết quả của yêu cầu khác, đồng thời có nonce riêng để phát hiện phản hồi lặp.

Các nhãn khóa khác nhau cho RPC_REQ/RPC_RESP và các bước bắt tay giúp không dùng gói từ một chiều/bước làm gói của chiều/bước khác. HMAC được so sánh bằng `hmac.compare_digest` trước khi gọi AES decrypt/unpad.

### API điều khiển

- `GET /api/state`: trạng thái công khai của ba actor, packet minh họa và log.
- `GET /api/log`: tải tối đa 250 sự kiện gần nhất.
- `POST /api/action`, JSON:

```json
{"action":"connect"}
{"action":"call","operation":"write","value":500}
{"action":"call","operation":"read"}
{"action":"replay"}
{"action":"tamper"}
{"action":"reset"}
```

Replay/tamper là các tình huống demo có chủ đích nên HTTP trả 200 kèm kết quả REPLAY/INTEGRITY của server. Thiếu phiên hoặc đầu vào không hợp lệ trả HTTP 400.

## 5. Cấu trúc mã nguồn

<details>
<summary>Xem cây thư mục của repository</summary>

```text
.
├── screenshots/
│   ├── 01-handshake.png
│   ├── 02-secure-rpc.png
│   ├── 03-replay.png
│   ├── 04-tamper.png
│   └── terminal-trace.png
├── static/
│   ├── app.js
│   └── style.css
├── .gitignore
├── crypto_utils.py
├── design_report.md
├── index.html
├── lab.py
├── protocol.py
├── README.md
├── requirements.txt
├── sample_trace.log
├── server.py
└── test_protocol.py
```

</details>

### Các file

| File | Tác dụng |
| --- | --- |
| `crypto_utils.py` | AES-CBC, PKCS7, HKDF, HMAC, đóng/mở envelope |
| `protocol.py` | KDC, ResourceServer, ClientApp, TCP và xử lý bắt tay/nonce/RPC |
| `lab.py` | Tạo/dừng ba tiến trình, điều khiển demo, thu log |
| `server.py` | Phục vụ trang web và HTTP API |
| `test_protocol.py` | Kiểm thử crypto, vé, bắt tay, replay/tamper, tiến trình/TCP thật và HTTP |
| `index.html`, `static/` | Giao diện demo hai cột |
| `requirements.txt` | Thư viện cryptography, phiên bản đã chạy thử |
| `design_report.md` | Báo cáo thiết kế, cấu trúc gói và phạm vi |
| `sample_trace.log` | Trace từ một lượt chạy thực tế có kiểm chứng |

## 6. Cài đặt và chạy chương trình

Dùng Python 3.10 trở lên và trình duyệt hiện đại. Sau khi clone hoặc giải nén repository, mở terminal tại thư mục gốc chứa `README.md` và `server.py`. Cài các thư viện trong [requirements.txt](requirements.txt) trước lần chạy đầu tiên.

```powershell
python -m pip install -r requirements.txt
python server.py
```

Mở **http://127.0.0.1:8009**. Dừng bằng `Ctrl+C`; chương trình tự đóng ba tiến trình con. Nếu cần đổi cổng HTTP:

```powershell
python server.py --port 8019
```

Lệnh khởi động **3 tiến trình giao thức riêng**: KDC, Client App (Alice), Resource Server (Bob), mỗi tiến trình có TCP socket thật trên loopback. Chương trình chính phục vụ web và điều khiển demo. PID/cổng của ba actor hiển thị trong giao diện.

## 7. Kịch bản kiểm thử và kết quả

### Demo nhanh

1. **Bắt tay KDC:** KDC tạo K_AB và Ticket_Bob, Client kiểm tra R_A, Server gửi R_B, Client đáp R_B-1. Giao diện báo đã xác thực Alice ↔ Bob.
2. Giữ giá trị 500, bấm **Gửi Write**. Server nhận ciphertext + HMAC, kiểm tra MAC, giải mã, chấp nhận nonce mới rồi ghi `Balance=500`. Bộ đếm **RPC đã thực thi** tăng lên 1.
3. Bấm **Phát lại gói cũ**. Client gửi lại đúng nonce, IV, ciphertext và HMAC cũ. HMAC vẫn đúng, nhưng server từ chối **REPLAY**. Balance và số RPC đã thực thi không đổi; bộ đếm chặn replay tăng.
4. Bấm **Sửa ciphertext**. Client đổi 1 bit của ciphertext, giữ HMAC cũ. Server từ chối **INTEGRITY** trước khi giải mã; dữ liệu và số lần thực thi không đổi.
5. Bấm **Gửi Read** hoặc ghi một giá trị mới. RPC hợp lệ có nonce/IV mới và tiếp tục được chấp nhận.

Nút phát lại/sửa gói chỉ bật sau khi đã gửi một RPC hợp lệ. Nó dùng gói hợp lệ gần nhất; hai thử nghiệm không thay thế bản gốc được lưu trong Client.

Tab **Gói RPC** hiển thị payload client chuẩn bị và envelope thực tế gửi trên TCP. Có thể thấy nonce, IV, ciphertext và HMAC; khóa bí mật không được đưa vào API state, gói RPC hoặc log. Payload trước mã hóa được Client cung cấp riêng cho giao diện quan sát, không được gửi dưới dạng plaintext đến Resource Server.

**Tạo phiên mới** cấp K_AB mới, xóa gói client đã bắt để bắt đầu demo phiên khác; giữ Balance hiện tại. **Đặt lại** tạo lại ba tiến trình, K_A/K_B mới, xóa toàn bộ phiên và đưa Balance về 0. Log giữ các sự kiện gần nhất để có thể xem lại.

### Kiểm thử

Không cần mở server trước. Từ thư mục gốc của repo:

```powershell
python -m unittest -v
```

Kiểm tra AES round-trip, IV ngẫu nhiên, MAC ràng buộc header/IV/ciphertext, từ chối trước giải mã, sai khóa/chiều, vé giả/hết hạn/sai server, sai R_A/R_B, replay yêu cầu và phản hồi, hai gói trùng đến đồng thời, ba tiến trình/socket riêng, reset, HTTP API và đầu vào sai.

Đã chạy đạt **25/25 test** với cryptography 50.0.1. Chrome đã kiểm tra bắt tay, Write/Read, replay nguyên gói, sửa ciphertext giữ HMAC, nonce/IV mới, tạo phiên mới, reset tiến trình, packet/guide và bộ lọc log; không có lỗi JavaScript hoặc server. Bố cục vừa 1280x720, 1366x768 và 1024x768, không phải cuộn dọc toàn trang. Ở 390 px giao diện một cột và không tràn ngang.

## 8. Minh chứng thực thi

[Nhật ký thực thi](sample_trace.log) · [Báo cáo thiết kế](design_report.md)

### Hình ảnh minh chứng

**Hình 1. Thiết lập phiên qua KDC**

![Thiết lập phiên qua KDC](screenshots/01-handshake.png)

Client nhận vé dành cho server và hoàn tất bước xác thực bằng nonce trước khi gửi RPC.

**Hình 2. Gói RPC sau khi mã hóa**

![Gói RPC sau khi mã hóa](screenshots/02-secure-rpc.png)

Lệnh ghi Balance bằng 500 thành công. Gói yêu cầu hiển thị nonce, IV, bản mã và HMAC để đối chiếu với dữ liệu đầu vào.

**Hình 3. Từ chối gói phát lại**

![Từ chối gói phát lại](screenshots/03-replay.png)

Server nhận ra nonce đã dùng và từ chối thực thi lần thứ hai. Balance vẫn bằng 500.

**Hình 4. Phát hiện bản mã bị thay đổi**

![Phát hiện bản mã bị thay đổi](screenshots/04-tamper.png)

Khi một bit của bản mã thay đổi, HMAC không còn hợp lệ. Server từ chối gói tin và giữ nguyên giá trị đã ghi.

### Nhật ký trên terminal

Ảnh chụp từ một lần chạy riêng trên cổng cục bộ. Dùng cổng mặc định ở mục 6 để thử lại cùng kịch bản.

**Hình 5. Xác thực RPC và kiểm tra tính toàn vẹn**

![Xác thực RPC và kiểm tra tính toàn vẹn](screenshots/terminal-trace.png)

Sau khi thiết lập phiên, server nhận lệnh ghi Balance bằng 500. REJECT REPLAY và REJECT INTEGRITY cho thấy hai gói không hợp lệ đều bị chặn và giá trị vẫn là 500.

## 9. Nhận xét và kết luận

Server xử lý lần ghi hợp lệ một lần. Gói phát lại và gói bị sửa đều bị từ chối, giá trị Balance vẫn là 500.

### Phạm vi và giả định

Đây là lab cục bộ với danh tính cố định Alice/Bob và KDC tin cậy. K_A chỉ được cấp cho Client/KDC; K_B chỉ được cấp cho Server/KDC. Các khóa dài hạn được sinh mới khi khởi động/đặt lại và cấp bằng IPC lúc tạo tiến trình. K_AB đi qua mạng trong các envelope mã hóa.

Trang HTTP và socket điều khiển cục bộ là mặt phẳng quản trị demo, không phải kênh RPC bảo vệ giữa Alice/Bob. Các lệnh STATE/CONNECT/CALL/SHUTDOWN cần control token ngẫu nhiên riêng; token không trả về frontend. HTTP controller là người điều khiển tin cậy trên loopback. Không triển khai TLS, Kerberos đầy đủ, tài khoản/mật khẩu hay phân phối K_A/K_B qua mạng.

Vé được giới hạn 5 phút; cache nonce giữ đến khi phiên hết hạn. Dữ liệu và cache chỉ trong RAM. Server khởi động lại có K_B mới, không nhận vé/phiên cũ. Mỗi lần thiết lập kết nối xin một vé mới từ KDC. Các bổ sung thời hạn vé và dùng vé một lần thu hẹp replay của vé cũ; không gọi đây là bản triển khai sản xuất của Needham-Schroeder/Kerberos.

### Tài liệu thư viện

- [AES-CBC và Encrypt-then-MAC trong cryptography](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/).
- [HKDF cho dẫn xuất khóa](https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/#hkdf).
- [HMAC và xác minh toàn vẹn](https://cryptography.io/en/latest/hazmat/primitives/mac/hmac/).
