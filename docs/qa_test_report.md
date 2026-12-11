# Báo cáo Kiểm thử Toàn diện QA & Bảo mật — URL Security

**Dự án:** Machine Learning in URL Detection  
**Kiến trúc đang chạy:** Hybrid Guard (`homograph_guard.py`: Generic Unicode/IDNA UTS #39 + đối chiếu 41 thương hiệu `PROTECTED_BRANDS` chống ASCII-spoof, không dùng allowlist domain) + Collision-Free SHA-256 SQLite WAL (`security_store.py`) + `Random Forest` (Data-Centric Retrained, ngưỡng `0.70`)  
**Tổng kết kiểm thử:** **50 / 50 Automated Cases PASS (100%)** (`42/42` URL, IDN, ASCII Brand-Impersonation & Red-Team Cases + `8/8` Security, Anti-Cache-Poisoning & CSP Header Cases)

---

## 1. Kiểm thử Bảo mật, Chống Đầu độc Cache & HTTP Headers (8/8 PASS)

| ID | Kịch bản kiểm thử bảo mật | Kỳ vọng | Kết quả thực tế | Trạng thái |
|---|---|---|---|---|
| `TC-S01` | Dò tài liệu API tự động (`/docs`, `/openapi.json`) | Tắt hoàn toàn (`HTTP 404`) | `/docs=404`, `/openapi.json=404` | **PASS** |
| `TC-S02` | Soi HTML & JSON phản hồi tìm từ khóa lộ mô hình (`random forest`, `27 features`, `layer`, `threshold`, `phiusiil`, `sklearn`, `predict_proba`) | Không lộ bất kỳ từ khóa nào (`[]`) | `Leaked=[]` | **PASS** |
| `TC-S03` | **Luồng VirusTotal**: Quét mới `cloudflαre.com` → Lưu `SHA-256` → Dán mã `SHA-256` tra cứu ngược → Bấm `Phân tích lại` | Lưu mới (`from_cache=False`), tra bằng hash trả đúng bản ghi (`from_cache=True`) | Khớp mã băm `SHA-256` | **PASS** |
| `TC-S04` | Ẩn dữ liệu nhạy cảm trong Lịch sử với `?token=SECRET_XYZ_999` và đường dẫn chứa token entropy cao | Tự động che thành `[...]` và `?[...]`, không lưu lộ token trong SQLite | Đã ẩn sạch token | **PASS** |
| `TC-S05` | Tra cứu mã `SHA-256` chưa tồn tại & gửi chuỗi rỗng | Trả `404` (chưa có bản ghi) và `400` (lỗi nhập liệu chung) | `UnknownHash=404`, `Blank=400` | **PASS** |
| `TC-S06` | Giới hạn tốc độ quét tự động (`60 req/phút` LRU chống tràn RAM) tách riêng khỏi `/api/history` | Chặn `HTTP 429` ở req thứ 61 trên `/api/check` nhưng `/api/history` vẫn trả `200` | `Req 61=429`, `History=200` | **PASS** |
| `TC-S07` | **Chống đầu độc Cache `SHA-256`** | Sau khi quét `goo\u200bgle.com`, `@`, `\`, tra lại `google.com` từ cache vẫn `LEGITIMATE` | `4/4` mã băm độc lập, `google_cached=LEGITIMATE` | **PASS** |
| `TC-S08` | Kiểm tra đầy đủ **HTTP Security Headers** | Có `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` | Đủ 4 nhóm header chuẩn bảo mật | **PASS** |

---

## 2. Tổng hợp 42 Test Cases URL, IDN, Brand-Impersonation & Red-Team (42/42 PASS)

- **Nhóm 1 — URL Hợp lệ (`7/7 PASS`)**: `https://www.google.com`, `https://www.cloudflare.com`, `https://www.vietcombank.com.vn`, `https://www.uni-mainz.de`, `HTTPS://WWW.GITHUB.COM`, `https://www.wikipedia.org#top`, `https://www.voicefmradio.co.uk`.
- **Nhóm 2 — Phishing Cổ điển & Lexical (`12/12 PASS`)**: Bắt trọn IPv4/IPv6, cổng `:8080`, `@`, `//`, mã hóa `%xx`, `pages.dev`, `github.io`, `www.seedjfly.top`, root phishing ngắn có HTTPS.
- **Nhóm 3 — Unicode / IPA / Zero-Width & ASCII Brand-Impersonation (`13/13 PASS`)**: Bắt cả trộn bảng mã (`cloudflαre.com`, `gοοgle.com`, `xn--ggle-0nda.com`, `goo\u200bgle.com`, `vietcοmbank.com.vn`, `exɑmple.org`, `amạzon.com`) lẫn giả mạo ASCII (`paypaI.com`, `m.paypaI.com`, `m.rnicrosoft.com`, `g00gle.com`, `m0mo.vn`).
- **Nhóm 4 — Giao thức Độc hại, Injection & Malformed (`10/10 PASS`)**: Chặn `javascript:`, `data:text/html`, `java\tscript:alert(1)`, Open-Redirect mã hóa 2 lớp (`%253A%252F%252F`), Backslash `\`, XSS/SQLi, port `:99999`, IPv6 lỗi cú pháp và URL `4.000` ký tự.

---

## 3. Cách Chạy Lại Bộ Kiểm Thử

- Script kiểm thử tự động: [run_qa_suite.py](../tests/run_qa_suite.py)
- Kết quả JSON chi tiết: [qa_results.json](../tests/qa_results.json)
- Lệnh thực thi:
  ```powershell
  cd C:\Users\Khanh\.gemini\antigravity\scratch\phishing_url_demo
  .\.venv\Scripts\python.exe tests\run_qa_suite.py
  .\.venv\Scripts\python.exe tests\check_live_demo.py
  ```
