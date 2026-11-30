# Báo cáo Đánh giá Thực nghiệm & Kiểm chứng Hệ thống URL Security

**Đề tài:** Machine Learning in URL Detection — Hệ thống *URL Security*  
**Trạng thái đồng bộ:** 100% số liệu khớp trực tiếp với mã nguồn thực tế và file [phd_benchmark_results.json](../tests/phd_benchmark_results.json) / [qa_results.json](../tests/qa_results.json).

---

## 1. Kiến trúc Thực tế (Không Allowlist Web Sạch + Brand-Impersonation Guard)
1. **Tầng 1 — Generic Unicode & Brand-Impersonation Guard ([homograph_guard.py](../homograph_guard.py))**:
   - **Không sử dụng danh sách tên miền an toàn (`VERIFIED_OFFICIAL_DOMAINS`)** — mọi URL sạch đều do Random Forest tự phân loại.
   - Kết hợp quy tắc Unicode tổng quát (`unicodedata` bắt Mixed-Script Hy Lạp/Cyrillic/IPA/Latin_Ext, Zero-Width, lỗi IDNA, `javascript:`/`data:`, Backslash `\`, Open-Redirect nhiều lớp, XSS/SQLi, `.zip/.mov`) với **Brand-Impersonation Guard** (`PROTECTED_BRANDS` — đối chiếu mục tiêu giả mạo thuần ASCII như `paypaI.com`, `m.rnicrosoft.com`, `g00gle.com`, `m0mo.vn` tương tự cơ chế Safe Browsing, kèm giữ nguyên chữ `'I'` hoa để tô đỏ trên giao diện).
2. **Tầng 2 — Random Forest Data-Centric Retrained ([retrain_web_model.py](../retrain_web_model.py)) + Ngưỡng `0.70` ([app.py](../app.py))**:
   - Giữ nguyên bộ 27 đặc trưng lexical và thuật toán `RandomForestClassifier(n_estimators=300)`, chỉ bổ sung mẫu đường dẫn sâu & dấu `/` cuối vào riêng tập Train (`70%`) để khắc phục triệt để bệnh *Shortcut Learning* của bộ PhiUSIIL (`100%` URL sạch gốc không có `/path`), đồng thời đặt ngưỡng `DEFAULT_THRESHOLD = 0.70` để giảm báo nhầm trang sạch.
3. **Tầng 3 — Lưu trữ `SHA-256` & Bảo mật Web ([security_store.py](../security_store.py))**:
   - SQLite WAL chống lock, khóa băm `SHA-256` chống đầu độc cache, che tham số nhạy cảm `?[...]` và token entropy cao, Rate Limiter LRU (`60 req/phút` cho `/api/check`, `180 req/phút` cho `/api/history`), tắt `/docs` & `/openapi.json`, đầy đủ CSP & `X-Frame-Options: DENY`.

---

## 2. Kết quả Benchmark Độc lập (Khớp 100% với `tests/phd_benchmark_results.json`)

- **Tập 10.000 URL Held-Out (PhiUSIIL — trích từ 35.306 URL Test chưa từng dùng để train)**:
  - **Mô hình ML sau Data-Centric Retrain (`th = 0.50`)**: `9.816 / 10.000` (`98,16%`, `FP = 15`, `FN = 169`, `F1 = 97,81%`).
  - **Pipeline Web đầy đủ (`th = 0.70` + Generic Guard)**: `9.752 / 10.000` (`97,52%`, **`FP = 7`** — giảm hơn một nửa báo nhầm, `FN = 241`, `F1 = 97,02%`).
- **Bộ 56 Kịch bản Đối kháng & Đường dẫn Sâu Thực tế (OOD Suite)**:
  - Nhờ *Data-Centric Retraining* kết hợp *Unicode & Brand-Impersonation Guard*, tỷ lệ xử lý đúng thực chiến đạt **`52 / 56 (92,9%)`** (so với `37 / 56 = 66,1%` nếu chỉ dùng ML đơn lẻ), độ trễ trung bình **`37,9 ms / request`** — trong khi vẫn **không sử dụng bất kỳ allowlist tên miền sạch nào**.
- **Giới hạn minh bạch học thuật (4/56 ca còn lại ở OOD Suite)**:
  - Các ca còn sót chủ yếu nằm ở một số đường dẫn sạch đặc thù nhiều dấu gạch chéo/độ dài sâu bị chấm trên ngưỡng `0.70` do không dùng allowlist cứng.
