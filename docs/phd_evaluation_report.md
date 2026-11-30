# Báo cáo Đánh giá Thực nghiệm & Kiểm chứng Hệ thống URL Security

**Đề tài:** Machine Learning in URL Detection — Hệ thống *URL Security*  
**Trạng thái đồng bộ:** 100% số liệu khớp trực tiếp với mã nguồn thực tế và file [phd_benchmark_results.json](../tests/phd_benchmark_results.json) / [qa_results.json](../tests/qa_results.json).

---

## 1. Kiến trúc Thực tế (Không Hardcode Domain / Thương hiệu)
1. **Tầng 1 — Generic Unicode & Security Guard ([homograph_guard.py](../homograph_guard.py))**:
   - Không sử dụng danh sách thương hiệu (`PROTECTED_BRANDS`) hay danh sách tên miền an toàn (`VERIFIED_OFFICIAL_DOMAINS`).
   - Nhận diện hoàn toàn bằng quy tắc tổng quát: giải mã IDNA 2 chiều (`Unicode ↔ Punycode`), đọc bảng mã `unicodedata` bắt **Mixed-Script** (`LATIN` trộn `GREEK`, `CYRILLIC`, `IPA_SPOOF`, `LATIN_EXT` trên TLD thương mại), ký tự tàng hình `Zero-Width`, giao thức nguy hiểm (`javascript:`, `data:`, `java\tscript:`), Backslash `\`, Open-Redirect nhiều lớp, XSS/SQLi và đuôi `.zip/.mov`.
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
  - Nhờ *Data-Centric Retraining* kết hợp *Generic Unicode Guard*, toàn bộ nhóm URL sạch có đường dẫn sâu thực tế (`vnexpress.net`, `github.com`, `kaggle.com`, `colab`, `canva`, `cloudflare.com/`) chuyển từ báo nhầm sang `LEGITIMATE`, đưa tỷ lệ xử lý đúng thực chiến từ `66,1%` (`37/56`) lên **`82,1%` (`46/56`)** với độ trễ trung bình **`49,2 ms / request`** — trong khi vẫn **không hardcode bất kỳ domain hay thương hiệu nào**.
- **Giới hạn minh bạch học thuật (10/56 ca còn lại ở OOD Suite)**:
  - Khi không hardcode danh sách thương hiệu, các ca **ASCII visual spoofing** ngắn có HTTPS (`paypaI.com`, `rnicrosoft.com`, `g00gle.com`, `vvhatsapp.com`, `cloudflaure.com`, `googel.com`) không có dấu hiệu trộn bảng mã Unicode nên vẫn lọt qua lớp kiểm tra tĩnh chuỗi URL. Đây là đánh đổi trung thực giữa việc giữ hệ thống tổng quát 100% so với việc duy trì danh sách thương hiệu bảo vệ.
