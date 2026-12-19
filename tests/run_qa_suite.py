"""Full QA, Red-Team, Generic Unicode Guard & SHA-256 Persistence Test Suite (No Hardcode / No Retrain)."""

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from fastapi.testclient import TestClient
import app as app_module

TEST_DB = ROOT_DIR / "tests" / "_qa_temp_cache.db"
for p in (TEST_DB, Path(str(TEST_DB) + "-wal"), Path(str(TEST_DB) + "-shm")):
    if p.exists():
        p.unlink()
app_module.history_store = app_module.ScanHistoryStore(TEST_DB)

client = TestClient(app_module.app)


URL_TEST_CASES = [
    # --- Nhóm 1: URL hợp lệ chuẩn & biến thể nhập liệu thực tế ---
    ("TC-L01", "Legitimate", "Root HTTPS chuẩn (Google)", "https://www.google.com", {"LEGITIMATE"}),
    ("TC-L02", "Legitimate", "Cloudflare chính chủ HTTPS", "https://www.cloudflare.com", {"LEGITIMATE"}),
    ("TC-L03", "Legitimate", "Ngân hàng VN HTTPS root", "https://www.vietcombank.com.vn", {"LEGITIMATE"}),
    ("TC-L04", "Legitimate", "Domain đại học có dấu gạch ngang", "https://www.uni-mainz.de", {"LEGITIMATE"}),
    ("TC-L05", "Legitimate-Edge", "Chữ in hoa toàn bộ trên root domain", "HTTPS://WWW.GITHUB.COM", {"LEGITIMATE"}),
    ("TC-L06", "Legitimate-Edge", "URL hợp lệ có anchor #fragment", "https://www.wikipedia.org#top", {"LEGITIMATE"}),
    ("TC-L07", "Legitimate-Edge", "Domain .co.uk hợp lệ", "https://www.voicefmradio.co.uk", {"LEGITIMATE"}),

    # --- Nhóm 2: Phishing cổ điển & kỹ thuật che giấu lexical ---
    ("TC-P01", "Phishing-Lexical", "IPv4 trực tiếp + login/verify", "http://192.168.1.1/secure-login/verify-account.php?id=9981", {"PHISHING"}),
    ("TC-P02", "Phishing-Lexical", "Public IPv4 + PHP script", "http://91.239.125.28/postchs/sms.php", {"PHISHING"}),
    ("TC-P03", "Phishing-Lexical", "Kỹ thuật đánh lừa dấu @ trong URL", "https://www.google.com@evil-login-stealer.xyz/auth", {"PHISHING"}),
    ("TC-P04", "Phishing-Lexical", "Nhồi nhét nhiều subdomain giả mạo", "http://paypal.com.secure.account-update.verify-now.top/signin", {"PHISHING"}),
    ("TC-P05", "Phishing-Lexical", "Double-slash // trong path", "https://cdn-redirect.example.net//https://fake-bank-login.tk/login", {"PHISHING"}),
    ("TC-P06", "Phishing-Lexical", "Mã hóa phần trăm (%xx) che giấu từ khóa", "http://secure-update.xyz/%6c%6f%67%69%6e/%76%65%72%69%66%79?user=admin%40bank.com", {"PHISHING"}),
    ("TC-P07", "Phishing-Lexical", "Subdomain ngẫu nhiên + token entropy cao", "https://b4e921f0.sso-mailsrvr-4344e5teed.pages.dev/auth?session=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c", {"PHISHING"}),
    ("TC-P08", "Phishing-Edge", "Root domain phishing ngắn có HTTPS", "https://secure-vietcombank-login.com", {"PHISHING"}),
    ("TC-P09", "Phishing-Lexical", "IPv6 trực tiếp kèm trang verify", "http://[2001:db8:85a3::8a2e:370:7334]/bank/verify.php", {"PHISHING"}),
    ("TC-P10", "Phishing-Lexical", "Cổng lạ :8080 kèm từ khóa đăng nhập", "http://login-apple-id.servehttp.com:8080/signin", {"PHISHING"}),
    ("TC-P11", "Phishing-Lexical", "Payload Base64 ẩn sau dấu #fragment dài", "https://xwebhostapp.github.io/freehost//#eyJ2ZXJpZnkiOiJwaGlzaGluZyIsInRva2VuIjoiMTIzNDU2Nzg5MCJ9", {"PHISHING"}),
    ("TC-P12", "Phishing-Schemeless", "Domain lạ gõ tắt không có scheme (www.seedjfly.top)", "www.seedjfly.top", {"PHISHING"}),

    # --- Nhóm 3: Generic Unicode / Mixed-Script / IPA / Zero-Width (Không hardcode thương hiệu) ---
    ("TC-H01", "Homograph-Mixed", "Trộn chữ α Hy Lạp với Latin (cloudflαre.com)", "https://www.cloudfl\u03b1re.com/", {"PHISHING"}),
    ("TC-H02", "Homograph-Mixed", "Trộn chữ Hy Lạp Omicron 'ο' với Latin (gοοgle.com)", "https://www.g\u03bf\u03bfgle.com/login", {"PHISHING"}),
    ("TC-H03", "Homograph-Punycode", "Punycode trộn chữ Hy Lạp xn--ggle-0nda.com", "https://www.xn--ggle-0nda.com/login", {"PHISHING"}),
    ("TC-H04", "Homograph-ZeroWidth", "Chèn ký tự tàng hình Zero-Width U+200B", "https://www.goo\u200bgle.com", {"PHISHING"}),
    ("TC-H05", "Homograph-Mixed", "Trộn Latin + Hy Lạp trên tên miền .com.vn", "https://vietc\u03bfmbank.com.vn/dang-nhap", {"PHISHING"}),
    ("TC-H06", "Homograph-Mixed", "Subdomain Punycode + domain lạ", "https://xn--pple-43d.evil-host.org/verify", {"PHISHING"}),
    ("TC-H07", "Homograph-IPA", "Ký tự phiên âm IPA ɑ (U+0251) trộn Latin (exɑmple.org)", "https://www.ex\u0251mple.org/login", {"PHISHING"}),
    ("TC-H08", "Homograph-LatinExt", "Ký tự Latin mở rộng có dấu (amạzon.com) trên .com", "https://www.am\u1ea1zon.com", {"PHISHING"}),
    ("TC-H09", "ASCII-BrandSpoof", "Chữ 'I' hoa giả 'l' thường (paypaI.com)", "https://www.paypaI.com", {"PHISHING"}),
    ("TC-H10", "ASCII-BrandSpoof", "Subdomain m. + chữ 'I' hoa (m.paypaI.com)", "https://m.paypaI.com/signin", {"PHISHING"}),
    ("TC-H11", "ASCII-BrandSpoof", "Subdomain m. + ghép rn giả m (m.rnicrosoft.com)", "https://m.rnicrosoft.com/auth", {"PHISHING"}),
    ("TC-H12", "ASCII-BrandSpoof", "Số 0 giả chữ o (g00gle.com)", "https://www.g00gle.com", {"PHISHING"}),
    ("TC-H13", "ASCII-Typosquat", "Typosquat ví điện tử 4 ký tự VN (m0mo.vn)", "https://m0mo.vn", {"PHISHING"}),

    # --- Nhóm 4: Giao thức nguy hiểm, Red-Team Bypasses, XSS/SQLi & Malformed ---
    ("TC-M01", "Dangerous-Scheme", "JavaScript URI (XSS/Phishing vector)", "javascript:alert(document.cookie)", {"PHISHING"}),
    ("TC-M02", "Dangerous-Scheme", "Data URI HTML giả mạo form đăng nhập", "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", {"PHISHING"}),
    ("TC-M03", "Injection", "Payload Reflected XSS trong path & query", "https://example.com/<script>alert(1)</script>?q=\"><img src=x onerror=alert(1)>", {"PHISHING"}),
    ("TC-M04", "Injection", "Payload SQL Injection trong tham số URL", "https://example.com/login?user=admin' OR '1'='1'--", {"PHISHING"}),
    ("TC-M05", "Malformed", "Port vượt giới hạn hợp lệ (:99999)", "http://example.com:99999/test", {"PHISHING"}),
    ("TC-M06", "Malformed", "IPv6 thiếu dấu đóng ngoặc vuông", "http://[2001:db8::1/login", {"PHISHING"}),
    ("TC-M07", "Boundary", "URL siêu dài 4000 ký tự", "https://evil.example.com/" + ("a" * 3970), {"PHISHING"}),
    ("TC-M08", "RedTeam-SchemeTab", "Chèn ký tự tab ẩn trong java\\tscript:alert(1)", "java\tscript:alert(1)", {"PHISHING"}),
    ("TC-M09", "RedTeam-DoubleEncode", "Open-Redirect mã hóa 2 lớp %253A%252F%252F", "https://www.google.com/accounts?continueUrl=https%253A%252F%252Fevil.xyz", {"PHISHING"}),
    ("TC-M10", "RedTeam-Backslash", "Đánh lừa bộ parse bằng dấu gạch chéo ngược \\", "https://www.google.com\\evil-stealer.xyz/login", {"PHISHING"}),
]


def run_all():
    report = {"url_cases": [], "security_cases": []}

    for tc_id, category, desc, url, expected_set in URL_TEST_CASES:
        app_module.check_limiter._hits.clear()
        res = client.post("/api/check", json={"url": url, "reanalyze": True})
        ok = res.status_code == 200
        body = res.json() if ok else {"error": res.text}
        verdict = body.get("verdict", f"HTTP_{res.status_code}")

        _, _, dbg = app_module._evaluate_and_store(url, reanalyze=False) if ok else ({}, False, {})
        passed = ok and (verdict in expected_set) and len(body.get("reasons", [])) >= 1

        report["url_cases"].append({
            "id": tc_id,
            "category": category,
            "description": desc,
            "url_preview": url if len(url) <= 95 else url[:92] + "...",
            "expected": sorted(expected_set),
            "actual_verdict": verdict,
            "reasons": body.get("reasons", []),
            "sha256": body.get("sha256"),
            "internal_ml_prob": round(float(dbg.get("ml_prob", 0.0)), 4) if ok else None,
            "internal_homograph": dbg.get("homograph_risk") if ok else None,
            "passed": passed,
        })

    # --- Security, Anti-Poisoning, Anti-Leakage & VirusTotal Persistence Checks ---

    s_docs = client.get("/docs").status_code
    s_openapi = client.get("/openapi.json").status_code
    report["security_cases"].append({
        "id": "TC-S01",
        "name": "Tắt hoàn toàn /docs & /openapi.json chống dò API",
        "passed": (s_docs, s_openapi) == (404, 404),
        "detail": f"/docs={s_docs}, /openapi.json={s_openapi}",
    })

    html_res = client.get("/")
    html_text = html_res.text.lower()
    sample_resp = json.dumps(client.post("/api/check", json={"url": "https://www.cloudfl\u03b1re.com/"}).json(), ensure_ascii=False).lower()
    banned_ml_words = ["random forest", "27 features", "layer 1", "layer 2", "3 layer", "threshold", "phiusiil", "sklearn", "predict_proba"]
    leaked_words = [w for w in banned_ml_words if w in html_text or w in sample_resp]
    report["security_cases"].append({
        "id": "TC-S02",
        "name": "Không rò rỉ kiến trúc ML (Random Forest, 27 features, Layer, Threshold...) trong HTML & JSON",
        "passed": len(leaked_words) == 0,
        "detail": f"Leaked={leaked_words}",
    })

    app_module.check_limiter._hits.clear()
    r_first = client.post("/api/check", json={"url": "https://www.cloudfl\u03b1re.com/", "reanalyze": True}).json()
    saved_hash = r_first["sha256"]
    r_by_hash = client.post("/api/check", json={"url": saved_hash}).json()
    r_reanalyze = client.post("/api/check", json={"url": "https://www.cloudfl\u03b1re.com/", "reanalyze": True}).json()
    vt_ok = (
        r_first["from_cache"] is False
        and r_by_hash["from_cache"] is True
        and r_by_hash["sha256"] == saved_hash
        and r_by_hash["verdict"] == "PHISHING"
        and r_reanalyze["from_cache"] is False
    )
    report["security_cases"].append({
        "id": "TC-S03",
        "name": "Cơ chế VirusTotal: Quét mới -> Lưu SHA-256 -> Dán mã SHA-256 tra cứu lại -> Phân tích lại",
        "passed": vt_ok,
        "detail": f"hash={saved_hash[:16]}..., by_hash_cache={r_by_hash['from_cache']}",
    })

    secret_url = "https://portal.example.org/reset/a9B8c7D6e5F4g3H2j1K0m9N8p7Q6?token=SECRET_XYZ_999&user=admin"
    client.post("/api/check", json={"url": secret_url, "reanalyze": True})
    hist_resp = client.get("/api/history").json()
    hist_str = json.dumps(hist_resp)
    privacy_ok = (
        len(hist_resp.get("items", [])) > 0
        and "SECRET_XYZ_999" not in hist_str
        and "a9B8c7D6e5F4g3H2j1K0m9N8p7Q6" not in hist_str
    )
    report["security_cases"].append({
        "id": "TC-S04",
        "name": "Lịch sử lưu trữ ẩn tham số nhạy cảm (?token=...) và token đường dẫn entropy cao thành [...]",
        "passed": privacy_ok,
        "detail": f"History count={len(hist_resp.get('items', []))}",
    })

    r_unknown_hash = client.post("/api/check", json={"url": "a" * 64})
    r_blank = client.post("/api/check", json={"url": "    "})
    err_ok = r_unknown_hash.status_code == 404 and r_blank.status_code == 400
    report["security_cases"].append({
        "id": "TC-S05",
        "name": "Xử lý mã SHA-256 chưa tồn tại (404) và đầu vào lỗi (400)",
        "passed": err_ok,
        "detail": f"UnknownHash={r_unknown_hash.status_code}, Blank={r_blank.status_code}",
    })

    app_module.check_limiter._hits.clear()
    app_module.history_limiter._hits.clear()
    statuses = [client.post("/api/check", json={"url": "https://www.google.com"}).status_code for _ in range(62)]
    hist_status_during_limit = client.get("/api/history").status_code
    rate_ok = statuses[:60] == [200] * 60 and statuses[60] == 429 and hist_status_during_limit == 200
    report["security_cases"].append({
        "id": "TC-S06",
        "name": "Chặn quét tự động (60 req/phút) tách biệt khỏi /api/history, không lộ con số quota",
        "passed": rate_ok,
        "detail": f"Req 61={statuses[60]}, HistoryWhenCheckLimited={hist_status_during_limit}",
    })

    app_module.check_limiter._hits.clear()
    r_clean_1 = client.post("/api/check", json={"url": "https://www.google.com", "reanalyze": True}).json()
    r_zw = client.post("/api/check", json={"url": "https://www.goo\u200bgle.com", "reanalyze": True}).json()
    r_at = client.post("/api/check", json={"url": "https://www.google.com@evil.xyz", "reanalyze": True}).json()
    r_bs = client.post("/api/check", json={"url": "https://www.google.com\\evil.xyz", "reanalyze": True}).json()
    r_clean_cached = client.post("/api/check", json={"url": "https://www.google.com", "reanalyze": False}).json()

    anti_poison_ok = (
        r_clean_1["verdict"] == "LEGITIMATE"
        and r_zw["verdict"] == "PHISHING"
        and r_at["verdict"] == "PHISHING"
        and r_clean_cached["verdict"] == "LEGITIMATE"
        and len({r_clean_1["sha256"], r_zw["sha256"], r_at["sha256"], r_bs["sha256"]}) == 4
    )
    report["security_cases"].append({
        "id": "TC-S07",
        "name": "Chống đầu độc bộ nhớ đệm SHA-256 (Zero-Width / @ / \\ tách biệt hash)",
        "passed": anti_poison_ok,
        "detail": f"google_cached={r_clean_cached['verdict']}, unique_hashes={len({r_clean_1['sha256'], r_zw['sha256'], r_at['sha256'], r_bs['sha256']})}/4",
    })

    hdrs = html_res.headers
    sec_headers_ok = (
        hdrs.get("x-content-type-options") == "nosniff"
        and hdrs.get("x-frame-options") == "DENY"
        and hdrs.get("referrer-policy") == "no-referrer"
        and "default-src 'self'" in hdrs.get("content-security-policy", "")
    )
    report["security_cases"].append({
        "id": "TC-S08",
        "name": "Đầy đủ HTTP Security Headers (CSP, X-Frame-Options: DENY, X-Content-Type-Options: nosniff)",
        "passed": sec_headers_ok,
        "detail": f"XFO={hdrs.get('x-frame-options')}, XCTO={hdrs.get('x-content-type-options')}",
    })

    # TC-S09: CORS preflight for browser extensions (chrome-extension://, moz-extension://, edge://)
    ext_origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
    cors_preflight = client.options(
        "/api/check",
        headers={
            "Origin": ext_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type",
        },
    )
    cors_moz = client.options(
        "/api/check",
        headers={"Origin": "moz-extension://12345678-1234-1234-1234-1234567890ab", "Access-Control-Request-Method": "POST"},
    )
    cors_edge = client.options(
        "/api/check",
        headers={"Origin": "edge://extensions", "Access-Control-Request-Method": "POST"},
    )
    cors_evil = client.options(
        "/api/check",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    cors_ok = (
        cors_preflight.status_code == 200
        and cors_preflight.headers.get("access-control-allow-origin") == ext_origin
        and "POST" in cors_preflight.headers.get("access-control-allow-methods", "")
        and cors_moz.status_code == 200
        and cors_moz.headers.get("access-control-allow-origin") == "moz-extension://12345678-1234-1234-1234-1234567890ab"
        and cors_edge.status_code == 200
        and cors_edge.headers.get("access-control-allow-origin") == "edge://extensions"
        and "access-control-allow-origin" not in cors_evil.headers
    )
    report["security_cases"].append({
        "id": "TC-S09",
        "name": "Hỗ trợ CORS preflight cho Extension (chrome-extension://, moz-extension://, edge://) và chặn origin lạ",
        "passed": cors_ok,
        "detail": f"chrome={cors_preflight.status_code}, evil_acao={cors_evil.headers.get('access-control-allow-origin')}",
    })

    # TC-S10: threat_enrichment SSRF guard, multi-part public suffix eTLD+1, RDAP on invalid TLS, short negative TTL
    import socket
    import threat_enrichment as te

    etld_vn = te._extract_etld_plus_1_for_rdap("www.vietcombank.com.vn", "com.vn")
    etld_uk = te._extract_etld_plus_1_for_rdap("www.voicefmradio.co.uk", "co.uk")
    etld_org_vn = te._extract_etld_plus_1_for_rdap("portal.example.org.vn", "org.vn")

    orig_getaddrinfo = socket.getaddrinfo
    orig_probe = te.probe_tls_certificate
    orig_rdap = te.fetch_rdap_domain_age_days
    orig_disable = te.os.environ.get("DISABLE_NETWORK_ENRICHMENT")
    try:
        if "DISABLE_NETWORK_ENRICHMENT" in te.os.environ:
            del te.os.environ["DISABLE_NETWORK_ENRICHMENT"]

        def _fake_private_addrinfo(host, port, *args, **kwargs):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]

        socket.getaddrinfo = _fake_private_addrinfo
        ssrf_blocked = te.probe_tls_certificate("internal.local") == (False, None)
        socket.getaddrinfo = orig_getaddrinfo

        te._context_cache.clear()
        te.probe_tls_certificate = lambda host, timeout=4.0: (False, None)
        te.fetch_rdap_domain_age_days = lambda etld, timeout=4.0: 5
        ctx_new_no_tls = te.inspect_domain_context("fresh-phish-no-tls.example", "example")

        te._context_cache.clear()
        te.fetch_rdap_domain_age_days = lambda etld, timeout=4.0: None
        ctx_fail = te.inspect_domain_context("fail-cache-ttl.example", "example")
        neg_ttl_ok = False
        if "fail-cache-ttl.example|fail-cache-ttl.example" in te._context_cache:
            exp_at, _ = te._context_cache["fail-cache-ttl.example|fail-cache-ttl.example"]
            import time as _t
            neg_ttl_ok = 0 < (exp_at - _t.monotonic()) <= te._NEGATIVE_CACHE_TTL_SECONDS + 1

        enrichment_ok = (
            etld_vn == "vietcombank.com.vn"
            and etld_uk == "voicefmradio.co.uk"
            and etld_org_vn == "example.org.vn"
            and ssrf_blocked
            and ctx_new_no_tls["tls_valid"] is False
            and ctx_new_no_tls["domain_age_days"] == 5
            and ctx_new_no_tls["is_newly_registered"] is True
            and ctx_fail["is_established"] is False
            and neg_ttl_ok
        )
    finally:
        socket.getaddrinfo = orig_getaddrinfo
        te.probe_tls_certificate = orig_probe
        te.fetch_rdap_domain_age_days = orig_rdap
        if orig_disable is not None:
            te.os.environ["DISABLE_NETWORK_ENRICHMENT"] = orig_disable
        te._context_cache.clear()

    report["security_cases"].append({
        "id": "TC-S10",
        "name": "threat_enrichment: SSRF guard, eTLD+1 đa cấp, RDAP khi TLS lỗi & negative cache TTL 60s",
        "passed": enrichment_ok,
        "detail": f"vn={etld_vn}, uk={etld_uk}, ssrf_blocked={ssrf_blocked}, new_no_tls={ctx_new_no_tls.get('is_newly_registered')}, neg_ttl={neg_ttl_ok}",
    })

    # TC-S11: Single inspect_domain_context call (no double TLS probe) & schemeless https:// scheme update
    orig_app_inspect = app_module.inspect_domain_context
    call_count = {"n": 0}
    try:
        def _counting_inspect(puny_host, root_domain):
            call_count["n"] += 1
            return {
                "tls_valid": True,
                "tls_age_days": 120,
                "domain_age_days": 1000,
                "is_established": True,
                "is_newly_registered": False,
            }

        app_module.inspect_domain_context = _counting_inspect
        app_module.check_limiter._hits.clear()
        res_schemeless = client.post("/api/check", json={"url": "www.example-schemeless-test.com", "reanalyze": True}).json()
        single_probe_ok = (
            call_count["n"] == 1
            and res_schemeless.get("target_display", "").startswith("https://")
        )
    finally:
        app_module.inspect_domain_context = orig_app_inspect

    report["security_cases"].append({
        "id": "TC-S11",
        "name": "Không gọi trùng TLS probe cho URL thiếu scheme và cập nhật scheme https:// trong target_display",
        "passed": single_probe_ok,
        "detail": f"calls={call_count['n']}, target_display={res_schemeless.get('target_display')}",
    })

    out_json = ROOT_DIR / "tests" / "qa_results.json"
    out_json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    url_pass = sum(1 for c in report["url_cases"] if c["passed"])
    sec_pass = sum(1 for c in report["security_cases"] if c["passed"])
    print(f"URL Cases Passed: {url_pass}/{len(report['url_cases'])}")
    print(f"Security Cases Passed: {sec_pass}/{len(report['security_cases'])}")
    for c in report["url_cases"]:
        if not c["passed"]:
            print(f"  [URL FAIL] {c['id']}: actual={c['actual_verdict']} expected={c['expected']}")
    for s in report["security_cases"]:
        if not s["passed"]:
            print(f"  [SEC FAIL] {s['id']}: {s['detail']}")

    for p in (TEST_DB, Path(str(TEST_DB) + "-wal"), Path(str(TEST_DB) + "-shm")):
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    run_all()
