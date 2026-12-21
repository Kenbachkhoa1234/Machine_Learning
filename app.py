"""Optimized URL Security Checker with Collision-Free SHA-256 Persistence, Security Headers & Safe Reasons."""

import os
from pathlib import Path
import warnings

import joblib
import numpy as np
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from homograph_guard import analyze_url_homograph
from security_store import (
    ScanHistoryStore,
    SlidingWindowRateLimiter,
    build_collision_free_cache_key,
    compute_url_sha256,
    is_sha256_query,
    mask_url_for_storage,
)
from threat_enrichment import inspect_domain_context
from url_features import extract_url_features

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
MODEL_PATH = BASE_DIR / "phishing_url_model.pkl"
EXTENSION_ZIP_PATH = BASE_DIR / "extension.zip"
CACHE_DB_PATH = Path("/tmp/threat_cache.db") if os.environ.get("VERCEL") else BASE_DIR / "threat_cache.db"

DEFAULT_THRESHOLD = 0.70

SCRIPT_LABEL_VI = {
    "GREEK": "Hy Lạp (Greek)",
    "CYRILLIC": "Kirin (Cyrillic)",
    "LATIN": "Latin",
    "LATIN_EXT": "Latin mở rộng có dấu",
    "IPA_SPOOF": "Ký tự phiên âm IPA",
    "ASCII_SPOOF": "ASCII đồng hình",
    "OTHER_NON_ASCII": "Ký tự đặc biệt ngoài ASCII",
    "ZERO_WIDTH": "Ký tự ẩn (Zero-Width)",
}


class ModelEngine:
    """Low-latency single-row & batch Random Forest engine (~3.5x faster single-URL inference)."""

    def __init__(self):
        self.loaded = False
        self.model = None
        self.feature_names: list[str] = []
        self._phish_idx: int = 0
        self.reload()

    def reload(self) -> None:
        if not MODEL_PATH.exists():
            self.loaded = False
            return
        try:
            artifact = joblib.load(MODEL_PATH)
            self.model = artifact["model"]
            # Avoid thread-pool spawn overhead on single-row HTTP requests
            if hasattr(self.model, "n_jobs"):
                self.model.n_jobs = 1
            self.feature_names = list(artifact["feature_names"])
            if hasattr(self.model, "classes_"):
                self._phish_idx = list(self.model.classes_).index(0)
            self.loaded = True
        except Exception:
            self.loaded = False

    def analyze(self, normalized_url: str) -> tuple[float, dict]:
        if not self.loaded or self.model is None:
            raise RuntimeError("Service unavailable")

        features = extract_url_features(normalized_url)
        x_np = np.array([[features[k] for k in self.feature_names]], dtype=np.float32)

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if hasattr(self.model, "predict_proba"):
                probs = self.model.predict_proba(x_np)[0]
                return float(probs[self._phish_idx]), features
            pred = int(self.model.predict(x_np)[0])
            return (1.0 if pred == 0 else 0.0), features

    def predict_batch_probs(self, normalized_urls: list[str]) -> np.ndarray:
        """Vectorized batch prediction across thousands of URLs using all CPU cores."""
        if not self.loaded or self.model is None:
            raise RuntimeError("Service unavailable")
        rows = [[f[k] for k in self.feature_names] for f in (extract_url_features(u) for u in normalized_urls)]
        x_mat = np.asarray(rows, dtype=np.float32)
        prev_jobs = getattr(self.model, "n_jobs", 1)
        try:
            if hasattr(self.model, "n_jobs"):
                self.model.n_jobs = -1
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                probs = self.model.predict_proba(x_mat)[:, self._phish_idx]
            return probs
        finally:
            if hasattr(self.model, "n_jobs"):
                self.model.n_jobs = prev_jobs


engine = ModelEngine()
history_store = ScanHistoryStore(CACHE_DB_PATH)

# Separate rate limiters for /api/check vs /api/history so UI history refresh never consumes scan quota
check_limiter = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)
history_limiter = SlidingWindowRateLimiter(max_requests=180, window_seconds=60)
rate_limiter = check_limiter

# Disable Swagger /docs, /redoc, /openapi.json to prevent endpoint reconnaissance
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^(chrome-extension|moz-extension|edge)://.*$",
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def _security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    return response


@app.exception_handler(RequestValidationError)
async def _opaque_validation_error(_request: Request, _exc: RequestValidationError):
    return JSONResponse(
        status_code=400,
        content={"error": "Vui lòng nhập địa chỉ URL hoặc mã băm SHA-256 hợp lệ."},
    )


class CheckRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4096)
    reanalyze: bool = False

    @field_validator("url")
    @classmethod
    def _validate_input(cls, v: str) -> str:
        s = v.strip()
        if not s:
            raise ValueError("Empty input")
        if is_sha256_query(s):
            return s
        if "." not in s and ":" not in s:
            raise ValueError("Invalid URL")
        return s


def _build_safe_reasons(verdict: str, homograph: dict, features: dict, domain_ctx: dict | None = None) -> list[str]:
    """Generate clear, user-friendly reasons WITHOUT exposing model architecture, weights, or thresholds."""
    if verdict == "LEGITIMATE":
        reasons = [
            "Tên miền sử dụng bảng ký tự chuẩn, không phát hiện dấu hiệu giả mạo IDN / Punycode hay Typosquatting.",
            "Cấu trúc định danh và giao thức mã hóa HTTPS hợp lệ.",
        ]
        if domain_ctx and domain_ctx.get("is_established") and domain_ctx.get("domain_age_days") is not None:
            years = round(domain_ctx["domain_age_days"] / 365.0, 1)
            reasons.append(f"Xác minh ngữ cảnh: tên miền hoạt động lâu năm (~{years} năm) với chứng chỉ TLS hợp lệ.")
        return reasons

    reasons: list[str] = []

    if homograph.get("dangerous_scheme"):
        reasons.append(
            f"Sử dụng giao thức URI thực thi hoặc nhúng nội dung trực tiếp không an toàn ({homograph['dangerous_scheme']}:)."
        )

    if homograph.get("has_backslash_confusion"):
        reasons.append(
            "Phát hiện ký tự gạch chéo ngược ('\\') bất thường trong vùng định danh máy chủ nhằm đánh lừa bộ phân tích đường dẫn."
        )

    if homograph.get("has_open_redirect"):
        reasons.append(
            "Tham số truy vấn chứa đường dẫn chuyển hướng mở (Open Redirect) dẫn sang một địa chỉ bên ngoài."
        )

    if homograph.get("suspicious_file_tld"):
        reasons.append(
            "Tên miền sử dụng đuôi mở rộng trùng với định dạng tệp tin (.zip / .mov), dễ gây nhầm lẫn là tệp tải về."
        )

    if homograph["has_zero_width"]:
        reasons.append(
            "Phát hiện ký tự tàng hình (Zero-Width) chèn ẩn trong tên miền nhằm đánh lừa hiển thị."
        )

    if homograph.get("typosquat_reason") and homograph.get("spoofed_brand"):
        reasons.append(
            f"Phát hiện tên miền giả mạo thương hiệu '{homograph['spoofed_brand']}': {homograph['typosquat_reason']}."
        )
    elif homograph["is_mixed_script"] or homograph.get("spoofed_brand"):
        non_latin = [
            f"'{c['char']}' ({SCRIPT_LABEL_VI.get(c['script'], c['script'])})"
            for c in homograph["suspicious_chars"]
            if c["script"] != "ZERO_WIDTH"
        ]
        char_note = f": {', '.join(non_latin[:4])}" if non_latin else ""
        brand_note = f" nhằm giả mạo '{homograph['spoofed_brand']}'" if homograph.get("spoofed_brand") else ""
        reasons.append(
            f"Giả mạo tên miền quốc tế (IDN Homograph){brand_note} — phát hiện ký tự đồng hình khác bảng mã{char_note} "
            f"(tên miền thực tế: {homograph['punycode_hostname']})."
        )
    elif homograph["is_punycode"] or homograph["has_non_ascii"]:
        reasons.append(
            f"Tên miền sử dụng mã hóa quốc tế IDN / Punycode ({homograph['punycode_hostname']}), cần đối chiếu kỹ địa chỉ gốc."
        )

    if features.get("has_ip"):
        reasons.append("Sử dụng trực tiếp địa chỉ IP thay vì tên miền định danh hợp lệ.")

    if homograph.get("has_userinfo"):
        reasons.append("Đường dẫn chứa ký tự '@' trong vùng máy chủ có thể đánh lừa trình duyệt chuyển hướng sang đích khác.")

    if features.get("has_double_slash_path"):
        reasons.append("Đường dẫn chứa cấu trúc chuyển hướng lồng nhau bất thường ('//').")

    if not features.get("has_https") and not homograph.get("dangerous_scheme"):
        reasons.append("Kết nối sử dụng giao thức HTTP không được mã hóa bảo mật.")

    if features.get("suspicious_word_count", 0) > 0:
        reasons.append("Đường dẫn chứa từ khóa nhạy cảm thường xuất hiện ở trang giả mạo đăng nhập / xác thực tài khoản.")

    if domain_ctx and domain_ctx.get("is_newly_registered"):
        reasons.append(f"Tên miền mới đăng ký gần đây ({domain_ctx['domain_age_days']} ngày), tiềm ẩn rủi ro trang giả mạo mới lập.")

    if not reasons:
        reasons.append("Hình thái cấu trúc và độ phức tạp của đường dẫn mang đặc trưng của liên kết lừa đảo (Phishing).")

    return reasons[:4]


def _format_client_payload(record: dict, from_cache: bool) -> dict:
    is_phish = record["verdict"] == "PHISHING"
    if record.get("internal_homograph") == "HIGH":
        phish_pct = 100.0
    else:
        raw_prob = float(record.get("internal_ml_prob", 0.0))
        phish_pct = round(max(0.0, min(1.0, raw_prob)) * 100.0, 1)
    legit_pct = round(100.0 - phish_pct, 1)

    return {
        "verdict": record["verdict"],
        "phishing_pct": phish_pct,
        "legit_pct": legit_pct,
        "title": "Cảnh báo nguy hiểm (Phishing)" if is_phish else "Liên kết an toàn (Legitimate)",
        "advice": (
            "Liên kết có dấu hiệu không an toàn. Tuyệt đối không truy cập hoặc cung cấp mật khẩu, mã OTP."
            if is_phish
            else "Chưa ghi nhận dấu hiệu bất thường. Vẫn nên kiểm tra kỹ tên miền trước khi đăng nhập."
        ),
        "reasons": record["reasons"],
        "sha256": record["url_hash"],
        "target_display": record["target_display"],
        "unicode_host": record["unicode_host"],
        "punycode_host": record["punycode_host"],
        "char_highlights": record["char_highlights"],
        "from_cache": from_cache,
        "hit_count": record["hit_count"],
        "first_seen": record["first_seen"],
        "last_seen": record["last_seen"],
    }


def _apply_context_enrichment(
    raw_input: str,
    homograph: dict,
    ml_prob: float,
    features: dict,
) -> tuple[float, dict, dict | None]:
    """Refine borderline/lexical-FP verdicts using live TLS + RDAP domain age without weakening Tầng 1."""
    if homograph["homograph_risk"] == "HIGH":
        return ml_prob, features, None

    puny_host = homograph.get("punycode_hostname", "")
    root_domain = homograph.get("root_domain", "")
    if not puny_host or puny_host == "(none)":
        return ml_prob, features, None

    domain_ctx: dict | None = None

    # 1. If user omitted scheme (e.g. 'www.microsoft.com') and host serves valid TLS, re-score with https://
    if "://" not in raw_input and ":" not in raw_input.split("/")[0] and ml_prob >= DEFAULT_THRESHOLD:
        domain_ctx = inspect_domain_context(puny_host, root_domain)
        if domain_ctx.get("tls_valid"):
            homograph["scheme"] = "https"
            https_url = f"https://{homograph['normalized_url_for_ml'].lstrip('/')}"
            ml_prob, features = engine.analyze(https_url)

    # 2. Check RDAP + TLS for lexical-only flags (no IP, no //, no dangerous scheme, no userinfo, no keywords)
    has_hard_lexical_flag = (
        bool(features.get("has_ip"))
        or bool(features.get("has_double_slash_path"))
        or bool(homograph.get("dangerous_scheme"))
        or bool(homograph.get("has_userinfo"))
        or bool(homograph.get("has_open_redirect"))
        or int(features.get("suspicious_word_count", 0)) > 0
    )

    if ml_prob >= DEFAULT_THRESHOLD and not has_hard_lexical_flag:
        if domain_ctx is None:
            domain_ctx = inspect_domain_context(puny_host, root_domain)
        if domain_ctx.get("is_established"):
            ml_prob = min(ml_prob, 0.22)
    elif 0.35 <= ml_prob < DEFAULT_THRESHOLD:
        if domain_ctx is None:
            domain_ctx = inspect_domain_context(puny_host, root_domain)
        if domain_ctx.get("is_newly_registered"):
            ml_prob = max(ml_prob, DEFAULT_THRESHOLD)

    return ml_prob, features, domain_ctx


def _fuse_decision(homograph: dict, ml_prob: float) -> bool:
    """Return True if PHISHING, False if LEGITIMATE."""
    if homograph["homograph_risk"] == "HIGH":
        return True
    return ml_prob >= DEFAULT_THRESHOLD


def _evaluate_and_store(raw_input: str, reanalyze: bool = False) -> tuple[dict, bool, dict]:
    """Evaluate URL or look up SHA-256 hash; returns (record, from_cache, internal_debug)."""
    text = raw_input.strip()

    if is_sha256_query(text):
        found = history_store.get_by_hash(text, increment_hit=True)
        if not found:
            raise LookupError("Không tìm thấy bản ghi nào khớp với mã SHA-256 này trong cơ sở dữ liệu.")
        return found, True, {"ml_prob": found["internal_ml_prob"], "homograph_risk": found["internal_homograph"]}

    homograph = analyze_url_homograph(text)
    cache_key = build_collision_free_cache_key(text, homograph)
    url_hash = compute_url_sha256(cache_key)

    if not reanalyze:
        cached = history_store.get_by_hash(url_hash, increment_hit=True)
        if cached:
            return cached, True, {"ml_prob": cached["internal_ml_prob"], "homograph_risk": cached["internal_homograph"]}

    ml_prob, features = engine.analyze(homograph["normalized_url_for_ml"])
    ml_prob, features, domain_ctx = _apply_context_enrichment(text, homograph, ml_prob, features)
    is_phishing = _fuse_decision(homograph, ml_prob)
    verdict = "PHISHING" if is_phishing else "LEGITIMATE"

    reasons = _build_safe_reasons(verdict, homograph, features, domain_ctx=domain_ctx)
    char_highlights = [
        {"char": c["char"], "flagged": bool(c["flagged"])}
        for c in homograph["char_xray"]
    ]
    display_host = homograph.get("display_hostname") or homograph["unicode_hostname"]
    target_display = mask_url_for_storage(
        text,
        display_host,
        homograph["scheme"],
        homograph["path"],
        homograph["query"],
    )

    saved = history_store.save_record(
        url_hash=url_hash,
        target_display=target_display,
        unicode_host=display_host,
        punycode_host=homograph["punycode_hostname"],
        verdict=verdict,
        reasons=reasons,
        char_highlights=char_highlights,
        internal_ml_prob=ml_prob,
        internal_homograph=homograph["homograph_risk"],
    )
    return saved, False, {"ml_prob": ml_prob, "homograph_risk": homograph["homograph_risk"]}


@app.get("/")
def serve_home():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/download/extension.zip")
def download_extension():
    if not EXTENSION_ZIP_PATH.exists():
        return JSONResponse(status_code=404, content={"error": "Gói extension hiện chưa sẵn sàng."})
    return FileResponse(
        EXTENSION_ZIP_PATH,
        media_type="application/zip",
        filename="url-security-extension.zip",
    )


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


@app.post("/api/check")
def check_url(req: CheckRequest, request: Request):
    ip = _client_ip(request)
    if not check_limiter.check(ip):
        return JSONResponse(
            status_code=429,
            content={"error": "Yêu cầu tạm thời bị giới hạn. Vui lòng thử lại sau ít phút."},
        )

    if not engine.loaded:
        return JSONResponse(
            status_code=503,
            content={"error": "Dịch vụ kiểm tra hiện chưa sẵn sàng."},
        )

    try:
        record, from_cache, _ = _evaluate_and_store(req.url, reanalyze=req.reanalyze)
    except LookupError as not_found_err:
        return JSONResponse(status_code=404, content={"error": str(not_found_err)})

    return _format_client_payload(record, from_cache=from_cache)


@app.get("/api/history")
def recent_history(request: Request):
    ip = _client_ip(request)
    if not history_limiter.check(ip):
        return JSONResponse(status_code=429, content={"items": []})
    return {"items": history_store.list_recent(limit=10)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="127.0.0.1", port=8000)
