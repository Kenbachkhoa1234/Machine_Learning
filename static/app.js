// Khóa lưu cache SHA-256 cục bộ trên trình duyệt
const CACHE_KEY = "url_security_sha256_cache_v1";
const SHA256_REGEX = /^[a-fA-F0-9]{64}$/;

// Lưu lại truy vấn gần nhất để phục vụ nút "Phân tích lại"
let lastQuery = "";

// Lấy các phần tử DOM chính
const urlForm = document.getElementById("urlForm");
const urlField = document.getElementById("urlField");
const submitBtn = document.getElementById("submitBtn");
const resultBox = document.getElementById("resultBox");
const historyList = document.getElementById("historyList");
const refreshBtn = document.getElementById("refreshHistoryBtn");

// Mã hóa ký tự đặc biệt để chống XSS khi chèn chuỗi vào HTML
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Tô gạch chân đỏ cho các ký tự giả mạo / khác bảng mã chuẩn
function renderHighlightedHost(highlights, fallbackHost) {
  if (!Array.isArray(highlights) || highlights.length === 0) {
    return escapeHtml(fallbackHost || "");
  }
  return highlights
    .map((item) => {
      const ch = escapeHtml(item.char);
      return item.flagged
        ? `<span class="flagged-char" title="Ký tự giả mạo hoặc khác bảng mã chuẩn">${ch}</span>`
        : ch;
    })
    .join("");
}

// Đọc dữ liệu cache SHA-256 từ localStorage
function loadLocalCache() {
  try {
    const raw = localStorage.getItem(CACHE_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch (_err) {
    return {};
  }
}

// Lưu tối đa 50 bản ghi gần nhất vào localStorage
function saveLocalCache(record) {
  if (!record || !record.sha256) return;
  try {
    const cache = loadLocalCache();
    const key = String(record.sha256).toLowerCase();
    const prev = cache[key];
    const next = { ...record };

    if (prev && Number(prev.hit_count || 0) > Number(next.hit_count || 0)) {
      next.hit_count = prev.hit_count;
    }

    cache[key] = next;
    const trimmed = Object.entries(cache)
      .sort((a, b) =>
        String(b[1]?.last_seen || "").localeCompare(String(a[1]?.last_seen || ""))
      )
      .slice(0, 50);

    localStorage.setItem(CACHE_KEY, JSON.stringify(Object.fromEntries(trimmed)));
  } catch (_err) {
    // Bỏ qua nếu trình duyệt chặn localStorage
  }
}

// Tìm bản ghi theo mã SHA-256 trong localStorage khi server chưa có (serverless cold-start)
function findLocalCache(hash) {
  const key = String(hash || "").toLowerCase();
  const cache = loadLocalCache();
  const record = cache[key];
  if (!record) return null;

  record.hit_count = Number(record.hit_count || 1) + 1;
  record.from_cache = true;
  cache[key] = record;

  try {
    localStorage.setItem(CACHE_KEY, JSON.stringify(cache));
  } catch (_err) {
    // Bỏ qua lỗi ghi bộ nhớ cục bộ
  }
  return record;
}

// Hiển thị thông báo lỗi lên khung kết quả
function showError(message) {
  resultBox.className = "result ERROR";
  resultBox.innerHTML = `<p class="advice error-text">${escapeHtml(message)}</p>`;
  resultBox.classList.remove("hidden");
}

// Gọi API kiểm tra URL hoặc tra cứu mã SHA-256
async function checkUrl(query, reanalyze = false) {
  const cleanQuery = String(query || "").trim();
  if (!cleanQuery) return;

  lastQuery = cleanQuery;
  submitBtn.disabled = true;
  submitBtn.textContent = "Đang xử lý...";

  try {
    const response = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: cleanQuery, reanalyze }),
    });
    const data = await response.json();

    if (!response.ok) {
      // Nếu tra mã SHA-256 không thấy trên server thì kiểm tra tiếp ở localStorage
      if (response.status === 404 && SHA256_REGEX.test(cleanQuery)) {
        const localRecord = findLocalCache(cleanQuery);
        if (localRecord) {
          renderResult(localRecord, cleanQuery);
          await loadHistory();
          return;
        }
      }
      showError(data.error || "Không thể xử lý yêu cầu.");
      return;
    }

    saveLocalCache(data);
    renderResult(data, cleanQuery);
    await loadHistory();
  } catch (_err) {
    showError("Không thể kết nối tới máy chủ kiểm tra.");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Kiểm tra";
  }
}

// Dựng giao diện thẻ kết quả phân tích
function renderResult(data, rawQuery) {
  const verdict = data.verdict === "LEGITIMATE" ? "LEGITIMATE" : "PHISHING";
  const storageLabel = data.from_cache
    ? `Đã lưu · Tra cứu lần ${data.hit_count}`
    : "Phân tích mới";

  const phishPct = Math.max(0, Math.min(100, Number(data.phishing_pct ?? 0)));
  const legitPct = Math.max(0, Math.min(100, Number(data.legit_pct ?? 100 - phishPct)));

  const isHashLookup = SHA256_REGEX.test(rawQuery);
  const reanalyzeBtn = isHashLookup
    ? ""
    : `<button type="button" class="btn-ghost" data-action="reanalyze">Phân tích lại</button>`;

  const reasonsHtml = (data.reasons || [])
    .map((reason) => `<li>${escapeHtml(reason)}</li>`)
    .join("");

  const hasSpoofedHost =
    data.unicode_host &&
    data.punycode_host &&
    data.unicode_host !== data.punycode_host;

  const punyLabel =
    data.punycode_host && data.punycode_host.includes("xn--")
      ? "Punycode"
      : "ASCII gốc";

  const punyNote = hasSpoofedHost
    ? `<span class="puny-note">${punyLabel}: <code>${escapeHtml(data.punycode_host)}</code></span>`
    : "";

  const targetHtml = data.unicode_host
    ? renderHighlightedHost(data.char_highlights, data.unicode_host)
    : escapeHtml(data.target_display);

  resultBox.className = `result ${verdict}`;
  resultBox.innerHTML = `
    <div class="result-top">
      <div class="badge-group">
        <span class="badge">${verdict}</span>
        <span class="storage-pill">${escapeHtml(storageLabel)}</span>
      </div>
      ${reanalyzeBtn}
    </div>

    <h2>${escapeHtml(data.title)}</h2>
    <p class="advice">${escapeHtml(data.advice)}</p>

    <div class="prob-row">
      <span class="prob-phish">Phishing ${phishPct.toFixed(1)}%</span>
      <div class="prob-track" aria-label="Tỷ lệ dự đoán Phishing và Legitimate">
        <div class="prob-fill-phish" style="width:${phishPct.toFixed(1)}%;"></div>
        <div class="prob-fill-legit" style="width:${legitPct.toFixed(1)}%;"></div>
      </div>
      <span class="prob-legit">Legit ${legitPct.toFixed(1)}%</span>
    </div>

    <div class="domain-spotlight">
      <div>
        <span class="target-label">Mục tiêu:</span>
        <span>${targetHtml}</span>
      </div>
      ${punyNote}
    </div>

    <div class="reasons-title">Nhận định phân tích</div>
    <ul class="reasons-list">${reasonsHtml}</ul>

    <div class="fingerprint-grid">
      <div class="fp-item fp-full">
        <span>
          SHA-256
          <button
            type="button"
            class="btn-ghost btn-copy"
            data-action="copy-hash"
            data-hash="${escapeHtml(data.sha256)}"
          >Copy</button>
        </span>
        <code>${escapeHtml(data.sha256)}</code>
      </div>
      <div class="fp-item">
        <span>Ghi nhận lần đầu (UTC)</span>
        <code>${escapeHtml(data.first_seen)}</code>
      </div>
      <div class="fp-item">
        <span>Cập nhật gần nhất (UTC)</span>
        <code>${escapeHtml(data.last_seen)}</code>
      </div>
    </div>
  `;
  resultBox.classList.remove("hidden");
}

// Sao chép chuỗi SHA-256 vào clipboard
async function copyHash(hash, button) {
  let copied = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(hash);
      copied = true;
    }
  } catch (_err) {
    copied = false;
  }

  // Fallback cho trình duyệt không hỗ trợ Clipboard API
  if (!copied) {
    const temp = document.createElement("textarea");
    temp.value = hash;
    temp.style.position = "fixed";
    temp.style.opacity = "0";
    document.body.appendChild(temp);
    temp.select();
    try {
      copied = document.execCommand("copy");
    } catch (_err) {
      copied = false;
    }
    document.body.removeChild(temp);
  }

  if (button && copied) {
    const originalText = button.textContent;
    button.textContent = "Đã chép ✓";
    setTimeout(() => {
      button.textContent = originalText;
    }, 1500);
  }
}

// Tải và gộp lịch sử từ server + localStorage
async function loadHistory() {
  try {
    let serverItems = [];
    try {
      const response = await fetch("/api/history");
      if (response.ok) {
        const payload = await response.json();
        serverItems = payload.items || [];
      }
    } catch (_err) {
      // Vẫn hiển thị lịch sử cục bộ nếu gọi API lịch sử lỗi
    }

    const mergedMap = new Map();
    for (const [key, item] of Object.entries(loadLocalCache())) {
      if (item && item.sha256) {
        mergedMap.set(key.toLowerCase(), {
          url_hash: item.sha256,
          target_display: item.target_display,
          unicode_host: item.unicode_host,
          punycode_host: item.punycode_host,
          verdict: item.verdict,
          hit_count: item.hit_count || 1,
          last_seen: item.last_seen || "",
        });
      }
    }

    for (const item of serverItems) {
      const key = String(item.url_hash || "").toLowerCase();
      const prev = mergedMap.get(key);
      if (!prev || Number(item.hit_count || 0) >= Number(prev.hit_count || 0)) {
        mergedMap.set(key, item);
      }
    }

    const items = Array.from(mergedMap.values())
      .sort((a, b) => String(b.last_seen || "").localeCompare(String(a.last_seen || "")))
      .slice(0, 20);

    if (items.length === 0) {
      historyList.innerHTML = `<div class="history-empty">Chưa có bản ghi nào được lưu.</div>`;
      return;
    }

    historyList.innerHTML = items
      .map((item) => {
        const showPuny =
          item.punycode_host &&
          item.unicode_host &&
          item.punycode_host !== item.unicode_host.toLowerCase();

        const punySuffix = showPuny
          ? ` <span class="history-puny">(${escapeHtml(item.punycode_host)})</span>`
          : "";

        return `
          <div
            class="history-row"
            data-hash="${escapeHtml(item.url_hash)}"
            title="Bấm để mở lại báo cáo từ SHA-256"
          >
            <div class="history-left">
              <div class="history-target">${escapeHtml(item.target_display)}${punySuffix}</div>
              <div class="history-hash">SHA-256: ${escapeHtml(item.url_hash.slice(0, 24))}... · Lượt tra cứu: ${escapeHtml(item.hit_count)}</div>
            </div>
            <span class="mini-tag ${escapeHtml(item.verdict)}">${escapeHtml(item.verdict)}</span>
          </div>
        `;
      })
      .join("");
  } catch (_err) {
    // Giữ nguyên giao diện nếu có lỗi không mong muốn
  }
}

// Gắn toàn bộ sự kiện giao diện
function initEvents() {
  urlForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    await checkUrl(urlField.value, false);
  });

  // Sự kiện cho các nút mẫu kiểm tra nhanh
  document.querySelectorAll(".sample-chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      const sampleUrl = chip.getAttribute("data-sample") || "";
      urlField.value = sampleUrl;
      checkUrl(sampleUrl, false);
    });
  });

  // Sự kiện nút "Phân tích lại" và "Copy" bên trong khung kết quả
  resultBox.addEventListener("click", (event) => {
    const actionBtn = event.target.closest("[data-action]");
    if (!actionBtn) return;

    const action = actionBtn.getAttribute("data-action");
    if (action === "reanalyze" && lastQuery) {
      checkUrl(lastQuery, true);
    } else if (action === "copy-hash") {
      const hash = actionBtn.getAttribute("data-hash") || "";
      if (hash) copyHash(hash, actionBtn);
    }
  });

  // Sự kiện bấm vào từng dòng lịch sử để tra cứu nhanh theo SHA-256
  historyList.addEventListener("click", (event) => {
    const row = event.target.closest(".history-row");
    if (!row) return;

    const hash = row.getAttribute("data-hash") || "";
    if (!hash) return;

    urlField.value = hash;
    checkUrl(hash, false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  });

  refreshBtn.addEventListener("click", () => {
    loadHistory();
  });
}

// Khởi chạy ứng dụng
initEvents();
loadHistory();
