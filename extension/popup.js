(function () {
  "use strict";

  const DEFAULT_API_ENDPOINT = "https://machine-learning-ashy-one.vercel.app/api/check";

  const toggleEnabled = document.getElementById("toggleEnabled");
  const quickUrlInput = document.getElementById("quickUrlInput");
  const btnQuickCheck = document.getElementById("btnQuickCheck");
  const quickResult = document.getElementById("quickResult");
  const apiEndpointInput = document.getElementById("apiEndpointInput");
  const btnSaveApi = document.getElementById("btnSaveApi");
  const btnResetApi = document.getElementById("btnResetApi");
  const apiStatus = document.getElementById("apiStatus");
  const historyList = document.getElementById("historyList");
  const btnClearHistory = document.getElementById("btnClearHistory");

  function formatTime(iso) {
    try {
      const d = new Date(iso);
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch (_e) {
      return "";
    }
  }

  function renderHistory(items) {
    historyList.textContent = "";
    if (!Array.isArray(items) || items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "status-muted";
      empty.textContent = "Chưa có lịch sử quét.";
      historyList.appendChild(empty);
      return;
    }

    for (const item of items.slice(0, 20)) {
      const row = document.createElement("div");
      row.className = "history-item";

      const left = document.createElement("div");
      const hostEl = document.createElement("div");
      hostEl.className = "h-host";
      hostEl.textContent = item.host || item.url;
      hostEl.title = item.url;

      const metaEl = document.createElement("div");
      metaEl.className = "h-meta";
      const pct = item.phishing_pct !== null && item.phishing_pct !== undefined
        ? ` • ${item.phishing_pct}%`
        : "";
      metaEl.textContent = `${item.source || "Guard"}${pct} • ${formatTime(item.timestamp)}`;

      left.appendChild(hostEl);
      left.appendChild(metaEl);

      const pill = document.createElement("span");
      const isPhish = item.verdict === "PHISHING";
      pill.className = `pill ${isPhish ? "pill-danger" : "pill-safe"}`;
      pill.textContent = isPhish ? "PHISHING" : "AN TOÀN";

      row.appendChild(left);
      row.appendChild(pill);
      historyList.appendChild(row);
    }
  }

  function loadState() {
    chrome.storage.local.get(["enabled", "apiEndpoint", "scanHistory"], (data) => {
      toggleEnabled.checked = data.enabled !== undefined ? Boolean(data.enabled) : true;
      apiEndpointInput.value = data.apiEndpoint || DEFAULT_API_ENDPOINT;
      renderHistory(data.scanHistory || []);
    });
  }

  toggleEnabled.addEventListener("change", () => {
    chrome.storage.local.set({ enabled: toggleEnabled.checked });
  });

  btnSaveApi.addEventListener("click", () => {
    const val = apiEndpointInput.value.trim() || DEFAULT_API_ENDPOINT;
    try {
      const parsed = new URL(val);
      if (!["http:", "https:"].includes(parsed.protocol)) {
        throw new Error("Invalid protocol");
      }
    } catch (_e) {
      apiStatus.className = "status-msg status-danger";
      apiStatus.textContent = "Endpoint không hợp lệ (cần http:// hoặc https://).";
      return;
    }
    chrome.storage.local.set({ apiEndpoint: val }, () => {
      apiEndpointInput.value = val;
      apiStatus.className = "status-msg status-safe";
      apiStatus.textContent = "Đã lưu API endpoint.";
    });
  });

  btnResetApi.addEventListener("click", () => {
    apiEndpointInput.value = DEFAULT_API_ENDPOINT;
    chrome.storage.local.set({ apiEndpoint: DEFAULT_API_ENDPOINT }, () => {
      apiStatus.className = "status-msg status-safe";
      apiStatus.textContent = "Đã khôi phục endpoint mặc định.";
    });
  });

  btnClearHistory.addEventListener("click", () => {
    chrome.storage.local.set({ scanHistory: [] }, () => {
      renderHistory([]);
    });
  });

  btnQuickCheck.addEventListener("click", () => {
    const url = quickUrlInput.value.trim();
    if (!url) return;
    quickResult.className = "status-msg status-muted";
    quickResult.textContent = "Đang kiểm tra...";
    btnQuickCheck.disabled = true;

    chrome.runtime.sendMessage({ type: "MANUAL_CHECK", url }, (res) => {
      btnQuickCheck.disabled = false;
      if (chrome.runtime.lastError || !res || !res.payload) {
        quickResult.className = "status-msg status-danger";
        quickResult.textContent = "Không thể kiểm tra URL này.";
        return;
      }
      const isPhish = res.blocked || res.payload.verdict === "PHISHING";
      const pct = res.payload.phishing_pct !== undefined && res.payload.phishing_pct !== null
        ? ` (${res.payload.phishing_pct}%)`
        : "";
      quickResult.className = `status-msg ${isPhish ? "status-danger" : "status-safe"}`;
      quickResult.textContent = isPhish
        ? `PHISHING${pct}: ${(res.payload.reasons && res.payload.reasons[0]) || "Phát hiện nguy cơ."}`
        : `AN TOÀN${pct} (${res.payload.source || "Verified"})`;
      loadState();
    });
  });

  loadState();
})();
