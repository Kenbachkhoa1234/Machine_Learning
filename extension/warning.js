(function () {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const checkId = params.get("id") || "";

  const sourceBadge = document.getElementById("sourceBadge");
  const warningTitle = document.getElementById("warningTitle");
  const unicodeHostEl = document.getElementById("unicodeHost");
  const punycodeHostEl = document.getElementById("punycodeHost");
  const reasonsListEl = document.getElementById("reasonsList");
  const btnSafeBack = document.getElementById("btnSafeBack");
  const btnProceedOnce = document.getElementById("btnProceedOnce");

  let currentPayload = null;

  function renderHighlightedHost(container, unicodeHost, charHighlights) {
    container.textContent = "";
    if (Array.isArray(charHighlights) && charHighlights.length > 0) {
      for (const item of charHighlights) {
        if (item.flagged) {
          const span = document.createElement("span");
          span.className = "spoof-char";
          span.textContent = item.char === "\u200b" || item.char === "\ufeff" ? "[ZW]" : item.char;
          span.title = item.script ? `Ký tự nghi vấn (${item.script})` : "Ký tự nghi vấn";
          container.appendChild(span);
        } else {
          container.appendChild(document.createTextNode(item.char));
        }
      }
      return;
    }
    container.textContent = unicodeHost || "(Không xác định)";
  }

  function renderPayload(payload) {
    currentPayload = payload;
    if (!payload) {
      warningTitle.textContent = "Không tìm thấy thông tin cảnh báo";
      btnProceedOnce.disabled = true;
      return;
    }

    const pctText = payload.phishing_pct !== undefined && payload.phishing_pct !== null
      ? ` • Nguy cơ ${payload.phishing_pct}%`
      : "";
    sourceBadge.textContent = `${payload.source || "URL Security Guard"}${pctText}`;
    warningTitle.textContent = payload.title || "Cảnh báo nguy hiểm (Phishing)";

    renderHighlightedHost(unicodeHostEl, payload.unicode_host, payload.char_highlights);
    punycodeHostEl.textContent = payload.punycode_host || payload.targetUrl || "—";

    reasonsListEl.textContent = "";
    const reasons = Array.isArray(payload.reasons) && payload.reasons.length > 0
      ? payload.reasons
      : ["Phát hiện dấu hiệu giả mạo hoặc lừa đảo."];
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsListEl.appendChild(li);
    }
  }

  btnSafeBack.addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.location.replace("about:blank");
    }
  });

  btnProceedOnce.addEventListener("click", () => {
    if (!currentPayload || !currentPayload.targetUrl) return;
    btnProceedOnce.disabled = true;
    btnProceedOnce.textContent = "Đang chuyển hướng...";

    chrome.tabs.getCurrent((tab) => {
      const tabId = tab ? tab.id : undefined;
      chrome.runtime.sendMessage(
        { type: "GRANT_BYPASS", tabId, url: currentPayload.targetUrl },
        () => {
          window.location.replace(currentPayload.targetUrl);
        }
      );
    });
  });

  if (!checkId) {
    renderPayload(null);
    return;
  }

  chrome.runtime.sendMessage({ type: "GET_WARNING_DATA", checkId }, (res) => {
    if (chrome.runtime.lastError || !res) {
      renderPayload(null);
      return;
    }
    renderPayload(res.payload);
  });
})();
