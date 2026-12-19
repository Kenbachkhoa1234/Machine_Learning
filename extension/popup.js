(function () {
  "use strict";

  const tabHost = document.getElementById("tabHost");
  const tabPill = document.getElementById("tabPill");
  const blockedCount = document.getElementById("blockedCount");

  const STATE_BADGE = {
    SAFE: { text: "AN TOÀN", cls: "pill-safe" },
    BLOCKED: { text: "ĐÃ CHẶN", cls: "pill-danger" },
    CHECKING: { text: "ĐANG QUÉT", cls: "pill-muted" },
    INTERNAL: { text: "HỆ THỐNG", cls: "pill-muted" }
  };

  chrome.runtime.sendMessage({ type: "GET_POPUP_STATUS" }, (res) => {
    if (chrome.runtime.lastError || !res) {
      tabHost.textContent = "Không khả dụng";
      tabPill.className = "pill pill-muted";
      tabPill.textContent = "HỆ THỐNG";
      return;
    }

    tabHost.textContent = res.host || "Trang hệ thống";
    const badge = STATE_BADGE[res.tabState] || STATE_BADGE.INTERNAL;
    tabPill.className = `pill ${badge.cls}`;
    tabPill.textContent = badge.text;
    blockedCount.textContent = String(res.blockedCount ?? 0);
  });
})();
