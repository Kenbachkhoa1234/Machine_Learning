(function () {
  "use strict";

  const quickUrlInput = document.getElementById("quickUrlInput");
  const btnQuickCheck = document.getElementById("btnQuickCheck");
  const quickResult = document.getElementById("quickResult");

  function runQuickCheck() {
    const url = quickUrlInput.value.trim();
    if (!url) return;

    quickResult.className = "status-msg status-muted";
    quickResult.textContent = "Đang kiểm tra...";
    btnQuickCheck.disabled = true;

    chrome.runtime.sendMessage({ type: "MANUAL_CHECK", url }, (res) => {
      btnQuickCheck.disabled = false;
      if (chrome.runtime.lastError || !res) {
        quickResult.className = "status-msg status-danger";
        quickResult.textContent = "Không thể kết nối tới bộ kiểm tra.";
        return;
      }

      if (res.verdict === "PHISHING") {
        const pct = res.phishing_pct !== null && res.phishing_pct !== undefined
          ? ` (${res.phishing_pct}%)`
          : "";
        quickResult.className = "status-msg status-danger";
        quickResult.textContent = `PHISHING${pct}: ${(res.reasons && res.reasons[0]) || "Phát hiện dấu hiệu giả mạo."}`;
      } else {
        quickResult.className = "status-msg status-safe";
        quickResult.textContent = "AN TOÀN: Chưa phát hiện dấu hiệu giả mạo.";
      }
    });
  }

  btnQuickCheck.addEventListener("click", runQuickCheck);
  quickUrlInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      runQuickCheck();
    }
  });
})();
