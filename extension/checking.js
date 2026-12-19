(function () {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const targetUrl = params.get("target") || "";
  const tabIdRaw = params.get("tabId");
  const tabId = tabIdRaw ? Number(tabIdRaw) : undefined;

  const targetUrlBox = document.getElementById("targetUrlBox");
  const statusText = document.getElementById("statusText");
  const btnCancel = document.getElementById("btnCancel");

  targetUrlBox.textContent = targetUrl || "(Không có URL)";

  btnCancel.addEventListener("click", () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  if (!targetUrl) {
    statusText.textContent = "Thiếu địa chỉ URL mục tiêu.";
    return;
  }

  chrome.runtime.sendMessage(
    { type: "CHECK_URL", url: targetUrl, tabId },
    (response) => {
      if (chrome.runtime.lastError) {
        statusText.textContent = "Lỗi giao tiếp với Service Worker. Đang cho phép tiếp tục...";
        window.location.replace(targetUrl);
        return;
      }

      if (!response || response.action === "ALLOW") {
        statusText.textContent = response && response.offlineFallback
          ? "Máy chủ Cloud tạm không phản hồi (Tầng 1 an toàn). Đang chuyển hướng..."
          : "Liên kết an toàn. Đang chuyển hướng...";
        window.location.replace(targetUrl);
        return;
      }

      if (response.action === "BLOCK" && response.checkId) {
        const warningUrl = chrome.runtime.getURL(
          `warning.html?id=${encodeURIComponent(response.checkId)}`
        );
        window.location.replace(warningUrl);
      }
    }
  );
})();
