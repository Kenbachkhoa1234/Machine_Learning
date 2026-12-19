/*
 * Content Script (runs in all frames: top document + iframes)
 * Inspects rendered DOM for password/OTP/card forms exfiltrating cross-origin,
 * brand impersonation in <title>/<h1>, or untrusted cross-origin iframe login forms.
 */
(function () {
  "use strict";

  const SENSITIVE_INPUT_SELECTOR = [
    'input[type="password"]',
    'input[autocomplete="current-password"]',
    'input[autocomplete="new-password"]',
    'input[autocomplete="one-time-code"]',
    'input[autocomplete="cc-number"]'
  ].join(", ");

  // Thương hiệu hay bị giả mạo giao diện đăng nhập kèm tên miền chính thức
  const BRAND_DOMAINS = [
    { name: "Vietcombank", re: /\bvietcombank\b/i, domains: ["vietcombank.com.vn"] },
    { name: "MBBank", re: /\bmbbank\b/i, domains: ["mbbank.com.vn"] },
    { name: "Techcombank", re: /\btechcombank\b/i, domains: ["techcombank.com", "techcombank.com.vn"] },
    { name: "BIDV", re: /\bbidv\b/i, domains: ["bidv.com.vn"] },
    { name: "VietinBank", re: /\bvietinbank\b/i, domains: ["vietinbank.vn"] },
    { name: "ACB", re: /\bacb\s*(online|bank)\b/i, domains: ["acb.com.vn"] },
    { name: "MoMo", re: /\b(vi\s*momo|momo\s*(wallet|login|dang\s*nhap))\b/i, domains: ["momo.vn"] },
    { name: "PayPal", re: /\bpaypal\b/i, domains: ["paypal.com", "paypalobjects.com"] },
    { name: "Microsoft", re: /\bmicrosoft\b/i, domains: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"] },
    { name: "Google", re: /\bgoogle\s*(account|sign\s*in|login|workspace)?\b/i, domains: ["google.com", "youtube.com", "gmail.com"] },
    { name: "Apple", re: /\b(apple\s*id|icloud)\b/i, domains: ["apple.com", "icloud.com"] },
    { name: "Facebook", re: /\bfacebook\b/i, domains: ["facebook.com", "fb.com", "messenger.com"] },
    { name: "Binance", re: /\bbinance\b/i, domains: ["binance.com"] },
    { name: "Shopee", re: /\bshopee\b/i, domains: ["shopee.vn", "shopee.com"] }
  ];

  const TRUSTED_WIDGET_ROOTS = [
    "google.com",
    "microsoftonline.com",
    "live.com",
    "apple.com",
    "stripe.com",
    "paypal.com",
    "auth0.com",
    "okta.com",
    "recaptcha.net",
    "hcaptcha.com",
    "cloudflare.com"
  ];

  const MULTI_PART_SUFFIXES = new Set([
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
    "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.sg"
  ]);

  let alreadyReported = false;
  let scanTimer = null;

  function getRootDomain(hostname) {
    const clean = String(hostname || "").toLowerCase().replace(/\.+$/, "");
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = parts.slice(-2).join(".");
    if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  function hostMatchesList(hostname, allowedRoots) {
    const host = String(hostname || "").toLowerCase();
    return allowedRoots.some((d) => host === d || host.endsWith(`.${d}`));
  }

  function lockSensitiveForms(inputs) {
    for (const input of inputs) {
      input.disabled = true;
      input.setAttribute("data-urlguard-locked", "1");
      if (input.form && !input.form.hasAttribute("data-urlguard-bound")) {
        input.form.setAttribute("data-urlguard-bound", "1");
        input.form.addEventListener(
          "submit",
          (event) => {
            event.preventDefault();
            event.stopPropagation();
          },
          true
        );
      }
    }
  }

  function inspectDom() {
    if (alreadyReported) return;

    const currentHost = (window.location.hostname || "").toLowerCase();
    if (!currentHost || currentHost === "localhost" || currentHost === "127.0.0.1") {
      return;
    }

    const sensitiveInputs = document.querySelectorAll(SENSITIVE_INPUT_SELECTOR);
    if (!sensitiveInputs.length) return;

    const reasons = [];
    const currentRoot = getRootDomain(currentHost);

    // 1. Kiểm tra form action gửi dữ liệu sang tên miền khác
    for (const input of sensitiveInputs) {
      const form = input.form;
      if (!form) continue;
      const rawAction = (form.getAttribute("action") || "").trim();
      if (!rawAction || rawAction.startsWith("#") || rawAction.startsWith("/")) continue;
      try {
        const actionUrl = new URL(rawAction, window.location.href);
        if (!["http:", "https:"].includes(actionUrl.protocol)) continue;
        const actionHost = actionUrl.hostname.toLowerCase();
        const actionRoot = getRootDomain(actionHost);
        if (actionRoot && actionRoot !== currentRoot && !hostMatchesList(actionHost, TRUSTED_WIDGET_ROOTS)) {
          reasons.push(`Biểu mẫu mật khẩu gửi dữ liệu sang tên miền khác (${actionHost}).`);
          break;
        }
      } catch (_e) {
        // Bỏ qua action không hợp lệ
      }
    }

    // 2. Kiểm tra giả mạo thương hiệu trong <title> / <h1> khi có ô mật khẩu/OTP
    const headingText = Array.from(document.querySelectorAll("h1"))
      .slice(0, 3)
      .map((el) => el.textContent || "")
      .join(" ");
    const pageIdentityText = `${document.title || ""} ${headingText}`.trim();
    if (pageIdentityText) {
      for (const brand of BRAND_DOMAINS) {
        if (brand.re.test(pageIdentityText) && !hostMatchesList(currentHost, brand.domains)) {
          reasons.push(`Trang chứa ô đăng nhập/OTP mạo danh '${brand.name}' trên tên miền lạ (${currentHost}).`);
          break;
        }
      }
    }

    // 3. Kiểm tra form đăng nhập bị nhúng trong <iframe> trỏ sang tên miền khác
    if (window !== window.top && document.referrer) {
      try {
        const parentHost = new URL(document.referrer).hostname.toLowerCase();
        const parentRoot = getRootDomain(parentHost);
        if (parentRoot && parentRoot !== currentRoot && !hostMatchesList(currentHost, TRUSTED_WIDGET_ROOTS)) {
          reasons.push(`Ô nhập mật khẩu/OTP nằm trong iframe từ tên miền khác (${currentHost}).`);
        }
      } catch (_e) {
        // Bỏ qua referrer lỗi
      }
    }

    if (reasons.length === 0) return;

    alreadyReported = true;
    lockSensitiveForms(sensitiveInputs);

    chrome.runtime.sendMessage({
      type: "DOM_PHISHING_DETECTED",
      url: window.location.href,
      host: currentHost,
      reasons: reasons.slice(0, 4)
    });
  }

  function scheduleInspect() {
    if (alreadyReported) return;
    clearTimeout(scanTimer);
    scanTimer = setTimeout(inspectDom, 250);
  }

  inspectDom();

  // Theo dõi trang SPA chèn form đăng nhập động sau khi tải
  const observer = new MutationObserver(scheduleInspect);
  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }
})();
