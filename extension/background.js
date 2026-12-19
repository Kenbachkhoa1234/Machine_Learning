/*
 * Background Service Worker (Manifest V3)
 * Pre-navigation gate via chrome.webNavigation.onBeforeNavigate.
 * Ensures 0 bytes load from unknown/malicious targets before Tier-1 + Cloud ML check completes.
 */

importScripts("guard_local.js");

const DEFAULT_API_ENDPOINT = "https://machine-learning-ashy-one.vercel.app/api/check";
const MAX_HISTORY_ITEMS = 50;
const VERIFIED_TTL_MS = 24 * 60 * 60 * 1000;
const BYPASS_TTL_MS = 30 * 1000;
const API_TIMEOUT_MS = 4500;

const IGNORED_PREFIXES = [
  "chrome://",
  "edge://",
  "about:",
  "chrome-extension://",
  "moz-extension://",
  "devtools://",
  "view-source:",
  "blob:"
];

const memoryFallback = {
  bypasses: {},
  verified: {},
  warnings: {}
};

function getSessionStore() {
  return chrome.storage && chrome.storage.session ? chrome.storage.session : null;
}

async function sessionGet(key, fallbackObj) {
  const store = getSessionStore();
  if (!store) return fallbackObj;
  const res = await store.get(key);
  return res[key] || fallbackObj;
}

async function sessionSet(key, val) {
  const store = getSessionStore();
  if (store) {
    await store.set({ [key]: val });
  }
}

async function getSettings() {
  return {
    enabled: true,
    apiEndpoint: DEFAULT_API_ENDPOINT
  };
}

async function appendHistory(entry) {
  const data = await chrome.storage.local.get(["scanHistory"]);
  const list = Array.isArray(data.scanHistory) ? data.scanHistory : [];
  list.unshift({
    url: entry.url,
    host: entry.host || entry.url,
    verdict: entry.verdict,
    source: entry.source || "Cloud ML",
    phishing_pct: entry.phishing_pct ?? null,
    timestamp: new Date().toISOString()
  });
  if (list.length > MAX_HISTORY_ITEMS) {
    list.length = MAX_HISTORY_ITEMS;
  }
  await chrome.storage.local.set({ scanHistory: list });
}

function isIgnoredUrl(url) {
  if (!url) return true;
  const lower = url.toLowerCase();
  const extOrigin = chrome.runtime.getURL("").toLowerCase();
  if (lower.startsWith(extOrigin)) return true;
  return IGNORED_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

function isApiEndpointUrl(url, apiEndpoint) {
  try {
    const u = new URL(url);
    const api = new URL(apiEndpoint);
    return u.origin === api.origin && u.pathname.startsWith("/api/");
  } catch (_e) {
    return false;
  }
}

async function grantOneTimeBypass(tabId, url) {
  const bypasses = await sessionGet("oneTimeBypasses", memoryFallback.bypasses);
  bypasses[String(tabId)] = {
    url,
    expiresAt: Date.now() + BYPASS_TTL_MS
  };
  memoryFallback.bypasses = bypasses;
  await sessionSet("oneTimeBypasses", bypasses);
}

async function consumeOneTimeBypass(tabId, url) {
  const bypasses = await sessionGet("oneTimeBypasses", memoryFallback.bypasses);
  const key = String(tabId);
  const entry = bypasses[key];
  if (!entry) return false;

  const valid = entry.url === url && entry.expiresAt > Date.now();
  delete bypasses[key];
  memoryFallback.bypasses = bypasses;
  await sessionSet("oneTimeBypasses", bypasses);
  return valid;
}

async function markVerified(url, verdict) {
  const verified = await sessionGet("verifiedUrls", memoryFallback.verified);
  verified[url] = {
    verdict,
    expiresAt: Date.now() + VERIFIED_TTL_MS
  };
  // Prune expired entries occasionally
  const now = Date.now();
  for (const k of Object.keys(verified)) {
    if (verified[k].expiresAt <= now) delete verified[k];
  }
  memoryFallback.verified = verified;
  await sessionSet("verifiedUrls", verified);
}

async function isRecentlyVerifiedLegit(url) {
  const verified = await sessionGet("verifiedUrls", memoryFallback.verified);
  const entry = verified[url];
  if (!entry) return false;
  if (entry.expiresAt <= Date.now()) {
    delete verified[url];
    memoryFallback.verified = verified;
    await sessionSet("verifiedUrls", verified);
    return false;
  }
  return entry.verdict === "LEGITIMATE";
}

async function saveWarningPayload(payload) {
  const checkId = `${Date.now()}_${Math.random().toString(36).slice(2, 10)}`;
  const warnings = await sessionGet("warningPayloads", memoryFallback.warnings);
  warnings[checkId] = payload;
  const keys = Object.keys(warnings);
  if (keys.length > 30) {
    delete warnings[keys[0]];
  }
  memoryFallback.warnings = warnings;
  await sessionSet("warningPayloads", warnings);
  return checkId;
}

async function getWarningPayload(checkId) {
  const warnings = await sessionGet("warningPayloads", memoryFallback.warnings);
  return warnings[checkId] || null;
}

async function callCloudApi(apiEndpoint, targetUrl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), API_TIMEOUT_MS);
  try {
    const resp = await fetch(apiEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl }),
      signal: controller.signal
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return await resp.json();
  } finally {
    clearTimeout(timer);
  }
}

async function evaluateUrlFull(targetUrl) {
  const local = GuardLocal.analyzeUrlLocal(targetUrl);
  if (local.homograph_risk === "HIGH") {
    const payload = {
      targetUrl,
      verdict: "PHISHING",
      phishing_pct: 100.0,
      title: local.title,
      unicode_host: local.unicode_host,
      punycode_host: local.punycode_host,
      char_highlights: local.char_highlights,
      reasons: local.reasons,
      source: "Local Guard (Tầng 1)"
    };
    await appendHistory({
      url: targetUrl,
      host: local.unicode_host || local.punycode_host,
      verdict: "PHISHING",
      source: "Local Guard",
      phishing_pct: 100.0
    });
    return { blocked: true, payload };
  }

  const { apiEndpoint } = await getSettings();
  try {
    const apiData = await callCloudApi(apiEndpoint, targetUrl);
    const verdict = apiData.verdict === "PHISHING" ? "PHISHING" : "LEGITIMATE";
    await appendHistory({
      url: targetUrl,
      host: apiData.unicode_host || local.unicode_host || targetUrl,
      verdict,
      source: "Cloud ML + Guard",
      phishing_pct: apiData.phishing_pct ?? null
    });

    if (verdict === "PHISHING") {
      const payload = {
        targetUrl,
        verdict: "PHISHING",
        phishing_pct: apiData.phishing_pct ?? 95.0,
        title: apiData.title || "Cảnh báo nguy hiểm (Phishing)",
        unicode_host: apiData.unicode_host || local.unicode_host,
        punycode_host: apiData.punycode_host || local.punycode_host,
        char_highlights:
          Array.isArray(apiData.char_highlights) && apiData.char_highlights.length > 0
            ? apiData.char_highlights
            : local.char_highlights,
        reasons:
          Array.isArray(apiData.reasons) && apiData.reasons.length > 0
            ? apiData.reasons
            : ["Hệ thống phát hiện dấu hiệu lừa đảo (Phishing)."],
        source: "Cloud ML"
      };
      return { blocked: true, payload };
    }

    await markVerified(targetUrl, "LEGITIMATE");
    return {
      blocked: false,
      payload: {
        targetUrl,
        verdict: "LEGITIMATE",
        phishing_pct: apiData.phishing_pct ?? 0.0,
        unicode_host: apiData.unicode_host || local.unicode_host,
        punycode_host: apiData.punycode_host || local.punycode_host,
        reasons: apiData.reasons || [],
        source: "Cloud ML"
      }
    };
  } catch (err) {
    // Cloud unreachable: Tier-1 local guard already passed; fail-open so browsing isn't bricked offline
    await appendHistory({
      url: targetUrl,
      host: local.unicode_host || targetUrl,
      verdict: "LEGITIMATE",
      source: "Offline (Local OK)",
      phishing_pct: null
    });
    return {
      blocked: false,
      offlineFallback: true,
      error: err && err.message ? err.message : "Network error",
      payload: {
        targetUrl,
        verdict: "LEGITIMATE",
        unicode_host: local.unicode_host,
        punycode_host: local.punycode_host,
        reasons: ["Không thể kết nối máy chủ Cloud ML; kiểm tra cục bộ Tầng 1 không phát hiện giả mạo."],
        source: "Local Guard"
      }
    };
  }
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0 || details.tabId < 0) return;
  const targetUrl = details.url;
  if (isIgnoredUrl(targetUrl)) return;

  const settings = await getSettings();
  if (!settings.enabled) return;
  if (isApiEndpointUrl(targetUrl, settings.apiEndpoint)) return;

  if (await consumeOneTimeBypass(details.tabId, targetUrl)) {
    return;
  }

  if (await isRecentlyVerifiedLegit(targetUrl)) {
    return;
  }

  // Tier-1 synchronous check BEFORE any network byte loads from target
  const local = GuardLocal.analyzeUrlLocal(targetUrl);
  const sig = GuardLocal.hasSuspiciousSignals(targetUrl);

  if (local.homograph_risk === "HIGH" || sig.blockLocally) {
    const reasons = local.homograph_risk === "HIGH" ? local.reasons : [sig.reason];
    const payload = {
      targetUrl,
      verdict: "PHISHING",
      phishing_pct: 100.0,
      title: "Cảnh báo nguy hiểm (Phishing)",
      unicode_host: local.unicode_host,
      punycode_host: local.punycode_host,
      char_highlights: local.char_highlights,
      reasons,
      source: "Local Guard (Tầng 1)"
    };
    await appendHistory({
      url: targetUrl,
      host: local.unicode_host || local.punycode_host,
      verdict: "PHISHING",
      source: "Local Guard",
      phishing_pct: 100.0
    });
    const checkId = await saveWarningPayload(payload);
    const warningUrl = chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(checkId)}`);
    chrome.tabs.update(details.tabId, { url: warningUrl }).catch(() => {});
    return;
  }

  // Only pause at checking.html when URL has local suspicious signals; clean HTTPS sites load with 0 ms delay + async Cloud check
  if (sig.needsPreGate) {
    const checkingUrl = chrome.runtime.getURL(
      `checking.html?target=${encodeURIComponent(targetUrl)}&tabId=${encodeURIComponent(String(details.tabId))}`
    );
    chrome.tabs.update(details.tabId, { url: checkingUrl }).catch(() => {});
    return;
  }

  // Background Cloud ML check for clean-looking URLs (zero blocking delay)
  evaluateUrlFull(targetUrl).then(async (res) => {
    if (res && res.blocked) {
      const checkId = await saveWarningPayload(res.payload);
      const warningUrl = chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(checkId)}`);
      chrome.tabs.update(details.tabId, { url: warningUrl }).catch(() => {});
    }
  }).catch(() => {});
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !msg.type) return false;

  if (msg.type === "CHECK_URL") {
    (async () => {
      const targetUrl = msg.url;
      const tabId = msg.tabId ?? (sender.tab ? sender.tab.id : -1);
      const res = await evaluateUrlFull(targetUrl);
      if (res.blocked) {
        const checkId = await saveWarningPayload(res.payload);
        sendResponse({ action: "BLOCK", checkId });
      } else {
        if (tabId >= 0) {
          await grantOneTimeBypass(tabId, targetUrl);
        }
        sendResponse({
          action: "ALLOW",
          offlineFallback: Boolean(res.offlineFallback)
        });
      }
    })();
    return true;
  }

  if (msg.type === "GRANT_BYPASS") {
    (async () => {
      const tabId = msg.tabId ?? (sender.tab ? sender.tab.id : -1);
      if (tabId >= 0 && msg.url) {
        await grantOneTimeBypass(tabId, msg.url);
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (msg.type === "GET_WARNING_DATA") {
    (async () => {
      const payload = await getWarningPayload(msg.checkId);
      sendResponse({ payload });
    })();
    return true;
  }

  if (msg.type === "DOM_PHISHING_DETECTED") {
    (async () => {
      const tabId = sender.tab ? sender.tab.id : -1;
      const targetUrl = (sender.tab && sender.tab.url) || msg.url || "";
      if (tabId < 0 || !targetUrl || isIgnoredUrl(targetUrl)) {
        sendResponse({ ok: false });
        return;
      }

      // Respect explicit 1-time bypass if user already chose "Vẫn truy cập" for this tab
      if (await consumeOneTimeBypass(tabId, targetUrl)) {
        sendResponse({ ok: false, bypassed: true });
        return;
      }

      const payload = {
        targetUrl,
        verdict: "PHISHING",
        phishing_pct: 99.0,
        title: "Cảnh báo giả mạo giao diện đăng nhập (DOM Guard)",
        unicode_host: msg.host || targetUrl,
        punycode_host: msg.host || targetUrl,
        char_highlights: [],
        reasons: Array.isArray(msg.reasons) && msg.reasons.length > 0
          ? msg.reasons
          : ["Phát hiện biểu mẫu thu thập mật khẩu/OTP bất thường trong nội dung trang."],
        source: "DOM Guard (HTML/iframe)"
      };

      await appendHistory({
        url: targetUrl,
        host: msg.host || targetUrl,
        verdict: "PHISHING",
        source: "DOM Guard",
        phishing_pct: 99.0
      });

      const checkId = await saveWarningPayload(payload);
      const warningUrl = chrome.runtime.getURL(`warning.html?id=${encodeURIComponent(checkId)}`);
      chrome.tabs.update(tabId, { url: warningUrl }).catch(() => {});
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (msg.type === "GET_POPUP_STATUS") {
    (async () => {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const rawUrl = (activeTab && activeTab.url) || "";
      let host = "Trang hệ thống";
      let tabState = "INTERNAL";

      if (rawUrl.startsWith(chrome.runtime.getURL("warning.html"))) {
        host = "Liên kết bị chặn";
        tabState = "BLOCKED";
      } else if (rawUrl.startsWith(chrome.runtime.getURL("checking.html"))) {
        host = "Đang kiểm tra...";
        tabState = "CHECKING";
      } else if (!isIgnoredUrl(rawUrl)) {
        try {
          host = new URL(rawUrl).hostname || rawUrl;
          tabState = "SAFE";
        } catch (_e) {
          host = rawUrl;
          tabState = "INTERNAL";
        }
      }

      const data = await chrome.storage.local.get(["scanHistory"]);
      const list = Array.isArray(data.scanHistory) ? data.scanHistory : [];
      const blockedCount = list.filter((item) => item && item.verdict === "PHISHING").length;

      sendResponse({ host, tabState, blockedCount });
    })();
    return true;
  }

  return false;
});
