/*
 * Local Tier-1 Guard (JavaScript / Chrome & Edge MV3)
 * Port of homograph_guard.py: RFC 3492 Punycode decode, UTS #39 confusables,
 * mixed-script Greek/Cyrillic/IPA detection, Zero-Width, ASCII brand spoof,
 * dangerous schemes (javascript:/data:/vbscript:/file:), userinfo@, open-redirect.
 */

(function (global) {
  "use strict";

  const CONFUSABLE_MAP = {
    // Greek lowercase & uppercase
    "\u03b1": "a", "\u0391": "a",
    "\u03b2": "b", "\u0392": "b",
    "\u03b5": "e", "\u0395": "e",
    "\u03b6": "z", "\u0396": "z",
    "\u03b7": "n", "\u0397": "h",
    "\u03b9": "i", "\u0399": "i",
    "\u03ba": "k", "\u039a": "k",
    "\u03bc": "m", "\u039c": "m",
    "\u03bd": "v", "\u039d": "n",
    "\u03bf": "o", "\u039f": "o",
    "\u03c1": "p", "\u03a1": "p",
    "\u03c2": "c", "\u03c3": "s",
    "\u03c4": "t", "\u03a4": "t",
    "\u03c5": "u", "\u03a5": "y",
    "\u03c7": "x", "\u03a7": "x",
    // Cyrillic lowercase & uppercase
    "\u0430": "a", "\u0410": "a",
    "\u0432": "b", "\u0412": "b",
    "\u0435": "e", "\u0415": "e",
    "\u0454": "e", "\u0404": "e",
    "\u0456": "i", "\u0406": "i",
    "\u0457": "i", "\u0407": "i",
    "\u0458": "j", "\u0408": "j",
    "\u043a": "k", "\u041a": "k",
    "\u04cf": "l", "\u04c0": "l",
    "\u043c": "m", "\u041c": "m",
    "\u043d": "h", "\u041d": "h",
    "\u043e": "o", "\u041e": "o",
    "\u0440": "p", "\u0420": "p",
    "\u0441": "c", "\u0421": "c",
    "\u0442": "t", "\u0422": "t",
    "\u0443": "y", "\u0423": "y",
    "\u0445": "x", "\u0425": "x",
    "\u0455": "s", "\u0405": "s",
    "\u04bb": "h", "\u04ba": "h",
    "\u0501": "d", "\u0500": "d",
    "\u051b": "q", "\u051a": "q",
    "\u051d": "w", "\u051c": "w",
    // IPA, Latin Extended & Roman Numeral lookalikes
    "\u0251": "a",
    "\u0261": "g",
    "\u0131": "i",
    "\u0269": "i",
    "\u026a": "i",
    "\u029f": "l",
    "\u0274": "n",
    "\u0280": "r",
    "\u028f": "y",
    "\u1d00": "a",
    "\u1d04": "c",
    "\u1d05": "d",
    "\u1d07": "e",
    "\u1d0f": "o",
    "\u1d18": "p",
    "\u1d1b": "t",
    "\u1d1c": "u",
    "\u1d20": "v",
    "\u1d21": "w",
    "\u1d22": "z",
    "\u217c": "l",
    "\u2160": "i",
    "\u00df": "ss"
  };

  const ZERO_WIDTH_SET = new Set([
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff", "\u00ad", "\u2060"
  ]);

  const DANGEROUS_SCHEMES = ["javascript:", "data:", "vbscript:", "file:"];
  const FILE_LIKE_TLDS = [".zip", ".mov"];
  const MULTI_PART_PUBLIC_SUFFIXES = [
    ".com.vn", ".edu.vn", ".gov.vn", ".net.vn", ".org.vn", ".info.vn", ".ac.vn",
    ".co.uk", ".org.uk", ".ac.uk", ".gov.uk",
    ".com.au", ".gov.au", ".edu.au", ".com.br", ".co.jp", ".co.kr", ".com.sg"
  ];

  const PROTECTED_BRANDS = [
    "google.com", "youtube.com", "gmail.com", "facebook.com", "instagram.com",
    "whatsapp.com", "paypal.com", "apple.com", "icloud.com", "microsoft.com", "microsoftonline.com",
    "office.com", "live.com", "amazon.com", "netflix.com", "github.com",
    "linkedin.com", "twitter.com", "x.com", "binance.com", "coinbase.com",
    "cloudflare.com", "discord.com", "telegram.org", "steampowered.com", "openai.com",
    "kaggle.com", "canva.com", "wikipedia.org",
    "vietcombank.com.vn", "techcombank.com", "bidv.com.vn", "mbbank.com.vn",
    "acb.com.vn", "tpb.vn", "momo.vn", "zalopay.vn", "zalo.me", "shopee.vn",
    "tiki.vn", "lazada.vn"
  ];

  const OPEN_REDIRECT_PARAM_RE = /(?:^|[?&])(?:url|redirect|redirect_uri|redirect_url|redir|next|continue|continueurl|return|returnurl|return_to|goto|dest|destination|target|out|view|uri|callback|q|u)=([^&#]*)/gi;
  const EXTERNAL_SCHEME_HEAD_RE = /^[\s+]*(?:https?:|[\\/]{2})/i;
  const INJECTION_PATTERN_RE = /(?:<script|onerror\s*=|onload\s*=|javascript:|'\s*or\s*'1'\s*=\s*'1|union\s+select)/i;

  const SCRIPT_LABEL_VI = {
    GREEK: "Hy Lạp (Greek)",
    CYRILLIC: "Kirin (Cyrillic)",
    LATIN: "Latin",
    LATIN_EXT: "Latin mở rộng có dấu",
    IPA_SPOOF: "Ký tự phiên âm IPA",
    ASCII_SPOOF: "ASCII đồng hình",
    OTHER_NON_ASCII: "Ký tự đặc biệt ngoài ASCII",
    ZERO_WIDTH: "Ký tự ẩn (Zero-Width)"
  };

  // --- RFC 3492 Punycode Decoder ---
  function decodePunycodeLabel(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128;
    let n = initialN, i = 0, bias = initialBias;
    const output = [];
    const basicEnd = input.lastIndexOf("-");
    let idx = 0;

    if (basicEnd > 0) {
      for (let j = 0; j < basicEnd; j++) {
        const c = input.charCodeAt(j);
        if (c >= 0x80) return null;
        output.push(c);
      }
      idx = basicEnd + 1;
    }

    function adapt(delta, numPoints, firstTime) {
      delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      let k = 0;
      while (delta > ((base - tMin) * tMax) >> 1) {
        delta = Math.floor(delta / (base - tMin));
        k += base;
      }
      return Math.floor(k + ((base - tMin + 1) * delta) / (delta + skew));
    }

    function digitToBasic(code) {
      if (code - 48 < 10) return code - 22;
      if (code - 65 < 26) return code - 65;
      if (code - 97 < 26) return code - 97;
      return base;
    }

    while (idx < input.length) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) return null;
        const digit = digitToBasic(input.charCodeAt(idx++));
        if (digit >= base) return null;
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const outLen = output.length + 1;
      bias = adapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      output.splice(i++, 0, n);
    }

    try {
      return String.fromCodePoint(...output);
    } catch (_e) {
      return null;
    }
  }

  function punycodeHostToUnicode(host) {
    if (!host || !host.includes("xn--")) return { unicode: host, error: false };
    let error = false;
    const decodedLabels = host.split(".").map((label) => {
      const lower = label.toLowerCase();
      if (lower.startsWith("xn--")) {
        const dec = decodePunycodeLabel(lower.slice(4));
        if (dec === null) {
          error = true;
          return label;
        }
        return dec;
      }
      return label;
    });
    return { unicode: decodedLabels.join("."), error };
  }

  function isIpLiteral(host) {
    if (!host) return false;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      return host.split(".").every((n) => Number(n) >= 0 && Number(n) <= 255);
    }
    return host.includes(":");
  }

  function extractEtldPlus1(host) {
    const h = (host || "").replace(/^\.+|\.+$/g, "").toLowerCase();
    if (!h || isIpLiteral(h)) return [h, h];
    for (const suf of MULTI_PART_PUBLIC_SUFFIXES) {
      if (h.endsWith(suf)) {
        const prefix = h.slice(0, h.length - suf.length).replace(/^\.+|\.+$/g, "");
        if (!prefix) return ["", h];
        const parts = prefix.split(".");
        const sld = parts[parts.length - 1];
        return [sld, `${sld}${suf}`];
      }
    }
    const parts = h.split(".");
    if (parts.length >= 2) {
      const sld = parts[parts.length - 2];
      return [sld, `${sld}.${parts[parts.length - 1]}`];
    }
    return [h, h];
  }

  const BRAND_SPECS = PROTECTED_BRANDS.map((b) => {
    const [sld, reg] = extractEtldPlus1(b);
    return { brand: b, sld, reg, dotBrand: `.${b}` };
  });

  function damerauLevenshtein1(a, b) {
    if (a === b || Math.abs(a.length - b.length) > 1) return false;
    if (a.length === b.length) {
      const diffs = [];
      for (let i = 0; i < a.length; i++) {
        if (a[i] !== b[i]) diffs.push(i);
      }
      if (diffs.length === 1) return true;
      if (
        diffs.length === 2 &&
        diffs[1] === diffs[0] + 1 &&
        a[diffs[0]] === b[diffs[1]] &&
        a[diffs[1]] === b[diffs[0]]
      ) {
        return true;
      }
      return false;
    }
    const [longer, shorter] = a.length > b.length ? [a, b] : [b, a];
    let i = 0, j = 0, diffs = 0;
    while (i < longer.length && j < shorter.length) {
      if (longer[i] !== shorter[j]) {
        diffs++;
        if (diffs > 1) return false;
        i++;
      } else {
        i++;
        j++;
      }
    }
    return true;
  }

  function detectAsciiTyposquat(rawCaseHost, punycodeHost) {
    if (!punycodeHost || punycodeHost.includes("xn--") || isIpLiteral(punycodeHost)) {
      return { brand: null, reason: null, indices: new Set() };
    }
    for (const spec of BRAND_SPECS) {
      if (punycodeHost === spec.brand || punycodeHost.endsWith(spec.dotBrand)) {
        return { brand: null, reason: null, indices: new Set() };
      }
    }

    const caseIndices = new Set();
    let offset = 0;
    for (const label of rawCaseHost.split(".")) {
      if (label.includes("I") && /[a-z]/.test(label)) {
        const folded = label.replace(/I/g, "l").toLowerCase();
        for (const spec of BRAND_SPECS) {
          if (folded === spec.sld) {
            for (let idx = 0; idx < label.length; idx++) {
              if (label[idx] === "I") caseIndices.add(offset + idx);
            }
            return {
              brand: spec.brand,
              reason: "Thay chữ 'l' thường bằng chữ 'I' hoa (ASCII Homoglyph)",
              indices: caseIndices
            };
          }
        }
      }
      offset += label.length + 1;
    }

    const [sld, regDomain] = extractEtldPlus1(punycodeHost);
    if (!sld) return { brand: null, reason: null, indices: new Set() };

    const foldedSld = sld
      .replace(/0/g, "o")
      .replace(/1/g, "l")
      .replace(/rn/g, "m")
      .replace(/vv/g, "w");
    if (foldedSld !== sld) {
      for (const spec of BRAND_SPECS) {
        if (foldedSld === spec.sld) {
          if (regDomain.endsWith(spec.reg.slice(spec.sld.length)) || spec.sld.length >= 5) {
            return {
              brand: spec.brand,
              reason: "Giả mạo thị giác bằng cụm ký tự ASCII tương tự (rn→m / 0→o / 1→l / vv→w)",
              indices: new Set()
            };
          }
        }
      }
    }

    for (const spec of BRAND_SPECS) {
      if (spec.sld.length >= 4 && damerauLevenshtein1(regDomain, spec.brand)) {
        return {
          brand: spec.brand,
          reason: "Sai lệch 1 ký tự so với tên miền thương hiệu gốc (Typosquatting)",
          indices: new Set()
        };
      }
    }

    return { brand: null, reason: null, indices: new Set() };
  }

  function matchProtectedBrand(skeletonHost, punycodeHost) {
    if (!skeletonHost) return null;
    const [, skelReg] = extractEtldPlus1(skeletonHost);
    const [, punyReg] = extractEtldPlus1(punycodeHost);
    for (const spec of BRAND_SPECS) {
      const skelMatch = skeletonHost === spec.brand || skeletonHost.endsWith(spec.dotBrand) || skelReg === spec.brand;
      const realMatch = punycodeHost === spec.brand || punycodeHost.endsWith(spec.dotBrand) || punyReg === spec.brand;
      if (skelMatch && !realMatch) return spec.brand;
    }
    return null;
  }

  function multiUnquote(text, rounds = 3) {
    let cur = text;
    for (let r = 0; r < rounds; r++) {
      try {
        const nxt = decodeURIComponent(cur.replace(/\+/g, " "));
        if (nxt === cur) break;
        cur = nxt;
      } catch (_e) {
        break;
      }
    }
    return cur;
  }

  function classifyCharScript(ch) {
    if (ZERO_WIDTH_SET.has(ch)) return "ZERO_WIDTH";
    const cp = ch.codePointAt(0);
    if (cp <= 127) {
      return /[A-Za-z]/.test(ch) ? "LATIN" : "ASCII_SYMBOL";
    }
    if ((cp >= 0x0250 && cp <= 0x02af) || (cp >= 0x1d00 && cp <= 0x1dbf)) return "IPA_SPOOF";
    if ((cp >= 0x0370 && cp <= 0x03ff) || (cp >= 0x1f00 && cp <= 0x1fff)) return "GREEK";
    if ((cp >= 0x0400 && cp <= 0x052f) || (cp >= 0x2de0 && cp <= 0x2dff) || (cp >= 0xa640 && cp <= 0xa69f)) return "CYRILLIC";
    if ((cp >= 0x00c0 && cp <= 0x024f) || (cp >= 0x1e00 && cp <= 0x1eff)) return "LATIN_EXT";
    if (cp >= 0x0600 && cp <= 0x06ff) return "ARABIC";
    if (cp >= 0x0590 && cp <= 0x05ff) return "HEBREW";
    if ((cp >= 0x4e00 && cp <= 0x9fff) || (cp >= 0x3040 && cp <= 0x30ff)) return "CJK";
    return "OTHER_NON_ASCII";
  }

  function toSkeleton(hostname) {
    let out = "";
    for (const ch of hostname.toLowerCase()) {
      if (ZERO_WIDTH_SET.has(ch)) continue;
      if (CONFUSABLE_MAP[ch]) {
        out += CONFUSABLE_MAP[ch];
        continue;
      }
      const nfkd = ch.normalize("NFKD");
      let ascii = "";
      for (const c of nfkd) {
        if (c.codePointAt(0) < 128) ascii += c;
      }
      out += ascii || ch;
    }
    return out;
  }

  function hasExternalOpenRedirect(query, sourcePunycodeHost) {
    if (!query) return false;
    const decodedQuery = multiUnquote(query, 3);
    const srcReg = sourcePunycodeHost ? extractEtldPlus1(sourcePunycodeHost)[1] : "";
    OPEN_REDIRECT_PARAM_RE.lastIndex = 0;

    let match;
    while ((match = OPEN_REDIRECT_PARAM_RE.exec("?" + decodedQuery)) !== null) {
      const rawVal = match[1] || "";
      if (!EXTERNAL_SCHEME_HEAD_RE.test(rawVal)) continue;
      const targetVal = rawVal.replace(/^[ \t+]+/, "");
      if (targetVal.toLowerCase().startsWith("https://") && !targetVal.includes("\\") && !targetVal.includes("@")) {
        try {
          const tp = new URL(targetVal);
          const thost = (tp.hostname || "").trim().toLowerCase();
          const tport = tp.port;
          const sameRoot = thost && (!tport || tport === "443") && extractEtldPlus1(thost)[1] === srcReg;
          const nestedRedirect = tp.search && OPEN_REDIRECT_PARAM_RE.test("?" + tp.search.slice(1));
          OPEN_REDIRECT_PARAM_RE.lastIndex = 0;
          const hasInj = INJECTION_PATTERN_RE.test(multiUnquote(targetVal, 2));
          if (sameRoot && !nestedRedirect && !hasInj) continue;
        } catch (_e) {
          return true;
        }
      }
      return true;
    }
    return false;
  }

  function analyzeUrlLocal(url) {
    const raw = String(url || "").trim();
    const compactLower = raw.replace(/[\x00-\x20]+/g, "").toLowerCase();

    for (const scheme of DANGEROUS_SCHEMES) {
      if (compactLower.startsWith(scheme)) {
        const schemeName = scheme.slice(0, -1);
        return {
          homograph_risk: "HIGH",
          verdict: "PHISHING",
          title: "Cảnh báo nguy hiểm (Local Guard)",
          dangerous_scheme: schemeName,
          unicode_host: `(${schemeName}: payload)`,
          punycode_host: `(${schemeName}-uri)`,
          char_highlights: [],
          spoofed_brand: null,
          reasons: [
            `Sử dụng giao thức URI thực thi hoặc nhúng nội dung trực tiếp không an toàn (${schemeName}:).`
          ]
        };
      }
    }

    let authorityPart = raw.split("?", 1)[0].split("#", 1)[0];
    if (authorityPart.includes("://")) {
      authorityPart = authorityPart.split("://", 2)[1];
    }
    const authorityHead = authorityPart.split("/", 1)[0];
    const hasBackslashConfusion = authorityHead.includes("\\");
    const parseTarget = (hasBackslashConfusion ? raw.replace(/\\/g, "/") : raw);
    const parseWithScheme = parseTarget.includes("://") ? parseTarget : `http://${parseTarget}`;

    let rawCaseHostname = "";
    let rawHostname = "";
    let query = "";
    let hasUserinfo = false;

    try {
      const parsed = new URL(parseWithScheme);
      const netloc = authorityHead;
      const hostSeg = netloc.includes("@") ? netloc.split("@").pop() : netloc;
      rawCaseHostname = hostSeg.split(":")[0].replace(/^\[|\]$/g, "");
      rawHostname = (parsed.hostname || "").replace(/^\[|\]$/g, "").toLowerCase();
      query = parsed.search ? parsed.search.slice(1) : "";
      hasUserinfo = Boolean(parsed.username || parsed.password || authorityHead.includes("@"));
    } catch (_e) {
      return {
        homograph_risk: "HIGH",
        verdict: "PHISHING",
        title: "Cảnh báo URL không hợp lệ (Local Guard)",
        unicode_host: raw,
        punycode_host: raw,
        char_highlights: [],
        spoofed_brand: null,
        reasons: ["Cấu trúc URL không hợp lệ hoặc bị làm rối."]
      };
    }

    const suspiciousFileTld = FILE_LIKE_TLDS.some((tld) => rawHostname.endsWith(tld));
    const hasZeroWidthInAuthority = Array.from(rawCaseHostname).some((c) => ZERO_WIDTH_SET.has(c));
    const cleanForIdna = Array.from(rawHostname).filter((c) => !ZERO_WIDTH_SET.has(c)).join("");

    let punycodeHost = cleanForIdna;
    let unicodeHost = rawHostname;
    let idnaError = false;

    if (cleanForIdna.includes("xn--")) {
      const dec = punycodeHostToUnicode(cleanForIdna);
      unicodeHost = dec.unicode;
      idnaError = dec.error;
    }

    const hasOpenRedirect = hasExternalOpenRedirect(query, punycodeHost);
    const hasInjection = INJECTION_PATTERN_RE.test(multiUnquote(raw, 2));
    const skeletonHost = toSkeleton(unicodeHost);

    let spoofedBrand = matchProtectedBrand(skeletonHost, punycodeHost);
    let typosquatReason = null;
    let caseSpoofIndices = new Set();

    if (!spoofedBrand) {
      const typo = detectAsciiTyposquat(rawCaseHostname, punycodeHost);
      if (typo.brand) {
        spoofedBrand = typo.brand;
        typosquatReason = typo.reason;
        caseSpoofIndices = typo.indices;
      }
    }

    const displayHost = (caseSpoofIndices.size > 0 || hasZeroWidthInAuthority) ? rawCaseHostname : unicodeHost;
    const charHighlights = [];
    const suspiciousChars = [];
    const allScripts = new Set();
    let hasZeroWidth = hasZeroWidthInAuthority;
    let hasConfusable = false;

    const chars = Array.from(displayHost);
    chars.forEach((ch, idx) => {
      const script = classifyCharScript(ch);
      const isCaseSpoof = caseSpoofIndices.has(idx);
      if (script === "ZERO_WIDTH") hasZeroWidth = true;
      if (script !== "ASCII_SYMBOL") allScripts.add(script);

      const lookalike = isCaseSpoof ? "l" : (CONFUSABLE_MAP[ch] || null);
      if (lookalike) hasConfusable = true;

      const isNonLatinRisk =
        ["GREEK", "CYRILLIC", "ZERO_WIDTH", "IPA_SPOOF", "OTHER_NON_ASCII"].includes(script) ||
        isCaseSpoof ||
        (script === "LATIN_EXT" && Boolean(spoofedBrand));

      if (isNonLatinRisk || ch.codePointAt(0) > 127) {
        suspiciousChars.push({
          char: ch,
          codepoint: `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`,
          script: isCaseSpoof ? "ASCII_SPOOF" : script,
          lookalike_latin: lookalike
        });
      }

      charHighlights.push({
        char: ch,
        flagged: isNonLatinRisk,
        script: isCaseSpoof ? "ASCII_SPOOF" : script
      });
    });

    const mixedLabels = [];
    for (const label of unicodeHost.split(".")) {
      const labelScripts = new Set();
      for (const c of Array.from(label)) {
        const s = classifyCharScript(c);
        if (s !== "ASCII_SYMBOL") labelScripts.add(s);
      }
      const nonExtScripts = Array.from(labelScripts).filter((s) => s !== "LATIN_EXT");
      const genericAsciiTld = [".com", ".org", ".net", ".io", ".co", ".app", ".dev"].some((t) =>
        unicodeHost.endsWith(t)
      );
      if (nonExtScripts.length > 1 || (labelScripts.has("LATIN_EXT") && labelScripts.has("LATIN") && genericAsciiTld)) {
        mixedLabels.push(label);
      }
    }

    if (mixedLabels.length > 0) {
      for (const item of charHighlights) {
        if (item.script === "LATIN_EXT") item.flagged = true;
      }
    }

    const nonAsciiExtScripts = Array.from(allScripts).filter(
      (s) => s !== "ASCII_SYMBOL" && s !== "LATIN_EXT"
    );
    const isMixedScript = mixedLabels.length > 0 || nonAsciiExtScripts.length > 1;
    const hasNonAscii = Array.from(unicodeHost).some((c) => c.codePointAt(0) > 127);
    const isPunycode = punycodeHost.includes("xn--");

    let homographRisk = "NONE";
    if (
      hasZeroWidth ||
      idnaError ||
      hasBackslashConfusion ||
      hasUserinfo ||
      hasOpenRedirect ||
      hasInjection ||
      suspiciousFileTld ||
      Boolean(spoofedBrand) ||
      (isMixedScript && (hasConfusable || mixedLabels.length > 0))
    ) {
      homographRisk = "HIGH";
    } else if (hasNonAscii || isPunycode) {
      homographRisk = "NOTICE";
    }

    const reasons = [];
    if (hasBackslashConfusion) {
      reasons.push("Phát hiện ký tự gạch chéo ngược ('\\') bất thường trong vùng định danh máy chủ.");
    }
    if (hasOpenRedirect) {
      reasons.push("Tham số truy vấn chứa đường dẫn chuyển hướng mở (Open Redirect) dẫn sang một địa chỉ bên ngoài.");
    }
    if (suspiciousFileTld) {
      reasons.push("Tên miền sử dụng đuôi mở rộng trùng với định dạng tệp tin (.zip / .mov).");
    }
    if (hasZeroWidth) {
      reasons.push("Phát hiện ký tự tàng hình (Zero-Width) chèn ẩn trong tên miền.");
    }
    if (typosquatReason && spoofedBrand) {
      reasons.push(`Phát hiện tên miền giả mạo thương hiệu '${spoofedBrand}': ${typosquatReason}.`);
    } else if (isMixedScript || spoofedBrand) {
      const nonLatin = suspiciousChars
        .filter((c) => c.script !== "ZERO_WIDTH")
        .slice(0, 4)
        .map((c) => `'${c.char}' (${SCRIPT_LABEL_VI[c.script] || c.script})`);
      const charNote = nonLatin.length ? `: ${nonLatin.join(", ")}` : "";
      const brandNote = spoofedBrand ? ` nhằm giả mạo '${spoofedBrand}'` : "";
      reasons.push(
        `Giả mạo tên miền quốc tế (IDN Homograph)${brandNote} — phát hiện ký tự đồng hình khác bảng mã${charNote} (tên miền thực tế: ${punycodeHost}).`
      );
    }
    if (hasUserinfo) {
      reasons.push("Đường dẫn chứa ký tự '@' trong vùng máy chủ có thể đánh lừa trình duyệt chuyển hướng sang đích khác.");
    }
    if (hasInjection) {
      reasons.push("URL chứa mẫu mã nhúng / tiêm nhiễm bất thường.");
    }

    return {
      homograph_risk: homographRisk,
      verdict: homographRisk === "HIGH" ? "PHISHING" : "UNKNOWN",
      title: homographRisk === "HIGH" ? "Cảnh báo nguy hiểm (Phishing)" : "Đang kiểm tra",
      unicode_host: displayHost,
      punycode_host: punycodeHost,
      char_highlights: charHighlights,
      spoofed_brand: spoofedBrand,
      is_punycode: isPunycode,
      is_mixed_script: isMixedScript,
      reasons: reasons.slice(0, 4)
    };
  }

  const SUSPICIOUS_KW_RE = /(?:login|signin|verify|verification|secure|account|banking|update|confirm|password|credential|wallet|suspend|alert|otp|auth)/i;

  function hasSuspiciousSignals(url) {
    try {
      const parsed = new URL(url);
      const scheme = (parsed.protocol || "").toLowerCase();
      const host = (parsed.hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
      const pathQuery = (parsed.pathname || "") + (parsed.search || "");
      const isIp = isIpLiteral(host);
      const hasSuspKw = SUSPICIOUS_KW_RE.test(host) || SUSPICIOUS_KW_RE.test(pathQuery);
      const subdomainCount = host && !isIp ? Math.max(0, host.split(".").length - 2) : 0;

      // IP trực tiếp + HTTP hoặc từ khóa nhạy cảm -> chặn ngay tại máy (< 1 ms)
      if (isIp && (scheme === "http:" || hasSuspKw)) {
        return {
          blockLocally: true,
          needsPreGate: true,
          reason: "Sử dụng trực tiếp địa chỉ IP kết hợp giao thức không mã hóa hoặc từ khóa đăng nhập nhạy cảm."
        };
      }

      // Cần dừng ở checking.html (0 bytes loaded) nếu có tín hiệu nghi ngờ cấu trúc
      const needsPreGate =
        scheme !== "https:" ||
        isIp ||
        subdomainCount >= 3 ||
        hasSuspKw ||
        /%[0-9a-fA-F]{2}/.test(parsed.pathname || "") ||
        Boolean(parsed.port) ||
        url.length > 90;

      return { blockLocally: false, needsPreGate, reason: null };
    } catch (_e) {
      return { blockLocally: false, needsPreGate: true, reason: null };
    }
  }

  global.GuardLocal = {
    analyzeUrlLocal,
    hasSuspiciousSignals,
    punycodeHostToUnicode
  };
})(typeof globalThis !== "undefined" ? globalThis : self);
