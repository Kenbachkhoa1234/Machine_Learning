"""Generic Two-Way IDNA, Mixed-Script Unicode Guard (UTS #39), Open-Redirect & RFC 3986 Normalizer.

Zero hardcoded brand lists or domain allowlists: relies purely on generic Unicode script
boundaries, confusable character properties, IDNA validation, and URI parsing rules.
"""

import ipaddress
import re
import unicodedata
from urllib.parse import unquote_plus, urlsplit, urlunsplit

# Generic Unicode UTS #39 confusable characters (Greek, Cyrillic, IPA, Phonetic, Roman numerals) -> ASCII skeleton
CONFUSABLE_MAP = {
    # Greek lowercase & uppercase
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
    # Cyrillic lowercase & uppercase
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
    # IPA, Latin Extended & Roman Numeral lookalikes (UTS #39)
    "\u0251": "a",  # IPA ɑ
    "\u0261": "g",  # IPA ɡ
    "\u0131": "i",  # dotless ı
    "\u0269": "i",  # IPA ɩ
    "\u026a": "i",  # IPA ɪ
    "\u029f": "l",  # small cap ʟ
    "\u0274": "n",  # small cap ɴ
    "\u0280": "r",  # small cap ʀ
    "\u028f": "y",  # small cap ʏ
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
    "\u217c": "l",  # Roman numeral fifty ⅼ
    "\u2160": "i",  # Roman numeral one Ⅰ
    "\u00df": "ss", # sharp s ß
}

ZERO_WIDTH_CHARS = {
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\ufeff", "\u00ad", "\u2060"
}
ASCII_CTRL_WHITESPACE_RE = re.compile(r"[\x00-\x20]+")

DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")
BENIGN_ANCHOR_RE = re.compile(r"^[A-Za-z0-9_\-]{1,24}$")
OPEN_REDIRECT_PARAM_RE = re.compile(
    r"(?:^|[?&])(?:url|redirect|redirect_uri|redirect_url|redir|next|continue|continueurl|return|returnurl|return_to|goto|dest|destination|target|out|view|uri|callback|q|u)=([^&#]*)",
    re.IGNORECASE,
)
EXTERNAL_SCHEME_HEAD_RE = re.compile(r"^[\s+]*(?:https?:|[\\/]{2})", re.IGNORECASE)
INJECTION_PATTERN_RE = re.compile(
    r"(?:<script|onerror\s*=|onload\s*=|javascript:|'\s*or\s*'1'\s*=\s*'1|union\s+select)",
    re.IGNORECASE,
)
FILE_LIKE_TLDS = (".zip", ".mov")

MULTI_PART_PUBLIC_SUFFIXES = (
    ".com.vn", ".edu.vn", ".gov.vn", ".net.vn", ".org.vn", ".info.vn", ".ac.vn",
    ".co.uk", ".org.uk", ".ac.uk", ".gov.uk",
    ".com.au", ".gov.au", ".edu.au", ".com.br", ".co.jp", ".co.kr", ".com.sg",
)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except (ValueError, TypeError):
        return False


def _extract_etld_plus_1(host: str) -> tuple[str, str]:
    """Return (sld_label, etld_plus_1) handling multi-part ccTLDs."""
    h = host.strip(".").lower()
    if not h or _is_ip_literal(h):
        return h, h
    for suf in MULTI_PART_PUBLIC_SUFFIXES:
        if h.endswith(suf):
            prefix = h[: -len(suf)].strip(".")
            if not prefix:
                return "", h
            sld = prefix.split(".")[-1]
            return sld, f"{sld}{suf}"
    parts = h.split(".")
    if len(parts) >= 2:
        return parts[-2], f"{parts[-2]}.{parts[-1]}"
    return h, h


def _multi_unquote(text: str, rounds: int = 3) -> str:
    cur = text
    for _ in range(rounds):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _classify_char_script(ch: str) -> tuple[str, str]:
    """Return (script_group, unicode_name) separating ASCII Latin from Extended/IPA Latin."""
    if ch in ZERO_WIDTH_CHARS:
        return "ZERO_WIDTH", unicodedata.name(ch, "ZERO WIDTH CHAR")
    cp = ord(ch)
    if cp <= 127:
        if ch.isalpha():
            return "LATIN", f"ASCII LATIN '{ch}'"
        return "ASCII_SYMBOL", "ASCII"
    name = unicodedata.name(ch, "UNKNOWN")
    if 0x0250 <= cp <= 0x02AF or 0x1D00 <= cp <= 0x1DBF:
        return "IPA_SPOOF", name
    first_word = name.split()[0] if name else "UNKNOWN"
    if first_word == "LATIN":
        return "LATIN_EXT", name
    if first_word in {"GREEK", "CYRILLIC", "ARABIC", "HEBREW", "HAN", "HIRAGANA", "KATAKANA"}:
        return first_word, name
    return "OTHER_NON_ASCII", name


def _to_skeleton(hostname: str) -> str:
    """Fold confusable characters and diacritics into an ASCII Latin skeleton."""
    out = []
    for ch in hostname.lower():
        if ch in ZERO_WIDTH_CHARS:
            continue
        if ch in CONFUSABLE_MAP:
            out.append(CONFUSABLE_MAP[ch])
            continue
        decomposed = unicodedata.normalize("NFKD", ch)
        ascii_only = "".join(c for c in decomposed if ord(c) < 128)
        out.append(ascii_only if ascii_only else ch)
    return "".join(out)


def _has_external_open_redirect(query: str, source_punycode_host: str) -> bool:
    """Return True if query redirects to an external domain (allows generic HTTPS same-root OAuth)."""
    if not query:
        return False
    decoded_query = _multi_unquote(query, rounds=3)
    src_reg = _extract_etld_plus_1(source_punycode_host)[1] if source_punycode_host else ""

    for m in OPEN_REDIRECT_PARAM_RE.finditer("?" + decoded_query):
        raw_val = m.group(1)
        if not EXTERNAL_SCHEME_HEAD_RE.match(raw_val):
            continue
        target_val = raw_val.lstrip(" \t+")
        if target_val.lower().startswith("https://") and "\\" not in target_val and "@" not in target_val:
            try:
                tp = urlsplit(target_val)
                thost = (tp.hostname or "").strip().lower()
                tport = tp.port
                if (
                    thost
                    and tport in (None, 443)
                    and _extract_etld_plus_1(thost)[1] == src_reg
                    and not (tp.query and OPEN_REDIRECT_PARAM_RE.search("?" + tp.query))
                    and not INJECTION_PATTERN_RE.search(_multi_unquote(target_val, rounds=2))
                ):
                    continue
            except ValueError:
                return True
        return True
    return False


def analyze_url_homograph(url: str) -> dict:
    """Inspect URL using generic 2-way IDNA, mixed-script Unicode rules, and RFC 3986 normalization."""
    raw = str(url).strip()
    compact_lower = ASCII_CTRL_WHITESPACE_RE.sub("", raw).lower()

    if compact_lower.startswith(DANGEROUS_SCHEMES):
        scheme_used = compact_lower.split(":", 1)[0]
        return {
            "raw_hostname": "",
            "display_hostname": f"({scheme_used}: payload)",
            "unicode_hostname": "",
            "punycode_hostname": f"({scheme_used}-uri)",
            "normalized_url_for_ml": raw,
            "scheme": scheme_used,
            "subdomain": "(none)",
            "root_domain": f"({scheme_used}: payload)",
            "path": raw.split(":", 1)[-1][:120] or "/",
            "query": "(none)",
            "fragment": "(none)",
            "dangerous_scheme": scheme_used,
            "has_backslash_confusion": False,
            "has_open_redirect": False,
            "suspicious_file_tld": False,
            "verified_official_context": False,
            "case_spoof_indices": [],
            "scripts": [],
            "mixed_labels": [],
            "has_greek": False,
            "has_cyrillic": False,
            "has_zero_width": any(c in ZERO_WIDTH_CHARS for c in raw),
            "has_non_ascii": any(ord(c) > 127 for c in raw),
            "is_punycode": False,
            "is_mixed_script": False,
            "skeleton_hostname": "",
            "spoofed_brand": None,
            "typosquat_reason": None,
            "homograph_risk": "HIGH",
            "suspicious_chars": [],
            "char_xray": [],
        }

    authority_part = raw.split("?", 1)[0].split("#", 1)[0]
    if "://" in authority_part:
        authority_part = authority_part.split("://", 1)[1]
    authority_head = authority_part.split("/", 1)[0]
    has_backslash_confusion = "\\" in authority_head

    has_explicit_scheme = "://" in raw
    parse_target = raw.replace("\\", "/") if has_backslash_confusion else raw
    parse_target = parse_target if "://" in parse_target else "//" + parse_target

    port_num: int | None = None
    invalid_port = False
    try:
        parsed = urlsplit(parse_target)
        scheme = (parsed.scheme or "").lower()
        raw_hostname = (parsed.hostname or "").strip().lower()
        path = parsed.path or ""
        query = parsed.query or ""
        fragment = parsed.fragment or ""
        userinfo = ""
        if parsed.username:
            userinfo = parsed.username
            if parsed.password:
                userinfo += f":{parsed.password}"
            userinfo += "@"
        try:
            port_num = parsed.port
            port_str = f":{port_num}" if port_num else ""
        except ValueError:
            invalid_port = True
            port_str = ""
    except (ValueError, TypeError):
        scheme, raw_hostname, path, query, fragment, userinfo, port_str = "", "", "", "", "", "", ""

    suspicious_file_tld = raw_hostname.endswith(FILE_LIKE_TLDS)

    clean_for_idna = "".join(c for c in raw_hostname if c not in ZERO_WIDTH_CHARS)
    punycode_host = clean_for_idna
    unicode_host = raw_hostname
    idna_error = False

    if clean_for_idna:
        if "xn--" in clean_for_idna:
            try:
                decoded = clean_for_idna.encode("ascii").decode("idna")
                unicode_host = decoded
                punycode_host = clean_for_idna
            except Exception:
                idna_error = True
        else:
            try:
                punycode_host = clean_for_idna.encode("idna").decode("ascii")
            except Exception:
                idna_error = True

    has_open_redirect = _has_external_open_redirect(query, punycode_host)
    has_injection = bool(INJECTION_PATTERN_RE.search(_multi_unquote(raw, rounds=2)))
    if not scheme:
        scheme = "http"

    # Generic RFC 3986 normalization (no domain/TLD hardcoding):
    # lowercase scheme/host and strip benign #anchor (preserve '/' so *.web.app/ phishing signals remain intact)
    if raw_hostname and has_explicit_scheme:
        host_netloc = f"[{punycode_host}]" if ":" in punycode_host else punycode_host
        netloc_for_ml = f"{userinfo}{host_netloc}{port_str}"
        kept_frag = "" if (not fragment or BENIGN_ANCHOR_RE.match(fragment)) else fragment
        normalized_url = urlunsplit((scheme, netloc_for_ml, path, query, kept_frag))
    else:
        normalized_url = raw

    skeleton_host = _to_skeleton(unicode_host)
    display_host = unicode_host

    char_xray = []
    suspicious_chars = []
    all_scripts = set()
    has_zero_width = False
    has_confusable = False

    for idx, ch in enumerate(display_host):
        script, uname = _classify_char_script(ch)
        if script == "ZERO_WIDTH":
            has_zero_width = True
        if script not in {"ASCII_SYMBOL"}:
            all_scripts.add(script)

        lookalike = CONFUSABLE_MAP.get(ch)
        if lookalike:
            has_confusable = True
        is_non_latin_risk = script in {"GREEK", "CYRILLIC", "ZERO_WIDTH", "IPA_SPOOF", "OTHER_NON_ASCII"}
        if is_non_latin_risk or ord(ch) > 127:
            suspicious_chars.append({
                "index": idx,
                "char": ch,
                "codepoint": f"U+{ord(ch):04X}",
                "script": script,
                "unicode_name": uname,
                "lookalike_latin": lookalike,
            })

        char_xray.append({
            "char": ch,
            "codepoint": f"U+{ord(ch):04X}",
            "script": script,
            "unicode_name": uname,
            "lookalike_latin": lookalike,
            "flagged": is_non_latin_risk,
        })

    mixed_labels = []
    for label in unicode_host.split("."):
        label_scripts = {
            _classify_char_script(c)[0]
            for c in label
            if _classify_char_script(c)[0] not in {"ASCII_SYMBOL"}
        }
        # Generic mixed-script rule: mixing ASCII LATIN with another script (Greek/Cyrillic/IPA/Other)
        # or mixing LATIN_EXT with LATIN on generic ASCII commercial TLDs
        if len(label_scripts - {"LATIN_EXT"}) > 1 or (
            "LATIN_EXT" in label_scripts
            and "LATIN" in label_scripts
            and unicode_host.endswith((".com", ".org", ".net", ".io", ".co", ".app", ".dev"))
        ):
            mixed_labels.append({"label": label, "scripts": sorted(label_scripts)})

    if mixed_labels:
        for c_item in char_xray:
            if c_item["script"] == "LATIN_EXT":
                c_item["flagged"] = True

    has_greek = "GREEK" in all_scripts
    has_cyrillic = "CYRILLIC" in all_scripts
    is_mixed_script = len(mixed_labels) > 0 or (len(all_scripts - {"ASCII_SYMBOL", "LATIN_EXT"}) > 1)
    has_non_ascii = any(ord(c) > 127 for c in unicode_host)
    is_punycode = "xn--" in punycode_host

    # Purely generic risk grading (no brand/domain list):
    # - HIGH: Zero-Width, invalid IDNA, invalid port, dangerous URI, backslash, open-redirect, .zip/.mov,
    #         or mixed-script (especially with UTS #39 confusables)
    # - NOTICE: Single-script Punycode/non-ASCII IDN (e.g. whole-script Cyrillic) — flagged as notice, ML decides
    if (
        has_zero_width
        or idna_error
        or invalid_port
        or has_backslash_confusion
        or has_open_redirect
        or has_injection
        or suspicious_file_tld
        or (is_mixed_script and (has_confusable or len(mixed_labels) > 0))
    ):
        homograph_risk = "HIGH"
    elif has_non_ascii or is_punycode:
        homograph_risk = "NOTICE"
    else:
        homograph_risk = "NONE"

    parts = [p for p in display_host.split(".") if p]
    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else display_host

    return {
        "raw_hostname": raw_hostname,
        "display_hostname": display_host,
        "unicode_hostname": unicode_host,
        "punycode_hostname": punycode_host,
        "normalized_url_for_ml": normalized_url,
        "scheme": scheme or "(none)",
        "subdomain": subdomain or "(none)",
        "root_domain": root_domain or "(none)",
        "path": path or "/",
        "query": query or "(none)",
        "fragment": fragment or "(none)",
        "dangerous_scheme": None,
        "has_backslash_confusion": has_backslash_confusion,
        "has_open_redirect": has_open_redirect,
        "suspicious_file_tld": suspicious_file_tld,
        "verified_official_context": False,
        "case_spoof_indices": [],
        "scripts": sorted(all_scripts),
        "mixed_labels": mixed_labels,
        "has_greek": has_greek,
        "has_cyrillic": has_cyrillic,
        "has_zero_width": has_zero_width,
        "has_non_ascii": has_non_ascii,
        "is_punycode": is_punycode,
        "is_mixed_script": is_mixed_script,
        "skeleton_hostname": skeleton_host,
        "spoofed_brand": None,
        "typosquat_reason": None,
        "homograph_risk": homograph_risk,
        "suspicious_chars": suspicious_chars,
        "char_xray": char_xray,
    }
