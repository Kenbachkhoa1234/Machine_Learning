"""Online domain context enrichment: RDAP domain age & live TLS certificate checks."""

from collections import OrderedDict
from datetime import datetime, timezone
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request

_CACHE_TTL_SECONDS = 3600
_NEGATIVE_CACHE_TTL_SECONDS = 60
_CACHE_MAX_ITEMS = 512
_NETWORK_TIMEOUT_SECONDS = 2.0

_MULTI_PART_PUBLIC_SUFFIXES = (
    ".com.vn", ".edu.vn", ".gov.vn", ".net.vn", ".org.vn", ".info.vn", ".ac.vn",
    ".co.uk", ".org.uk", ".ac.uk", ".gov.uk",
    ".com.au", ".gov.au", ".edu.au", ".com.br", ".co.jp", ".co.kr", ".com.sg", ".co.in",
)

_cache_lock = threading.Lock()
_context_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
_inflight_events: dict[str, threading.Event] = {}


def _is_ip_host(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _is_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _resolve_public_ips(hostname: str, port: int = 443) -> list[str]:
    """Resolve hostname and return unique IP strings only if every resolved IP is public."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []

    ips: list[str] = []
    seen: set[str] = set()
    for _, _, _, _, sockaddr in infos:
        ip_str = str(sockaddr[0]).split("%")[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return []
        if not _is_public_ip(ip_obj):
            return []
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)
    return ips


def _extract_etld_plus_1_for_rdap(host: str, fallback: str = "") -> str:
    """Derive eTLD+1 for RDAP, handling multi-part ccTLD public suffixes."""
    h = (host or fallback).lower().strip(".")
    if not h or _is_ip_host(h):
        return h
    for suf in _MULTI_PART_PUBLIC_SUFFIXES:
        if h.endswith(suf):
            prefix = h[: -len(suf)].strip(".")
            if prefix:
                sld = prefix.split(".")[-1]
                return f"{sld}{suf}"
            return h
    parts = h.split(".")
    if len(parts) >= 2:
        return f"{parts[-2]}.{parts[-1]}"
    return h


def _parse_iso_datetime(raw: str) -> datetime | None:
    if not raw:
        return None
    s = raw.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def probe_tls_certificate(hostname: str, timeout: float = _NETWORK_TIMEOUT_SECONDS) -> tuple[bool, int | None]:
    """Verify live TLS handshake on port 443 and return (is_valid, cert_age_days)."""
    if os.environ.get("DISABLE_NETWORK_ENRICHMENT") == "1":
        return False, None
    if not hostname or _is_ip_host(hostname):
        return False, None

    public_ips = _resolve_public_ips(hostname, 443)
    if not public_ips:
        return False, None

    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    try:
        with socket.create_connection((public_ips[0], 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
                if not cert:
                    return True, None
                not_before = cert.get("notBefore")
                if not not_before:
                    return True, None
                issued_at = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                age_days = max(0, (datetime.now(timezone.utc) - issued_at).days)
                return True, age_days
    except Exception:
        return False, None


def fetch_rdap_domain_age_days(etld_plus_1: str, timeout: float = _NETWORK_TIMEOUT_SECONDS) -> int | None:
    """Query public RDAP for domain registration date and return age in days."""
    if os.environ.get("DISABLE_NETWORK_ENRICHMENT") == "1":
        return None
    if not etld_plus_1 or _is_ip_host(etld_plus_1) or "." not in etld_plus_1:
        return None

    endpoints = [f"https://rdap.org/domain/{etld_plus_1}"]
    if etld_plus_1.endswith(".com"):
        endpoints.insert(0, f"https://rdap.verisign.com/com/v1/domain/{etld_plus_1}")
    elif etld_plus_1.endswith(".net"):
        endpoints.insert(0, f"https://rdap.verisign.com/net/v1/domain/{etld_plus_1}")

    for url in endpoints:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "URLSecurityChecker/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    continue
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        except urllib.error.HTTPError as http_err:
            if http_err.code == 404:
                return None
            continue
        except Exception:
            continue

        for event in data.get("events", []):
            if str(event.get("eventAction", "")).lower() == "registration":
                dt = _parse_iso_datetime(str(event.get("eventDate", "")))
                if dt:
                    return max(0, (datetime.now(timezone.utc) - dt).days)
    return None


def inspect_domain_context(punycode_host: str, etld_plus_1: str) -> dict:
    """Return cached RDAP + TLS reputation signals for a domain; safe offline fallback."""
    if os.environ.get("DISABLE_NETWORK_ENRICHMENT") == "1":
        return {"tls_valid": False, "tls_age_days": None, "domain_age_days": None, "is_established": False, "is_newly_registered": False}

    host_key = (punycode_host or "").lower().strip(".")
    etld_key = _extract_etld_plus_1_for_rdap(host_key, etld_plus_1)
    cache_key = f"{host_key}|{etld_key}"
    now = time.monotonic()

    wait_event: threading.Event | None = None
    own_event: threading.Event | None = None

    with _cache_lock:
        hit = _context_cache.get(cache_key)
        if hit and now < hit[0]:
            _context_cache.move_to_end(cache_key)
            return hit[1]
        if cache_key in _inflight_events:
            wait_event = _inflight_events[cache_key]
        else:
            own_event = threading.Event()
            _inflight_events[cache_key] = own_event

    if wait_event is not None:
        wait_event.wait(timeout=_NETWORK_TIMEOUT_SECONDS * 2 + 1.0)
        now_after = time.monotonic()
        with _cache_lock:
            hit = _context_cache.get(cache_key)
            if hit and now_after < hit[0]:
                _context_cache.move_to_end(cache_key)
                return hit[1]
        return {"tls_valid": False, "tls_age_days": None, "domain_age_days": None, "is_established": False, "is_newly_registered": False}

    try:
        tls_valid, tls_age_days = probe_tls_certificate(host_key)
        domain_age_days = fetch_rdap_domain_age_days(etld_key)

        result = {
            "tls_valid": tls_valid,
            "tls_age_days": tls_age_days,
            "domain_age_days": domain_age_days,
            "is_established": bool(tls_valid and domain_age_days is not None and domain_age_days >= 365),
            "is_newly_registered": bool(domain_age_days is not None and domain_age_days <= 30),
        }

        ttl = _NEGATIVE_CACHE_TTL_SECONDS if (not tls_valid and domain_age_days is None) else _CACHE_TTL_SECONDS
        expires_at = time.monotonic() + ttl

        with _cache_lock:
            _context_cache[cache_key] = (expires_at, result)
            _context_cache.move_to_end(cache_key)
            while len(_context_cache) > _CACHE_MAX_ITEMS:
                _context_cache.popitem(last=False)

        return result
    finally:
        with _cache_lock:
            _inflight_events.pop(cache_key, None)
        if own_event is not None:
            own_event.set()
