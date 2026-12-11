"""Phishing link defanger, URL sanitization tool, and malicious pattern detector."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import re
import socket
import sys
import urllib.parse
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import (
    is_public_ip,
    is_public_ipv4,
    is_valid_ipv4,
    redact_public_ips,
    sanitize_ioc_text,
    scrub_url_credentials,
)

logger = logging.getLogger(__name__)

_TRACKING_KEYS = {
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "gclid",
    "fbclid",
    "msclkid",
    "mc_eid",
    "mc_cid",
    "yclid",
    "_hsenc",
    "_hsmi",
    "igshid",
    "ref_src",
    "si",
    "vero_id",
    "oly_enc_id",
}

_URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "is.gd",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
}

_HIGH_RISK_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "click",
    "work",
    "support",
}

_REDIRECT_PARAM_KEYS = {
    "redirect",
    "redirect_url",
    "next",
    "next_url",
    "url",
    "return",
    "returnurl",
    "redir",
    "goto",
    "continue",
    "dest",
    "destination",
    "forward",
    "target",
}

_DANGEROUS_SCHEMES = {
    "javascript",
    "data",
    "vbscript",
    "ms-msdt",
    "ms-appinstaller",
    "ms-cxh",
    "ms-cxh-full",
    "ms-officecmd",
    "search-ms",
}

_DEFANG_SCHEMES = {
    "https": "hxxps",
    "http": "hxxp",
    "ftp": "fxp",
    "ws": "wxs",
    "wss": "wxss",
}

_SUSPICIOUS_HOST_KEYWORDS = (
    "login",
    "verify",
    "secure",
    "account",
    "banking",
    "update",
    "signin",
    "wallet",
    "mfa",
)
_CLOUD_IMDS_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
})
_CLOUD_IMDS_IPS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "192.0.0.192",
    "fd00:ec2::254",
})


def _is_cloud_imds_target(host: str) -> bool:
    clean = host.strip("[]").rstrip(".").split("%", 1)[0].lower()
    if not clean:
        return False
    if clean in _CLOUD_IMDS_HOSTS or clean.endswith((".internal", ".local")):
        return True
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        if any(ch.isspace() for ch in clean):
            return False
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(clean))
        except OSError:
            return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return str(addr) in _CLOUD_IMDS_IPS or addr.is_link_local


def _rebuild_sanitized_netloc(
    parsed: urllib.parse.SplitResult,
    *,
    defang_dots: bool,
    redact_ips: bool,
) -> str:
    """Reconstruct authority cleanly with masked userinfo and IP/dot safety."""
    host = parsed.hostname or ""
    if not host:
        netloc = parsed.netloc
        if "@" in netloc:
            _, _, host_part = netloc.rpartition("@")
            netloc = f"[REDACTED-SECRET]@{host_part}"
        if redact_ips:
            netloc = redact_public_ips(netloc)
        return netloc.replace(".", "[.]") if defang_dots else netloc

    if ":" in host and not host.startswith("["):
        if redact_ips and is_public_ip(host):
            host_repr = "[REDACTED-IP]"
        else:
            host_repr = f"[{host}]"
    elif redact_ips and is_public_ipv4(host):
        host_repr = "[REDACTED-IP]"
    elif defang_dots:
        host_repr = host.replace(".", "[.]")
    else:
        host_repr = host

    try:
        port = parsed.port
    except ValueError:
        port = None

    authority = f"{host_repr}:{port}" if port is not None else host_repr
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return f"[REDACTED-SECRET]@{authority}"
    return authority


def _strip_tracking_query(query: str, *, redact_ips: bool) -> str:
    """Filter tracking query parameters while scrubbing secrets and optionally redacting public IPs."""
    if not query:
        return query
    query_dict = urllib.parse.parse_qsl(query, keep_blank_values=True)
    filtered = [(k, v) for k, v in query_dict if k.lower() not in _TRACKING_KEYS]
    cleaned = urllib.parse.urlencode(filtered)
    if not cleaned:
        return cleaned
    cleaned = scrub_url_credentials(cleaned)
    return redact_public_ips(cleaned) if redact_ips else cleaned


def defang_url_string(
    url_str: str,
    redact_ips: bool = True,
    strip_tracking: bool = False,
) -> str:
    """Defang a URL to prevent accidental click-through execution and mask secrets/public IPs."""
    stripped = url_str.strip()
    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*):", stripped, flags=re.IGNORECASE)
    raw_scheme = scheme_match.group(1).lower() if scheme_match else ""

    if raw_scheme in _DANGEROUS_SCHEMES:
        rest = stripped[len(raw_scheme) + 1 :]
        if redact_ips:
            rest = sanitize_ioc_text(rest, redact_ips=True)
        return f"[BLOCKED-SCHEME:{raw_scheme}]:{rest.replace('.', '[.]')}"

    try:
        parsed = urllib.parse.urlsplit(stripped)
    except ValueError as exc:
        logger.warning("URL parse failed during defang: %s", exc)
        cleaned = sanitize_ioc_text(stripped, redact_ips=redact_ips)
        return cleaned.replace(".", "[.]")

    scheme_lower = parsed.scheme.lower()
    out_scheme = _DEFANG_SCHEMES.get(scheme_lower, scheme_lower)
    out_netloc = _rebuild_sanitized_netloc(parsed, defang_dots=True, redact_ips=redact_ips)
    out_query = (
        _strip_tracking_query(parsed.query, redact_ips=redact_ips)
        if strip_tracking
        else (sanitize_ioc_text(parsed.query, redact_ips=redact_ips) if parsed.query else parsed.query)
    )
    out_path = sanitize_ioc_text(parsed.path, redact_ips=redact_ips) if parsed.path else parsed.path
    out_fragment = sanitize_ioc_text(parsed.fragment, redact_ips=redact_ips) if parsed.fragment else parsed.fragment

    if out_scheme and (parsed.netloc or stripped.lower().startswith(f"{scheme_lower}://")):
        rebuilt = f"{out_scheme}://{out_netloc}{out_path}"
        if out_query:
            rebuilt += f"?{out_query}"
        if out_fragment:
            rebuilt += f"#{out_fragment}"
        return rebuilt

    cleaned = sanitize_ioc_text(stripped, redact_ips=redact_ips)
    return cleaned.replace(".", "[.]")


def strip_tracking_parameters(url_str: str, redact_ips: bool = True) -> str:
    """Strip marketing/telemetry query parameters and scrub URL userinfo/public IPs."""
    try:
        parsed = urllib.parse.urlsplit(url_str.strip())
    except ValueError as exc:
        logger.warning("Failed parsing URL during parameter stripping: %s", exc)
        return sanitize_ioc_text(url_str, redact_ips=redact_ips)

    if parsed.scheme.lower() in _DANGEROUS_SCHEMES:
        return sanitize_ioc_text(url_str.strip(), redact_ips=redact_ips)

    new_query = _strip_tracking_query(parsed.query, redact_ips=redact_ips)
    safe_netloc = _rebuild_sanitized_netloc(parsed, defang_dots=False, redact_ips=redact_ips)
    safe_path = sanitize_ioc_text(parsed.path, redact_ips=redact_ips) if parsed.path else parsed.path
    safe_fragment = sanitize_ioc_text(parsed.fragment, redact_ips=redact_ips) if parsed.fragment else parsed.fragment
    return urllib.parse.urlunsplit((parsed.scheme, safe_netloc, safe_path, new_query, safe_fragment))


def analyze_phishing_indicators(url_str: str) -> List[str]:
    """Inspect URL attributes for common and modern phishing signatures."""
    if not isinstance(url_str, str):
        raise ValueError("URL must be a string.")
    indicators: List[str] = []
    stripped = url_str.strip()
    url_lower = stripped.lower()

    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*):", url_lower)
    if scheme_match and scheme_match.group(1) in _DANGEROUS_SCHEMES:
        indicators.append(f"Uses dangerous non-HTTP execution scheme ({scheme_match.group(1)}:)")
        return indicators

    try:
        parsed = urllib.parse.urlsplit(stripped)
    except ValueError as exc:
        logger.warning("Malformed URL inspected as indicator: %s", exc)
        indicators.append("Malformed URL structure unable to parse cleanly")
        return indicators

    if "@" in (parsed.netloc or ""):
        indicators.append("Contains userinfo embedded in authority component (@ symbol)")

    host = (parsed.hostname or "").lower()
    if "xn--" in host:
        indicators.append("Uses Punycode (potential IDN homograph attack)")
    elif host and any(ord(ch) > 127 for ch in host):
        indicators.append("Contains non-ASCII Unicode characters in hostname (IDN homograph risk)")

    parts = [p for p in host.split(".") if p]
    is_raw_ip = is_valid_ipv4(host)
    if not is_raw_ip and host:
        try:
            ipaddress.ip_address(host.strip("[]"))
            is_raw_ip = True
        except ValueError:
            is_raw_ip = False
    if is_raw_ip:
        indicators.append("Host is a raw numerical IP address rather than a domain name")
    else:
        if host and not any(ch.isspace() for ch in host):
            try:
                socket.inet_aton(host)
                indicators.append("Host uses obfuscated non-canonical IPv4 encoding (hex/dword/octal)")
            except OSError:
                pass
        if len(parts) > 4:
            indicators.append("Excessive subdomain depth (potential domain obfuscation)")
        if parts and parts[-1] in _HIGH_RISK_TLDS:
            indicators.append(f"Uses high-risk or frequently abused TLD (.{parts[-1]})")
        if host in _URL_SHORTENERS:
            indicators.append(f"Uses URL shortener ({host}) hiding final destination")

    if _is_cloud_imds_target(host):
        indicators.append("Targets restricted cloud instance metadata (IMDS) SSRF endpoint")

    if any(k in host for k in _SUSPICIOUS_HOST_KEYWORDS):
        indicators.append("Contains high-value security keywords in hostname")

    if parsed.query:
        for key, val in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
            val_low = val.strip().lower()
            if key.lower() in _REDIRECT_PARAM_KEYS and (
                val_low.startswith(("http://", "https://", "//", "\\\\", "/\\", "\\/", "javascript:", "data:", "vbscript:"))
            ):
                indicators.append(f"Contains open-redirect style target in '{key}' parameter")
                break

    return indicators


def _extract_urls_from_text(text_content: str) -> List[str]:
    """Extract unique HTTP/FTP/dangerous-scheme URLs from raw text while stripping trailing punctuation."""
    pattern = re.compile(
        r"(?:https?|ftp|javascript|data|vbscript|ms-msdt|ms-appinstaller|ms-cxh-full|ms-cxh|ms-officecmd|search-ms):[^\s<>\"']+",
        flags=re.IGNORECASE,
    )
    seen = set()
    urls: List[str] = []
    for raw in pattern.findall(text_content):
        cleaned = raw.rstrip(".,;:!?)}>")
        while cleaned.endswith("]") and cleaned.count("]") > cleaned.count("["):
            cleaned = cleaned[:-1].rstrip(".,;:!?)}>")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def execute_phishing_link_defanger(
    input_url: Optional[str] = None,
    text_content: Optional[str] = None,
    defang: bool = True,
    strip_tracking: bool = True,
    redact_ips: bool = True,
) -> Dict[str, Any]:
    """Sanitize and analyze URLs or textual content containing links."""
    urls_to_process: List[str] = []

    if input_url:
        urls_to_process.append(input_url.strip())

    if text_content:
        for u in _extract_urls_from_text(text_content):
            if u not in urls_to_process:
                urls_to_process.append(u)

    if not urls_to_process:
        urls_to_process = ["https://secure-login.verify-bank.com.fake/auth?utm_source=email&token=123"]

    processed_records: List[Dict[str, Any]] = []

    for orig_url in urls_to_process:
        indicators = analyze_phishing_indicators(orig_url)
        risk_score = min(100, len(indicators) * 25)
        if risk_score >= 75:
            risk_level = "CRITICAL"
        elif risk_score >= 50:
            risk_level = "HIGH"
        elif risk_score >= 25:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        if strip_tracking:
            sanitized = strip_tracking_parameters(orig_url, redact_ips=redact_ips)
        else:
            sanitized = sanitize_ioc_text(orig_url, redact_ips=redact_ips)

        defanged_result = (
            defang_url_string(
                orig_url,
                redact_ips=redact_ips,
                strip_tracking=strip_tracking,
            )
            if defang
            else sanitized
        )

        processed_records.append({
            "original": sanitize_ioc_text(orig_url, redact_ips=redact_ips),
            "sanitized": sanitized,
            "defanged": defanged_result,
            "phishing_indicators": indicators,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "is_suspicious": len(indicators) > 0,
        })

    return {
        "status": "success",
        "processed_count": len(processed_records),
        "suspicious_count": sum(1 for r in processed_records if r["is_suspicious"]),
        "records": processed_records,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for phishing defanger."""
    parser = argparse.ArgumentParser(
        description="Phishing link defanger, URL sanitizer, and malicious pattern detector."
    )
    parser.add_argument("--url", "-u", help="Individual target URL to defang and analyze")
    parser.add_argument("--text", "-t", help="Raw text containing links to extract and defang")
    parser.add_argument(
        "--no-strip-tracking",
        dest="strip_tracking",
        action="store_false",
        help="Retain marketing/analytics tracking parameters",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for phishing defanger."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_phishing_link_defanger(
            input_url=args.url,
            text_content=args.text,
            strip_tracking=args.strip_tracking,
        )
        print(f"Processed URLs: {result['processed_count']} (Flagged: {result['suspicious_count']})")
        for rec in result["records"]:
            print(f"  - [{rec['risk_level']}] Defanged: {rec['defanged']}")
            if rec["phishing_indicators"]:
                for ind in rec["phishing_indicators"]:
                    print(f"      [FLAG] {ind}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Defanger error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
