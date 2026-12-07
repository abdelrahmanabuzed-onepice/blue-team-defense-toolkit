"""Shared privacy sanitization helpers for defanging and audit outputs."""

from __future__ import annotations

import ipaddress
import re

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)

_UNSPECIFIED_IPV4 = ipaddress.IPv4Address("0.0.0.0")
_IPV4_TOKEN_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\]")
_BARE_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15})(?![A-Za-z0-9:.])")
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_BEARER_RE = re.compile(
    r"(?i)("
    r"\b(?:proxy-)?authorization[\"']?\s*:\s*[\"']?(?:(?:bearer|basic|token)\s+)?"
    r"|\b(?:x-goog-api-key|x-api-key|api-key)[\"']?\s*:\s*[\"']?"
    r"|\bbearer\s+"
    r"|\b(?:basic|token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:bearer|basic|token)\s+\[REDACTED\b)([^\s,;'\"\]]+)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"--(?:x[-_]api[-_]key|x[-_]goog[-_]api[-_]key|api[-_]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|pwd|token|secret)\s*(?:=|\s+)\s*[\"']?"
    r"|\b(?:x[-_]api[-_]key|x[-_]goog[-_]api[-_]key|api[-_]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|pwd|token|secret)[\"']?\s*[:=]\s*[\"']?"
    r")(?!\[REDACTED\b)([^\s,;'\"\]]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]{12,})?"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_-]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;))([^/\r\n\s\"';]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;))([^\\/\r\n\"';]+)",
    re.IGNORECASE,
)


def is_valid_ipv4(value: str) -> bool:
    """Return True if value parses strictly as an IPv4 address."""
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


def is_public_ipv4(value: str) -> bool:
    """Return True for valid IPv4 addresses outside local CIDRs and 0.0.0.0."""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return False
    if addr == _UNSPECIFIED_IPV4:
        return False
    return not any(addr in net for net in _LOCAL_IPV4_NETS)


def is_public_ip(value: str) -> bool:
    """Return True for valid global/public IPv4 or IPv6 addresses (unwrapping ::ffff:)."""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        if addr == _UNSPECIFIED_IPV4:
            return False
        return not any(addr in net for net in _LOCAL_IPV4_NETS)
    if addr.ipv4_mapped is not None:
        return is_public_ipv4(str(addr.ipv4_mapped))
    if addr == ipaddress.IPv6Address("::"):
        return False
    return not any(addr in net for net in _LOCAL_IPV6_NETS)


def redact_public_ips(text: str) -> str:
    """Replace public IPv4/IPv6 addresses with [REDACTED-IP], keeping local CIDRs and timestamps intact."""
    if not text:
        return text

    def _replace_v6(match: re.Match[str]) -> str:
        candidate = match.group(1)
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return match.group(0)
        return "[REDACTED-IP]" if is_public_ip(candidate) else match.group(0)

    def _replace_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if not is_valid_ipv4(candidate):
            return candidate
        if is_public_ipv4(candidate):
            return "[REDACTED-IP]"
        return candidate

    cleaned = _BRACKETED_IPV6_RE.sub(_replace_v6, text)
    cleaned = _BARE_IPV6_RE.sub(_replace_v6, cleaned)
    return _IPV4_TOKEN_RE.sub(_replace_v4, cleaned)


def scrub_url_credentials(text: str) -> str:
    """Mask URL authority userinfo, Bearer auth, API tokens, key=secret pairs, and user paths."""
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", text)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _TOKEN_RE.sub("[REDACTED-SECRET]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    return _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)


def sanitize_ioc_text(text: str, *, redact_ips: bool = True) -> str:
    """Apply credential scrubbing and optional public IPv4 redaction to text."""
    cleaned = scrub_url_credentials(text)
    if redact_ips:
        cleaned = redact_public_ips(cleaned)
    return cleaned
