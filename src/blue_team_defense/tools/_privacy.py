"""Shared privacy sanitization helpers for defanging and audit outputs."""

from __future__ import annotations

import io
import ipaddress
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any, Union

_LOCAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_LOCAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)

_UNSPECIFIED_IPV4 = ipaddress.IPv4Address("0.0.0.0")
_IPV4_TOKEN_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})(?:%[A-Za-z0-9._-]+)?\]")
_BARE_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f:.]{0,15}(?:%[A-Za-z0-9._-]+)?)(?![A-Za-z0-9:.])")
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(?i)(nonnumeric port:\s*['\"]?)((?!\[REDACTED(?:-SECRET)?\b)[^/'\"@\s]+@)"
)
_BEARER_RE = re.compile(
    r"(?i)("
    r"\b(?:proxy-)?authorization[\"']?\s*:\s*[\"']?(?:(?:bearer|basic|token|apikey|api-key)\s+)?"
    r"|\b(?:x-goog-api-key|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|api-key)[\"']?\s*:\s*[\"']?"
    r"|(?<!-)\bbearer\s+"
    r"|(?<=-)\bbearer\s+(?=(?-i:[A-Za-z0-9._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:basic|token|apikey|api-key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:bearer|basic|token|apikey|api-key)\s+\[REDACTED\b)([^\s&,;'\"\}\]\\)]+)"
)
_KV_SECRET_KEYS = (
    r"x[-_]api[-_]key|x[-_]goog[-_]api[-_]key|x[-_]csrf[-_]token|x?[_-]?csrftoken|"
    r"x?[_-]?xsrf[_-]?token|x[-_]auth[-_]token|session[_-]?token|id[_-]?token|"
    r"csrf[_-]?token|api[-_]?key|apikey|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"db[-_]?password|proxy[-_]pass(?:word)?|smtp[-_]pass(?:word)?|"
    r"password|passwd|pwd|token|secret|auth"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r")\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS
    + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:bearer|basic|token|apikey|api-key)\s+\[REDACTED\b)([^\s&,;'\"\}\]\\)]+)"
)
_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_-]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16})\b"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;|,|\]|\}|\)|\"|'|\s))([^/\r\n\s\"';\]\},)]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!(?:Public|Default(?:\s+User)?|All Users|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\)|\"|'|\s))([^\\/:*?\"<>|\r\n';\]\},)]+)",
    re.IGNORECASE,
)


def has_control_chars(value: Any) -> bool:
    """Return True if value is not a string or contains ASCII control chars or %0d/%0a/%09/%00."""
    if not isinstance(value, str):
        return True
    low = value.lower()
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or any(
        tok in low for tok in ("%0d", "%0a", "%09", "%00")
    )


def is_symlink_or_reparse(path: Union[str, os.PathLike[str]]) -> bool:
    """Return True if path is invalid, unreadable, or a symlink/NTFS junction/reparse link."""
    if not isinstance(path, (str, os.PathLike)):
        return True
    try:
        raw = os.fspath(path)
    except (TypeError, ValueError):
        return True
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        return True
    try:
        if os.path.islink(raw):
            return True
        st = os.lstat(raw)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if attrs & 0x400:
        if reparse_tag in (0, 0xA0000003, 0xA000000C):
            return True
    return False


def has_symlink_or_reparse_ancestor(path: Union[str, os.PathLike[str]]) -> bool:
    """Return True if *path* or any non-root ancestor directory is a symlink or NTFS junction."""
    if not isinstance(path, (str, os.PathLike)):
        return True
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        return True
    try:
        cur = os.path.abspath(raw)
    except (OSError, ValueError):
        return True
    while True:
        parent = os.path.dirname(cur)
        if not cur or parent == cur:
            break
        if is_symlink_or_reparse(cur):
            return True
        cur = parent
    return False


def atomic_write_bytes(path: Union[str, os.PathLike[str]], data: bytes) -> None:
    """Write raw bytes atomically via same-directory temp file, fsync, and os.replace."""
    target = Path(path)
    if is_symlink_or_reparse(target) or has_symlink_or_reparse_ancestor(target):
        raise ValueError(sanitize_ioc_text(f"Refusing atomic write to symlink/reparse path: {target}"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse(target.parent) or has_symlink_or_reparse_ancestor(target.parent) or is_symlink_or_reparse(target):
        raise ValueError(sanitize_ioc_text(f"Refusing atomic write to symlink/reparse path: {target}"))
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=target.suffix or ".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if is_symlink_or_reparse(target.parent) or has_symlink_or_reparse_ancestor(target.parent) or is_symlink_or_reparse(target):
            raise ValueError(sanitize_ioc_text(f"Refusing atomic write to symlink/reparse path: {target}"))
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_text(path: Union[str, os.PathLike[str]], content: str, encoding: str = "utf-8") -> None:
    """Write UTF-8 text atomically via same-directory temp file, fsync, and os.replace."""
    atomic_write_bytes(path, content.encode(encoding))


def _format_byte_limit(max_bytes: int) -> str:
    if max_bytes > 0 and max_bytes % (1024 * 1024) == 0:
        return f"{max_bytes // (1024 * 1024)} MiB"
    return f"{max_bytes} bytes"


def verify_regular_file_lstat(path: Union[str, os.PathLike[str]]) -> os.stat_result:
    """Verify *path* has no symlink/reparse ancestors and refers to a regular file via lstat."""
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError("File path must be a clean string or PathLike object.")
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        raise ValueError("File path must be a clean string without control characters.")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(sanitize_ioc_text(f"Refusing symlink/reparse path: {raw}"))
    st = os.lstat(raw)
    st_mode = getattr(st, "st_mode", 0)
    if st_mode and not stat.S_ISREG(st_mode):
        raise ValueError(sanitize_ioc_text(f"Refusing non-regular file: {raw}"))
    return st


def verify_open_regular_handle(
    path: Union[str, os.PathLike[str]],
    handle: Any,
    pre_stat: Optional[os.stat_result],
) -> Optional[os.stat_result]:
    """Verify an already-open handle still refers to a regular file and matches *pre_stat*."""
    fileno_fn = getattr(handle, "fileno", None)
    if not callable(fileno_fn):
        return None
    try:
        fd = fileno_fn()
    except io.UnsupportedOperation:
        return None
    if not isinstance(fd, int) or isinstance(fd, bool):
        return None
    fst = os.fstat(fd)
    fst_mode = getattr(fst, "st_mode", 0)
    if fst_mode and not stat.S_ISREG(fst_mode):
        raise ValueError(sanitize_ioc_text(f"Refusing non-regular file: {os.fspath(path)}"))
    if pre_stat is not None:
        pre_ino = getattr(pre_stat, "st_ino", 0)
        fst_ino = getattr(fst, "st_ino", 0)
        pre_dev = getattr(pre_stat, "st_dev", 0)
        fst_dev = getattr(fst, "st_dev", 0)
        if pre_ino and fst_ino and (pre_ino != fst_ino or pre_dev != fst_dev):
            raise ValueError(sanitize_ioc_text(f"Refusing file modified concurrently during open: {os.fspath(path)}"))
    return fst


def _open_and_read_safe(
    path: Union[str, os.PathLike[str]],
    *,
    max_bytes: int,
    binary: bool,
    truncate_at_limit: bool = False,
    encoding: str = "utf-8",
    errors: str = "strict",
) -> Union[bytes, str]:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer.")
    pre_stat = verify_regular_file_lstat(path)
    raw_path = os.fspath(path)
    limit_label = _format_byte_limit(max_bytes)
    if not truncate_at_limit:
        pre_size = getattr(pre_stat, "st_size", 0)
        if isinstance(pre_size, int) and not isinstance(pre_size, bool) and pre_size > max_bytes:
            raise ValueError(sanitize_ioc_text(f"File exceeds {limit_label} limit: {raw_path}"))
    mode = "rb" if binary else "r"
    open_kwargs: dict[str, Any] = {} if binary else {"encoding": encoding, "errors": errors}
    with open(raw_path, mode, **open_kwargs) as handle:
        fst = verify_open_regular_handle(raw_path, handle, pre_stat)
        if fst is not None and not truncate_at_limit:
            fsize = getattr(fst, "st_size", 0)
            if isinstance(fsize, int) and not isinstance(fsize, bool) and fsize > max_bytes:
                raise ValueError(sanitize_ioc_text(f"File exceeds {limit_label} limit: {raw_path}"))
        read_len = max_bytes if truncate_at_limit else max_bytes + 1
        data = handle.read(read_len)
        if not truncate_at_limit and len(data) > max_bytes:
            raise ValueError(sanitize_ioc_text(f"File exceeds {limit_label} limit: {raw_path}"))
        return data


def read_safe_bytes_file(
    path: Union[str, os.PathLike[str]],
    *,
    max_bytes: int = 32 * 1024 * 1024,
    truncate_at_limit: bool = False,
) -> bytes:
    """Read bytes safely after symlink, ancestor, lstat, and fstat verification."""
    result = _open_and_read_safe(
        path,
        max_bytes=max_bytes,
        binary=True,
        truncate_at_limit=truncate_at_limit,
    )
    assert isinstance(result, (bytes, bytearray))
    return bytes(result)


def read_safe_text_file(
    path: Union[str, os.PathLike[str]],
    *,
    max_bytes: int = 32 * 1024 * 1024,
    encoding: str = "utf-8",
    errors: str = "strict",
) -> str:
    """Read text safely after symlink, ancestor, lstat, and fstat verification."""
    result = _open_and_read_safe(
        path,
        max_bytes=max_bytes,
        binary=False,
        truncate_at_limit=False,
        encoding=encoding,
        errors=errors,
    )
    assert isinstance(result, str)
    return result


def is_valid_ipv4(value: str) -> bool:
    """Return True if value parses strictly as an IPv4 address."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except ValueError:
        return False


def is_public_ipv4(value: str) -> bool:
    """Return True for valid IPv4 addresses outside local CIDRs and 0.0.0.0."""
    if not isinstance(value, str):
        return False
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return False
    if addr == _UNSPECIFIED_IPV4:
        return False
    return not any(addr in net for net in _LOCAL_IPV4_NETS)


def is_public_ip(value: str) -> bool:
    """Return True for valid global/public IPv4 or IPv6 addresses (unwrapping ::ffff: and stripping %zone)."""
    if not isinstance(value, str):
        return False
    clean = value.strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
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
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text

    def _replace_v6(match: re.Match[str]) -> str:
        candidate = match.group(1).split("%", 1)[0]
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
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", text)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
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
