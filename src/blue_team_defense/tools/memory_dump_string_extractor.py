"""Memory dump and binary string extractor with pattern-based indicator filtering."""

from __future__ import annotations

import argparse
import base64
import binascii
import os
import re
import sys
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    is_valid_ipv4,
    read_safe_bytes_file,
    redact_public_ips,
    sanitize_ioc_text,
)

ASCII_REGEX = re.compile(rb"[\x20-\x7E]{4,}")
UNICODE_REGEX = re.compile(rb"(?:[\x20-\x7E]\x00){4,}")
_PS_ENC_RE = re.compile(
    r"(?i)(?:^|[\s\"'])-(?:e|ec|en|enc|enco|encodedcommand)[\s=:]+[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?"
)
_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\=-])")
_EMPTY_QUOTE_EVASION_RE = re.compile(r"(?<=[A-Za-z0-9-])(?:''|\"\")(?=[A-Za-z0-9-])")
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_EMBEDDED_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_THREAT_STRING_RE = re.compile(
    r"(?i)\b(?:lsass(?:\.exe)?|procdump(?:\.exe)?|comsvcs\.dll|minidump|sekurlsa|mimikatz|"
    r"vssadmin(?:\.exe)?|ntdsutil(?:\.exe)?|wevtutil(?:\.exe)?|clear-eventlog|"
    r"commandlineeventconsumer|filtertoconsumerbinding|amsiscanbuffer|etweventwrite|"
    r"set-mppreference|add-mppreference|disablerealtimemonitoring|disableioavprotection|"
    r"disablearchivescanning|wbadmin(?:\.exe)?|bcdedit(?:\.exe)?|"
    r"downloadstring|invoke-expression|\biex\s*\()"
)


def _decode_single_ps_stage(text: str) -> Optional[str]:
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text or "")
    cleaned = re.sub(r"`(.)", r"\1", cleaned)
    cleaned = _EMPTY_QUOTE_EVASION_RE.sub("", cleaned)
    m = _PS_ENC_RE.search(cleaned)
    if not m:
        return None
    b64 = m.group(1)
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = ""
    if len(raw) >= 2 and len(raw) % 2 == 0 and raw[1::2].count(0) >= max(1, len(raw) // 8):
        try:
            decoded = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            decoded = ""
    if not decoded:
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            decoded = raw.decode("utf-16-le", errors="replace")
    printable = "".join(ch for ch in decoded if ch.isprintable() or ch in "\r\n\t").strip()
    return printable or None


def _decode_ps_from_string(text: str, max_depth: int = 3) -> Optional[str]:
    stages: List[str] = []
    current = text or ""
    for _ in range(max_depth):
        decoded = _decode_single_ps_stage(current)
        if not decoded or decoded in stages:
            break
        stages.append(decoded)
        current = decoded
    if not stages:
        return None
    return stages[0] if len(stages) == 1 else " | ".join(stages)


def extract_raw_strings(data: bytes, min_length: int = 4) -> List[str]:
    """Extract both ASCII and UTF-16LE printable strings from binary payload."""
    results: List[str] = []

    # ASCII matches
    ascii_pat = re.compile(rb"[\x20-\x7E]{" + str(min_length).encode("ascii") + rb",}")
    for match in ascii_pat.finditer(data):
        results.append(match.group(0).decode("ascii", errors="replace"))

    # UTF-16LE Unicode matches
    uni_pat = re.compile(rb"(?:[\x20-\x7E]\x00){" + str(min_length).encode("ascii") + rb",}")
    for match in uni_pat.finditer(data):
        raw = match.group(0)
        try:
            results.append(raw.decode("utf-16le", errors="replace"))
        except Exception:
            pass

    return results


def execute_memory_dump_string_extractor(
    file_path: str,
    min_length: int = 4,
    filter_regex: Optional[str] = None,
    max_results: int = 200,
) -> Dict[str, Any]:
    """Scan memory dump or binary image, extracting strings and categorizing IoC indicators."""
    if isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < 1:
        return {"status": "error", "message": "min_length must be an integer >= 1."}
    if isinstance(max_results, bool) or not isinstance(max_results, int) or max_results < 1:
        return {"status": "error", "message": "max_results must be an integer >= 1."}
    if has_control_chars(file_path):
        return {
            "status": "error",
            "message": "Target binary path must be a clean string without control characters.",
        }
    if is_symlink_or_reparse(file_path) or has_symlink_or_reparse_ancestor(file_path):
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Refusing symlink/reparse binary path: {file_path}"),
        }
    try:
        data = read_safe_bytes_file(file_path, max_bytes=2097152, truncate_at_limit=True)  # Read up to 2MB
    except FileNotFoundError:
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Target binary file not found: {file_path}"),
        }
    except (OSError, ValueError) as exc:
        return {
            "status": "error",
            "message": sanitize_ioc_text(str(exc)),
        }

    raw_strings = extract_raw_strings(data, min_length=min_length)

    filtered_strings = raw_strings
    if filter_regex:
        try:
            pat = re.compile(filter_regex, re.IGNORECASE)
        except re.error as exc:
            return {
                "status": "error",
                "message": sanitize_ioc_text(f"Invalid filter regex: {exc}"),
            }
        filtered_strings = [s for s in raw_strings if pat.search(s)]

    # Categorize and sanitize IoCs (never leak raw public IPs or secrets)
    urls: List[str] = []
    ips: List[str] = []
    executables: List[str] = []
    decoded_ps_commands: List[str] = []
    suspicious_indicators: List[str] = []

    def _collect_text_iocs(text: str) -> None:
        for raw_url in _EMBEDDED_URL_RE.findall(text):
            cleaned_url = raw_url.rstrip("),.;:")
            if cleaned_url:
                urls.append(sanitize_ioc_text(cleaned_url))
        for raw_ip in _EMBEDDED_IPV4_RE.findall(text):
            if is_valid_ipv4(raw_ip):
                ips.append(redact_public_ips(raw_ip))
        if _THREAT_STRING_RE.search(text):
            san_ind = sanitize_ioc_text(text)
            if san_ind not in suspicious_indicators:
                suspicious_indicators.append(san_ind)

    for s in raw_strings:
        _collect_text_iocs(s)
        if s.lower().endswith((".exe", ".dll", ".sys", ".ps1", ".bat")):
            executables.append(sanitize_ioc_text(s))
        decoded = _decode_ps_from_string(s)
        if decoded:
            san_cmd = sanitize_ioc_text(decoded)
            if san_cmd not in decoded_ps_commands:
                decoded_ps_commands.append(san_cmd)
            _collect_text_iocs(decoded)

    sanitized_samples = [sanitize_ioc_text(s) for s in filtered_strings[:max_results]]

    return {
        "status": "success",
        "file_path": sanitize_ioc_text(os.path.abspath(file_path)),
        "total_extracted_strings": len(raw_strings),
        "filtered_count": len(filtered_strings),
        "sample_strings": sanitized_samples,
        "indicators": {
            "urls_found": sorted(set(urls))[:20],
            "ips_found": sorted(set(ips))[:20],
            "binaries_referenced": sorted(set(executables))[:20],
            "decoded_ps_commands": decoded_ps_commands[:20],
            "suspicious_indicators": suspicious_indicators[:20],
        },
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for memory string extractor."""
    parser = argparse.ArgumentParser(
        description="Memory dump and binary string extractor with pattern-based indicator filtering."
    )
    parser.add_argument("--file", "-f", required=True, help="Target memory dump or executable file to inspect")
    parser.add_argument("--min-len", "-m", type=int, default=4, help="Minimum string character length (default: 4)")
    parser.add_argument("--filter", help="Regex pattern to filter extracted strings")
    parser.add_argument("--limit", type=int, default=100, help="Maximum strings to output (default: 100)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for memory string extractor."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_memory_dump_string_extractor(
            file_path=args.file,
            min_length=args.min_len,
            filter_regex=args.filter,
            max_results=args.limit,
        )
        if result.get("status") == "error":
            sys.stderr.write(f"Error: {result.get('message')}\n")
            return 1

        print(f"File: {result['file_path']} | Total Strings: {result['total_extracted_strings']}")
        print(f"IoC Indicators: URLs={len(result['indicators']['urls_found'])}, IPs={len(result['indicators']['ips_found'])}, Binaries={len(result['indicators']['binaries_referenced'])}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"String extractor error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
