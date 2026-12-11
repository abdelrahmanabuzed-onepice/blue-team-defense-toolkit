"""YARA-style byte and regex pattern scanner for file signature matching and malware triage."""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    read_safe_bytes_file,
    sanitize_ioc_text,
)

DEFAULT_SIGNATURES = [
    {
        "id": "SUSP_DEFENDER_SHADOW_TAMPER",
        "name": "Defender or Shadow-Copy Tampering Command",
        "type": "regex",
        "pattern": (
            r"(?i)\b(?:Set-MpPreference\s+[^\r\n]*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVMonitoring|IOAVProtection|ArchiveScanning|ScriptScanning|IntrusionPreventionSystem|EmailScanning)"
            r"|Add-MpPreference\s+[^\r\n]*-Exclusion(?:Path|Extension|Process)"
            r"|reg(?:\.exe)?\s+add\s+[^\r\n]*\\Windows\s+Defender[^\r\n]*(?:DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring|DisableIOAVProtection)"
            r"|Set-ItemProperty[^\r\n]*\\Windows\s+Defender[^\r\n]*Disable(?:RealtimeMonitoring|AntiSpyware)"
            r"|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+[^\r\n]*recoveryenabled\s+no)"
        ),
        "severity": "CRITICAL",
    },
    {
        "id": "SUSP_POWERSHELL_DOWNLOAD",
        "name": "PowerShell Web Download C2 Cradle",
        "type": "regex",
        "pattern": r"(?i)(DownloadString|DownloadFile|Invoke-RestMethod|FromBase64String|Reflection\.Assembly|\bIEX\s*\(New-Object\s*Net\.WebClient\))",
        "severity": "HIGH",
    },
    {
        "id": "SUSP_LOLBIN_STAGER",
        "name": "Windows LOLBin Staging or Persistence Command",
        "type": "regex",
        "pattern": r"(?i)\b(?:certutil(?:\.exe)?\s+.*-urlcache|mshta(?:\.exe)?\s+https?:|bitsadmin(?:\.exe)?\s+.*/transfer|schtasks(?:\.exe)?\s+/create\b|rundll32(?:\.exe)?\s+[^\r\n]*javascript:|reg(?:\.exe)?\s+add\s+[^\r\n]*\\(?:Run|RunOnce)\b)",
        "severity": "HIGH",
    },
    {
        "id": "SUSP_EXPOSED_API_SECRET",
        "name": "Hardcoded Cloud or API Secret Token",
        "type": "regex",
        "pattern": (
            r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}"
            r"|gsk_[A-Za-z0-9_-]{12,}|pplx-[A-Za-z0-9_-]{12,}|nvapi-[A-Za-z0-9_-]{12,}"
            r"|csk-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9_-]{12,}|AQ\.[A-Za-z0-9_-]{12,}"
            r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
            r"|github_pat_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9_-]{12,}"
            r"|AIza[0-9A-Za-z_-]{16,}|AKIA[0-9A-Z]{16})\b"
        ),
        "severity": "HIGH",
    },
    {
        "id": "SUSP_BASE64_PE_HEADER",
        "name": "Base64 Encoded PE Executable Header",
        "type": "regex",
        "pattern": r"TVqQAAMAAAAEAAAA",
        "severity": "CRITICAL",
    },
    {
        "id": "SUSP_OBFUSCATED_CMD",
        "name": "Environment Variable Obfuscated CMD",
        "type": "regex",
        "pattern": r"(?i)cmd\.exe\s+/c\s*\"%[a-z0-9_]+%",
        "severity": "MEDIUM",
    },
    {
        "id": "SUSP_LSASS_CREDENTIAL_DUMP",
        "name": "LSASS or SAM Registry Credential Dumping Indicator",
        "type": "regex",
        "pattern": r"(?i)\b(?:procdump(?:\.exe)?\s+[^\r\n]*lsass|comsvcs\.dll[,\s]+MiniDump|sekurlsa::logonpasswords|mimikatz|ntdsutil(?:\.exe)?\s+[^\r\n]*ifm|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b)",
        "severity": "CRITICAL",
    },
    {
        "id": "SUSP_WMI_AUDIT_TAMPER",
        "name": "WMI Persistence, Event Log Clearing, or Firewall/AMSI Tampering",
        "type": "regex",
        "pattern": r"(?i)(?:CommandLineEventConsumer|FilterToConsumerBinding|\bwevtutil(?:\.exe)?\s+cl\b|\bClear-EventLog\b|\bnetsh(?:\.exe)?\s+advfirewall\s+[^\r\n]*state\s+off\b|\b(?:AmsiScanBuffer|EtwEventWrite)\b)",
        "severity": "HIGH",
    },
    {
        "id": "SUSP_LOLBIN_URI_OR_REVSHELL",
        "name": "Windows MSDT/AppInstaller URI Abuse or Reverse Shell Command",
        "type": "regex",
        "pattern": r"(?i)(?:\b(?:ms-msdt|ms-appinstaller|search-ms):|\b(?:nc|ncat|socat)(?:\.exe)?\b[^\r\n]*(?:\s-[el]|\bEXEC:))",
        "severity": "HIGH",
    },
    {
        "id": "MAGIC_WINDOWS_PE",
        "name": "Windows Portable Executable MZ Signature",
        "type": "bytes",
        "pattern": b"MZ",
        "severity": "INFO",
    },
]

_COMPILED_REGEX_CACHE: Dict[str, Optional[re.Pattern[str]]] = {}


def _get_compiled_regex(pattern_text: str) -> Optional[re.Pattern[str]]:
    """Compile and cache regex rule strings safely, skipping invalid patterns."""
    if pattern_text not in _COMPILED_REGEX_CACHE:
        try:
            _COMPILED_REGEX_CACHE[pattern_text] = re.compile(pattern_text)
        except re.error:
            _COMPILED_REGEX_CACHE[pattern_text] = None
    return _COMPILED_REGEX_CACHE[pattern_text]


def scan_file_for_signatures(file_path: str, signatures: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Scan a single binary or text file for regex and byte patterns."""
    hits: List[Dict[str, Any]] = []
    if is_symlink_or_reparse(file_path) or has_symlink_or_reparse_ancestor(file_path):
        return hits
    try:
        raw_bytes = read_safe_bytes_file(file_path, max_bytes=1048576, truncate_at_limit=True)  # Read up to 1MB per file
        text_content: Optional[str] = None

        for sig in signatures:
            sig_type = sig.get("type", "regex")
            if sig_type == "bytes":
                pattern_bytes = sig["pattern"] if isinstance(sig["pattern"], bytes) else sig["pattern"].encode("latin-1")
                idx = raw_bytes.find(pattern_bytes)
                if idx != -1:
                    hits.append({
                        "signature_id": sig["id"],
                        "name": sig["name"],
                        "severity": sig["severity"],
                        "match_offset": idx,
                    })
            else:
                if text_content is None:
                    text_content = raw_bytes.decode("latin-1", errors="replace")
                    if "^" in text_content or "`" in text_content or '""' in text_content or "''" in text_content:
                        deobf_text = re.sub(r"[\^`]([A-Za-z0-9:/._\\-])", r"\1", text_content)
                        deobf_text = re.sub(r"(?<=[A-Za-z0-9-])(?:''|\"\")(?=[A-Za-z0-9-])", "", deobf_text)
                    else:
                        deobf_text = None
                compiled = _get_compiled_regex(str(sig["pattern"]))
                if compiled is None:
                    continue
                match = compiled.search(text_content)
                if match is None and deobf_text:
                    match = compiled.search(deobf_text)
                if match:
                    hits.append({
                        "signature_id": sig["id"],
                        "name": sig["name"],
                        "severity": sig["severity"],
                        "match_offset": match.start(),
                        "snippet": sanitize_ioc_text(match.group(0))[:60],
                    })
    except (OSError, PermissionError, ValueError):
        pass

    return hits


def _is_reparse_or_symlink(path: str) -> bool:
    return is_symlink_or_reparse(path)


def execute_yara_rule_scanner(
    target_dir: str = ".",
    signatures: Optional[List[Dict[str, Any]]] = None,
    max_depth: int = 3,
    include_info: bool = True,
) -> Dict[str, Any]:
    """Scan directory tree against YARA-style byte and regex threat signatures safely."""
    if has_control_chars(target_dir):
        raise ValueError("Scan directory must be a clean string without control characters.")
    abs_root = os.path.abspath(target_dir)
    if _is_reparse_or_symlink(abs_root) or has_symlink_or_reparse_ancestor(abs_root):
        raise ValueError(sanitize_ioc_text(f"Refusing symlink/reparse scan root: {abs_root}"))
    if not os.path.isdir(abs_root):
        raise FileNotFoundError(sanitize_ioc_text(f"Scan directory not found: {abs_root}"))
    base_rules = signatures or DEFAULT_SIGNATURES
    rules = base_rules if include_info else [r for r in base_rules if r.get("severity") != "INFO"]
    max_depth = 0 if isinstance(max_depth, bool) else max(0, int(max_depth))

    total_scanned_files = 0
    matched_files: List[Dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    root_depth = abs_root.rstrip(os.path.sep).count(os.path.sep)

    for root, dirs, files in os.walk(abs_root, followlinks=False):
        curr_depth = root.rstrip(os.path.sep).count(os.path.sep) - root_depth
        if curr_depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = [
                d for d in sorted(dirs)
                if d not in (".git", "__pycache__", ".pytest_cache", "node_modules")
                and not _is_reparse_or_symlink(os.path.join(root, d))
            ]
        if curr_depth > max_depth:
            continue

        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            if _is_reparse_or_symlink(fpath):
                continue
            total_scanned_files += 1
            findings = scan_file_for_signatures(fpath, rules)
            if findings:
                for m in findings:
                    sev = str(m.get("severity", "INFO")).upper()
                    severity_counts[sev] = severity_counts.get(sev, 0) + 1
                matched_files.append({
                    "file_path": sanitize_ioc_text(fpath),
                    "matches_count": len(findings),
                    "matches": findings,
                })

    highest_severity = next(
        (sev for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if severity_counts.get(sev, 0) > 0),
        "NONE",
    )

    return {
        "status": "success",
        "scan_directory": sanitize_ioc_text(abs_root),
        "rules_active_count": len(rules),
        "highest_severity": highest_severity,
        "summary_by_severity": severity_counts,
        "total_scanned_files": total_scanned_files,
        "flagged_files_count": len(matched_files),
        "flagged_files": matched_files,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for YARA scanner."""
    parser = argparse.ArgumentParser(
        description="YARA-style byte and regex pattern scanner for file threat signature triage."
    )
    parser.add_argument("--dir", "-d", default=".", help="Root directory path to scan (default: current directory)")
    parser.add_argument("--depth", type=int, default=3, help="Maximum subdirectory traversal depth (default: 3)")
    parser.add_argument(
        "--no-info",
        dest="include_info",
        action="store_false",
        help="Suppress INFO-level noise such as MAGIC_WINDOWS_PE hits",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for YARA scanner."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_yara_rule_scanner(
            target_dir=args.dir,
            max_depth=args.depth,
            include_info=args.include_info,
        )
        print(f"Directory: {result['scan_directory']} | Rules Applied: {result['rules_active_count']}")
        print(f"Scanned Files: {result['total_scanned_files']} (Threat Flagged: {result['flagged_files_count']})")
        for f in result["flagged_files"]:
            print(f"  - {f['file_path']} ({f['matches_count']} matches)")
            for m in f["matches"]:
                print(f"      [{m['severity']}] {m['name']} at offset {m['match_offset']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Signature scanner error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
