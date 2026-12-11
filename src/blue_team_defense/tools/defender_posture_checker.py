"""Defender and endpoint security posture auditor for antivirus and firewall verification."""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import sanitize_ioc_text


def query_windows_defender() -> Dict[str, Any]:
    """Query Windows Defender operational status using PowerShell Get-MpComputerStatus."""
    cmd = [
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-MpComputerStatus | Select-Object -Property RealTimeProtectionEnabled, AntivirusEnabled, AntispywareEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, IsTamperProtected, AntivirusSignatureAge | ConvertTo-Json",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.lstrip("\ufeff"))
            if isinstance(data, list) and data:
                data = data[0]
            if not isinstance(data, dict):
                data = {}
            core_keys = ("RealTimeProtectionEnabled", "AntivirusEnabled", "BehaviorMonitorEnabled", "IoavProtectionEnabled")
            if all(data.get(k) is None for k in core_keys):
                data = {}
            else:
                rt_on = data.get("RealTimeProtectionEnabled") is True
                tamper_val = data.get("IsTamperProtected")
                antispy_val = data.get("AntispywareEnabled")
                degraded = (
                    not rt_on
                    or data.get("AntivirusEnabled") is False
                    or data.get("BehaviorMonitorEnabled") is False
                    or data.get("IoavProtectionEnabled") is False
                    or tamper_val is False
                )
                sig_age_raw = data.get("AntivirusSignatureAge")
                sig_age = (
                    int(sig_age_raw)
                    if isinstance(sig_age_raw, (int, float)) and not isinstance(sig_age_raw, bool)
                    else None
                )
                return {
                    "realtime_protection": rt_on,
                    "antivirus_enabled": data.get("AntivirusEnabled") is True,
                    "antispyware_enabled": antispy_val is True if antispy_val is not None else None,
                    "behavior_monitor": data.get("BehaviorMonitorEnabled") is True,
                    "ioav_protection": data.get("IoavProtectionEnabled") is True,
                    "tamper_protection": tamper_val is True if tamper_val is not None else None,
                    "signature_age_days": sig_age,
                    "status": "degraded" if degraded else "active",
                }
    except (OSError, subprocess.SubprocessError, ValueError):
        pass

    return {
        "realtime_protection": None,
        "antivirus_enabled": None,
        "antispyware_enabled": None,
        "behavior_monitor": None,
        "ioav_protection": None,
        "tamper_protection": None,
        "status": "unavailable",
    }


def query_windows_firewall() -> Dict[str, Any]:
    """Query all Windows Firewall profiles using netsh advfirewall (fail-closed if any profile is OFF)."""
    cmd = ["netsh", "advfirewall", "show", "allprofiles", "state"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
        output = proc.stdout or ""
        state_lines = [line.strip() for line in output.splitlines() if "State" in line]
        upper_lines = [line.upper() for line in state_lines]
        has_on = any("ON" in line for line in upper_lines)
        has_off = any("OFF" in line for line in upper_lines)
        is_on = proc.returncode == 0 and has_on and not has_off
        return {
            "firewall_active": is_on if state_lines else None,
            "raw_output": state_lines,
            "status": "active" if is_on else ("degraded" if has_off else "unavailable"),
        }
    except (OSError, subprocess.SubprocessError):
        return {"firewall_active": None, "raw_output": [], "status": "unavailable"}


def evaluate_credential_guard_signals(
    lsa_run_as_ppl: Optional[int],
    wdigest_use_logon_credential: Optional[int],
    credential_guard_running: Optional[bool] = None,
) -> Dict[str, Any]:
    """Assess read-only Windows LSASS PPL, WDigest credential-cache, and VBS Credential Guard exposure signals."""
    ppl_hardened = lsa_run_as_ppl in (1, 2)
    wdigest_safe = wdigest_use_logon_credential != 1 if wdigest_use_logon_credential is not None else None
    advisories: List[str] = []
    if lsa_run_as_ppl is not None and not ppl_hardened:
        advisories.append("LSA RunAsPPL is disabled; configure RunAsPPL=1 to guard LSASS against user-mode credential dumping.")
    if wdigest_use_logon_credential == 1:
        advisories.append("WDigest UseLogonCredential=1 retains cleartext credentials in LSASS memory; set UseLogonCredential=0.")
    if credential_guard_running is False:
        advisories.append("Windows Defender Credential Guard is not running; enable VBS/Credential Guard on supported hardware.")

    if lsa_run_as_ppl is None and wdigest_use_logon_credential is None and credential_guard_running is None:
        status = "unavailable"
    elif ppl_hardened and wdigest_safe is not False and credential_guard_running is not False:
        status = "hardened"
    else:
        status = "advisory"

    return {
        "lsa_run_as_ppl": lsa_run_as_ppl,
        "lsa_ppl_enabled": ppl_hardened if lsa_run_as_ppl is not None else None,
        "wdigest_use_logon_credential": wdigest_use_logon_credential,
        "wdigest_cleartext_disabled": wdigest_safe,
        "credential_guard_running": credential_guard_running,
        "advisories": advisories,
        "status": status,
    }


def query_windows_credential_hardening() -> Dict[str, Any]:
    """Read-only Windows query inspecting LSA RunAsPPL and WDigest UseLogonCredential registry values."""
    cmd = [
        "powershell",
        "-NoProfile",
        "-Command",
        (
            "$lsa=(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL; "
            "$wd=(Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest' -Name UseLogonCredential -ErrorAction SilentlyContinue).UseLogonCredential; "
            "@{RunAsPPL=$lsa; UseLogonCredential=$wd} | ConvertTo-Json"
        ),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8)
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout.lstrip("\ufeff"))
            if isinstance(data, list) and data:
                data = data[0]
            if not isinstance(data, dict):
                data = {}
            raw_ppl = data.get("RunAsPPL")
            raw_wd = data.get("UseLogonCredential")
            ppl = int(raw_ppl) if isinstance(raw_ppl, (int, float)) and not isinstance(raw_ppl, bool) else None
            wd = int(raw_wd) if isinstance(raw_wd, (int, float)) and not isinstance(raw_wd, bool) else None
            return evaluate_credential_guard_signals(ppl, wd)
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        pass
    return evaluate_credential_guard_signals(None, None)


def execute_defender_posture_checker(
    check_firewall: bool = True,
    check_antivirus: bool = True,
) -> Dict[str, Any]:
    """Evaluate host endpoint defensive posture honestly without fabricating healthy scores on error."""
    is_win = platform.system().lower() == "windows"
    defender_data = query_windows_defender() if (is_win and check_antivirus) else {"realtime_protection": None, "status": "skipped"}
    firewall_data = query_windows_firewall() if (is_win and check_firewall) else {"firewall_active": None, "status": "skipped"}
    credential_hardening = (
        query_windows_credential_hardening()
        if (is_win and check_antivirus)
        else evaluate_credential_guard_signals(None, None)
    )

    antivirus_healthy = (
        defender_data.get("realtime_protection") is True
        and defender_data.get("status") == "active"
    )
    firewall_healthy = firewall_data.get("firewall_active") is True
    posture_score = (50 if antivirus_healthy else 0) + (50 if firewall_healthy else 0)
    both_unavailable = (
        defender_data.get("status") in ("unavailable", "skipped")
        and firewall_data.get("status") in ("unavailable", "skipped")
    )
    grade = (
        "UNAVAILABLE"
        if both_unavailable
        else ("SECURE" if posture_score == 100 else ("MODERATE" if posture_score >= 50 else "AT_RISK"))
    )

    alerts: List[str] = []
    if defender_data.get("tamper_protection") is False:
        alerts.append("Defender Tamper Protection is disabled (IsTamperProtected=False).")
    if defender_data.get("behavior_monitor") is False:
        alerts.append("Defender Behavior Monitoring is disabled.")
    if defender_data.get("ioav_protection") is False:
        alerts.append("Defender IOAV download/attachment scanning is disabled.")
    sig_age = defender_data.get("signature_age_days")
    if isinstance(sig_age, int) and sig_age > 7:
        alerts.append(f"Defender AV signatures are stale ({sig_age} days old; update threat definitions).")
    alerts.extend(str(item) for item in (credential_hardening.get("advisories") or []))

    posture_status = (
        "unsupported_platform"
        if not is_win
        else ("unavailable" if both_unavailable else "success")
    )

    return {
        "status": posture_status,
        "telemetry_available": not both_unavailable,
        "platform": platform.system(),
        "overall_posture_score": posture_score,
        "posture_grade": grade,
        "defender": defender_data,
        "firewall": firewall_data,
        "credential_hardening": credential_hardening,
        "alerts": alerts,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for posture checker."""
    parser = argparse.ArgumentParser(
        description="Endpoint defensive posture checker for antivirus and firewall verification."
    )
    parser.add_argument(
        "--no-firewall",
        dest="check_firewall",
        action="store_false",
        help="Skip firewall state verification",
    )
    parser.add_argument(
        "--no-antivirus",
        dest="check_antivirus",
        action="store_false",
        help="Skip antivirus / Windows Defender status verification",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for posture checker."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_defender_posture_checker(
            check_firewall=args.check_firewall,
            check_antivirus=args.check_antivirus,
        )
        if result["status"] != "success":
            sys.stderr.write(
                f"Defender posture checker: {result['status'].upper()} "
                f"(Grade: {result['posture_grade']})\n"
            )
            return 2
        print(f"Endpoint Defensive Posture Score: {result['overall_posture_score']}/100 [{result['posture_grade']}]")
        print(f"Windows Defender Real-time Protection: {result['defender'].get('realtime_protection')}")
        print(f"Host Firewall Active: {result['firewall'].get('firewall_active')}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Posture checker error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
