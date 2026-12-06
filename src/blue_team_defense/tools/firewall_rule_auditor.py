"""Host firewall rule auditor for overly permissive ports and broad network exposures."""

from __future__ import annotations

import argparse
import logging
import platform
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

from blue_team_defense.tools._privacy import redact_public_ips, sanitize_ioc_text

logger = logging.getLogger(__name__)

HIGH_RISK_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    135: "RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    6379: "Redis",
    27017: "MongoDB",
}

_FALLBACK_RULES: List[Dict[str, str]] = [
    {"Rule Name": "Remote Desktop - User Mode (TCP-In)", "Direction": "In", "Action": "Allow", "Enabled": "Yes", "LocalPort": "3389", "RemoteIP": "Any"},
    {"Rule Name": "Core Networking - DNS (UDP-Out)", "Direction": "Out", "Action": "Allow", "Enabled": "Yes", "LocalPort": "53", "RemoteIP": "Any"},
    {"Rule Name": "Permissive Any Port Test", "Direction": "In", "Action": "Allow", "Enabled": "Yes", "LocalPort": "Any", "RemoteIP": "Any"},
]


def _extract_high_risk_ports(local_port_spec: str) -> List[int]:
    """Parse single ports, comma lists, and port ranges (e.g. 135-139) for risky services."""
    matched: Set[int] = set()
    for token in (part.strip() for part in local_port_spec.split(",")):
        if not token:
            continue
        if "-" in token:
            start_s, end_s = token.split("-", 1)
            if start_s.strip().isdigit() and end_s.strip().isdigit():
                lo, hi = int(start_s.strip()), int(end_s.strip())
                if lo <= hi:
                    for risky in HIGH_RISK_PORTS:
                        if lo <= risky <= hi:
                            matched.add(risky)
        elif token.isdigit():
            port_num = int(token)
            if port_num in HIGH_RISK_PORTS:
                matched.add(port_num)
    return sorted(matched)


def query_windows_firewall_rules() -> List[Dict[str, str]]:
    """Parse active Windows firewall rules using netsh advfirewall."""
    rules: List[Dict[str, str]] = []
    cmd = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
        )
        if proc.returncode != 0:
            logger.warning("netsh exited with status %s: %s", proc.returncode, proc.stderr.strip())
            return rules

        current_rule: Dict[str, str] = {}
        for line in proc.stdout.splitlines():
            line_strip = line.strip()
            if not line_strip or line_strip.startswith("---"):
                if current_rule.get("Rule Name"):
                    rules.append(current_rule)
                    current_rule = {}
                continue
            if ":" in line_strip:
                k, v = line_strip.split(":", 1)
                current_rule[k.strip()] = v.strip()
        if current_rule.get("Rule Name"):
            rules.append(current_rule)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("Unable to query Windows Firewall rules via netsh: %s", exc)

    return rules


def _classify_rule(
    rule: Dict[str, str],
    flag_any_port: bool,
) -> Optional[Tuple[str, List[str]]]:
    """Evaluate an enabled Allow rule and return (severity, reasons) if permissive."""
    local_port_raw = rule.get("LocalPort", "")
    port_tokens = {tok.strip().lower() for tok in local_port_raw.split(",") if tok.strip()}
    remote_tokens = {tok.strip().lower() for tok in rule.get("RemoteIP", "").split(",") if tok.strip()}

    reasons: List[str] = []
    any_port = bool(port_tokens & {"any", "*"})
    any_remote = bool(remote_tokens & {"any", "*", "0.0.0.0/0", "::/0", "0.0.0.0-255.255.255.255"})
    risky_ports = _extract_high_risk_ports(local_port_raw)

    if flag_any_port and any_port:
        reasons.append("Allows ingress on ANY port")
    if any_remote:
        reasons.append("Allows traffic from ANY remote IP address")
    if risky_ports:
        labels = ", ".join(f"{p}/{HIGH_RISK_PORTS[p]}" for p in risky_ports)
        reasons.append(f"Exposes sensitive administrative/service port(s): {labels}")

    if not reasons:
        return None

    if any_port and any_remote:
        severity = "CRITICAL"
    elif risky_ports and any_remote:
        severity = "HIGH"
    elif risky_ports or (flag_any_port and any_port):
        severity = "HIGH"
    else:
        severity = "MEDIUM"
    return severity, reasons


def execute_firewall_rule_auditor(
    filter_direction: str = "inbound",
    flag_any_port: bool = True,
    rules_override: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Audit host firewall rules, isolating overly permissive and high-risk port entries."""
    is_win = platform.system().lower() == "windows"
    if rules_override is not None:
        raw_rules = rules_override
        rule_source = "custom_input"
    else:
        raw_rules = query_windows_firewall_rules() if is_win else []
        rule_source = "live_netsh" if raw_rules else "fallback_sample"
        if not raw_rules:
            raw_rules = list(_FALLBACK_RULES)

    permissive_rules: List[Dict[str, Any]] = []
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}

    for r in raw_rules:
        direction = r.get("Direction", "").lower()
        if filter_direction == "inbound" and "in" not in direction:
            continue
        if filter_direction == "outbound" and "out" not in direction:
            continue

        action = r.get("Action", "").lower()
        enabled = r.get("Enabled", "").lower()
        if action != "allow" or enabled != "yes":
            continue

        classified = _classify_rule(r, flag_any_port=flag_any_port)
        if classified is None:
            continue

        severity, reasons = classified
        severity_counts[severity] += 1
        permissive_rules.append({
            "rule_name": sanitize_ioc_text(r.get("Rule Name", "Unnamed")),
            "direction": r.get("Direction"),
            "protocol": r.get("Protocol"),
            "local_port": r.get("LocalPort"),
            "remote_ip": redact_public_ips(r.get("RemoteIP", "")),
            "severity": severity,
            "flags": reasons,
        })

    if severity_counts["CRITICAL"] > 0:
        highest_severity = "CRITICAL"
    elif severity_counts["HIGH"] > 0:
        highest_severity = "HIGH"
    elif severity_counts["MEDIUM"] > 0:
        highest_severity = "MEDIUM"
    else:
        highest_severity = "NONE"

    return {
        "status": "success",
        "platform": platform.system(),
        "rule_source": rule_source,
        "highest_severity": highest_severity,
        "summary_by_severity": severity_counts,
        "total_rules_audited": len(raw_rules),
        "permissive_rules_flagged_count": len(permissive_rules),
        "permissive_rules": permissive_rules[:25],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for firewall auditor."""
    parser = argparse.ArgumentParser(
        description="Host firewall rule auditor for overly permissive ports and network exposures."
    )
    parser.add_argument(
        "--direction",
        "-d",
        choices=["inbound", "outbound", "all"],
        default="inbound",
        help="Rule direction to audit (default: inbound)",
    )
    parser.add_argument(
        "--no-any-flag",
        dest="flag_any_port",
        action="store_false",
        help="Disable flagging rules with LocalPort=Any",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for firewall auditor."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_firewall_rule_auditor(
            filter_direction=args.direction,
            flag_any_port=args.flag_any_port,
        )
        print(
            f"Total Rules Audited: {result['total_rules_audited']} "
            f"(Source: {result['rule_source']}, Highest: {result['highest_severity']})"
        )
        print(f"Overly Permissive Rules Flagged: {result['permissive_rules_flagged_count']}")
        for r in result["permissive_rules"]:
            print(
                f"  - [{r['severity']}][{r['direction']}] {r['rule_name']}: "
                f"Port={r['local_port']}, RemoteIP={r['remote_ip']}"
            )
            for flag in r["flags"]:
                print(f"      [ALERT] {flag}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Firewall auditor error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
