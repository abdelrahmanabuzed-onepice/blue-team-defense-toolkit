"""USB storage device forensics analyzer for historical insertion and device metadata tracing."""

import argparse
import platform
import sys
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import sanitize_ioc_text

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore


def query_usbstor_registry() -> List[Dict[str, Any]]:
    """Scan HKLM SYSTEM CurrentControlSet Enum USBSTOR registry key for device history."""
    devices: List[Dict[str, Any]] = []
    if winreg is None:
        return devices

    usbstor_path = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, usbstor_path, 0, winreg.KEY_READ) as usbstor_key:
            num_subkeys = winreg.QueryInfoKey(usbstor_key)[0]
            for idx in range(num_subkeys):
                device_type_name = winreg.EnumKey(usbstor_key, idx)
                device_subkey_path = f"{usbstor_path}\\{device_type_name}"
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, device_subkey_path, 0, winreg.KEY_READ) as dev_key:
                        serial_count = winreg.QueryInfoKey(dev_key)[0]
                        for s_idx in range(serial_count):
                            serial_number = winreg.EnumKey(dev_key, s_idx)
                            serial_path = f"{device_subkey_path}\\{serial_number}"
                            friendly_name = ""
                            try:
                                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, serial_path, 0, winreg.KEY_READ) as inst_key:
                                    try:
                                        friendly_name = winreg.QueryValueEx(inst_key, "FriendlyName")[0]
                                    except OSError:
                                        pass
                            except OSError:
                                pass

                            devices.append({
                                "device_id": device_type_name,
                                "serial_number": serial_number,
                                "friendly_name": friendly_name or "Generic Storage Device",
                            })
                except OSError:
                    continue
    except (OSError, PermissionError):
        pass

    return devices


_SAMPLE_FALLBACK_DEVICES: List[Dict[str, str]] = [
    {"device_id": "Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00", "serial_number": "0401490218201201", "friendly_name": "SanDisk Ultra USB 3.0 (Demo Sample)"},
    {"device_id": "Disk&Ven_Kingston&Prod_DataTraveler&Rev_PMAP", "serial_number": "60A44C4139", "friendly_name": "Kingston DataTraveler 3.0 (Demo Sample)"},
]


def execute_usb_storage_forensics(
    scan_registry: bool = True,
    include_sample_fallback: bool = False,
) -> Dict[str, Any]:
    """Perform digital forensics inspection for historical USB mass storage device connections.

    Only a real Windows USBSTOR registry read is reported as a finding set. On any other
    platform, or when the scan is disabled, the result says so explicitly instead of
    reporting a successful empty scan. Demo records are labelled as sample data and are
    never mixed into a real result.
    """
    system_name = platform.system()
    is_win = system_name.lower() == "windows"
    reason: Optional[str] = None
    is_sample_data = False

    if is_win and scan_registry:
        raw_devices = query_usbstor_registry()
        devices = [
            {
                "device_id": sanitize_ioc_text(str(d.get("device_id", ""))),
                "serial_number": sanitize_ioc_text(str(d.get("serial_number", ""))),
                "friendly_name": sanitize_ioc_text(str(d.get("friendly_name", ""))),
            }
            for d in raw_devices
        ]
        if devices:
            status = "success"
            data_source = "windows_registry"
        else:
            status = "success"
            data_source = "empty"
            reason = "USBSTOR registry read completed; no connected-device history present."
    elif include_sample_fallback:
        devices = list(_SAMPLE_FALLBACK_DEVICES)
        status = "sample_data"
        data_source = "sample_fallback"
        is_sample_data = True
        reason = (
            "Demo sample devices were requested by the caller. They were not read from this "
            f"host ({system_name}) and are not evidence of any real USB device."
        )
    elif not is_win:
        devices = []
        if scan_registry:
            status = "unsupported_platform"
            data_source = "unavailable"
            reason = (
                "USBSTOR registry enumeration is Windows-only; no USB device history can be "
                f"read on {system_name}."
            )
        else:
            status = "skipped"
            data_source = "skipped"
            reason = "Registry scan disabled by the caller (scan_registry=False)."
    else:
        devices = []
        status = "skipped"
        data_source = "skipped"
        reason = "Registry scan disabled by the caller (scan_registry=False)."

    return {
        "status": status,
        "platform": system_name,
        "data_source": data_source,
        "data_available": status == "success",
        "is_sample_data": is_sample_data,
        "reason": reason,
        "devices_found_count": len(devices),
        "usb_devices": devices,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for USB forensics."""
    parser = argparse.ArgumentParser(
        description="USB storage device forensics analyzer for historical connection metadata."
    )
    parser.add_argument(
        "--no-registry",
        dest="scan_registry",
        action="store_false",
        help="Skip Windows registry USBSTOR enumeration",
    )
    parser.add_argument(
        "--sample-fallback",
        dest="include_sample_fallback",
        action="store_true",
        help="Include demo sample devices if no live USB history is found",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for USB forensics."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_usb_storage_forensics(
            scan_registry=args.scan_registry,
            include_sample_fallback=args.include_sample_fallback,
        )
        if result["status"] != "success":
            sys.stderr.write(f"USB forensics: {result['status'].upper()} - {result.get('reason')}\n")
            if not result["is_sample_data"]:
                sys.stderr.write("No USB device history was read on this host.\n")
                return 2
            sys.stderr.write("The records below are DEMO SAMPLES, not findings.\n")
        print(f"Historical USB Devices Identified: {result['devices_found_count']} (Source: {result['data_source']})")
        for dev in result["usb_devices"]:
            print(f"  - [{dev['serial_number']}] {dev['friendly_name']} ({dev['device_id']})")
        return 0
    except Exception as exc:
        sys.stderr.write(f"USB forensics error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
