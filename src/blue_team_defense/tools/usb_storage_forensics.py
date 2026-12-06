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

    Never fabricates mock USB hardware records unless `include_sample_fallback=True` is explicitly requested.
    """
    is_win = platform.system().lower() == "windows"
    if not (is_win and scan_registry):
        devices = list(_SAMPLE_FALLBACK_DEVICES) if include_sample_fallback else []
        data_source = "sample_fallback" if include_sample_fallback else "skipped"
    else:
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
            data_source = "windows_registry"
        elif include_sample_fallback:
            devices = list(_SAMPLE_FALLBACK_DEVICES)
            data_source = "sample_fallback"
        else:
            data_source = "empty"

    return {
        "status": "success",
        "platform": platform.system(),
        "data_source": data_source,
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
        print(f"Historical USB Devices Identified: {result['devices_found_count']} (Source: {result['data_source']})")
        for dev in result["usb_devices"]:
            print(f"  - [{dev['serial_number']}] {dev['friendly_name']} ({dev['device_id']})")
        return 0
    except Exception as exc:
        sys.stderr.write(f"USB forensics error: {exc}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
