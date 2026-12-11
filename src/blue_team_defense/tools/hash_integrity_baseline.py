"""Hash integrity baseline manager and file tampering detection engine."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import (
    atomic_write_text,
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    read_safe_text_file,
    sanitize_ioc_text,
    verify_open_regular_handle,
    verify_regular_file_lstat,
)


def hash_file_sha256(path: str) -> Optional[str]:
    """Calculate SHA-256 digest of a regular, non-symlink file."""
    if _is_reparse_or_symlink(path) or has_symlink_or_reparse_ancestor(path):
        return None
    hasher = hashlib.sha256()
    try:
        pre_stat = verify_regular_file_lstat(path)
        with open(path, "rb") as f:
            verify_open_regular_handle(path, f, pre_stat)
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (OSError, PermissionError, ValueError):
        return None


def _is_reparse_or_symlink(path: str) -> bool:
    """Return True if path is a symlink or NTFS junction/reparse link."""
    return is_symlink_or_reparse(path)


def generate_directory_manifest(root_dir: str) -> Dict[str, str]:
    """Compute relative path SHA-256 mapping for regular files under root directory."""
    manifest: Dict[str, str] = {}
    abs_root = os.path.abspath(root_dir)

    for root, dirs, files in os.walk(abs_root, followlinks=False):
        dirs[:] = [
            d for d in sorted(dirs)
            if d not in (".git", "__pycache__", ".pytest_cache", "node_modules")
            and not _is_reparse_or_symlink(os.path.join(root, d))
        ]
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            if _is_reparse_or_symlink(fpath):
                continue
            rel_path = os.path.relpath(fpath, abs_root)
            digest = hash_file_sha256(fpath)
            if digest:
                manifest[rel_path] = digest

    return manifest


def compare_manifests(baseline: Dict[str, str], current: Dict[str, str]) -> Dict[str, Any]:
    """Compare baseline manifest against current state to isolate tampering or changes."""
    added = [p for p in current if p not in baseline]
    removed = [p for p in baseline if p not in current]
    modified = [p for p in current if p in baseline and current[p] != baseline[p]]

    return {
        "tampering_detected": len(modified) > 0 or len(added) > 0 or len(removed) > 0,
        "modified_count": len(modified),
        "modified_files": [sanitize_ioc_text(p) for p in modified],
        "added_count": len(added),
        "added_files": [sanitize_ioc_text(p) for p in added],
        "removed_count": len(removed),
        "removed_files": [sanitize_ioc_text(p) for p in removed],
    }


def execute_hash_integrity_baseline(
    directory: str = ".",
    baseline_file: Optional[str] = None,
    mode: str = "create",
) -> Dict[str, Any]:
    """Create directory integrity hash manifest or compare against existing baseline."""
    if has_control_chars(directory) or (baseline_file is not None and has_control_chars(baseline_file)):
        return {
            "status": "error",
            "message": "Directory and baseline paths must be clean strings without control characters.",
        }
    target_dir = os.path.abspath(directory)
    if _is_reparse_or_symlink(target_dir) or has_symlink_or_reparse_ancestor(target_dir):
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Refusing symlink/reparse target directory: {target_dir}"),
        }
    if not os.path.isdir(target_dir):
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Target directory not found: {target_dir}"),
        }
    dest_baseline = os.path.abspath(baseline_file or os.path.join(target_dir, "integrity_manifest.json"))

    if _is_reparse_or_symlink(dest_baseline) or has_symlink_or_reparse_ancestor(dest_baseline):
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Refusing symlink/reparse baseline path: {dest_baseline}"),
        }

    if mode == "create":
        manifest = generate_directory_manifest(target_dir)
        atomic_write_text(dest_baseline, json.dumps(manifest, indent=2))
        return {
            "status": "success",
            "mode": "create",
            "directory": sanitize_ioc_text(target_dir),
            "baseline_file": sanitize_ioc_text(dest_baseline),
            "total_files_hashed": len(manifest),
        }

    else:
        # Check / Verify mode
        if not os.path.isfile(dest_baseline):
            return {
                "status": "error",
                "message": sanitize_ioc_text(f"Baseline file not found: {dest_baseline}"),
            }

        try:
            raw_json = read_safe_text_file(
                dest_baseline,
                max_bytes=32 * 1024 * 1024,
                encoding="utf-8-sig",
            )
            saved_manifest = json.loads(raw_json)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            return {
                "status": "error",
                "message": sanitize_ioc_text(f"Invalid baseline manifest '{dest_baseline}': {exc}"),
            }

        if not isinstance(saved_manifest, dict):
            return {
                "status": "error",
                "message": sanitize_ioc_text(f"Baseline manifest must be a JSON object: {dest_baseline}"),
            }

        current_manifest = generate_directory_manifest(target_dir)
        # Exclude the baseline file itself from comparison if inside target dir
        rel_baseline = os.path.relpath(dest_baseline, target_dir)
        saved_manifest.pop(rel_baseline, None)
        current_manifest.pop(rel_baseline, None)

        diff = compare_manifests(saved_manifest, current_manifest)

        return {
            "status": "success",
            "mode": "verify",
            "directory": sanitize_ioc_text(target_dir),
            "baseline_file": sanitize_ioc_text(dest_baseline),
            "baseline_files_count": len(saved_manifest),
            "current_files_count": len(current_manifest),
            **diff,
        }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for integrity baseline."""
    parser = argparse.ArgumentParser(
        description="Hash integrity baseline manager and file tampering detection engine."
    )
    parser.add_argument("--dir", "-d", default=".", help="Target directory to audit (default: current directory)")
    parser.add_argument("--baseline", "-b", help="Path to JSON baseline file")
    parser.add_argument(
        "--mode",
        "-m",
        choices=["create", "verify"],
        default="create",
        help="Operation mode (create new baseline or verify existing)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for integrity baseline."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_hash_integrity_baseline(
            directory=args.dir,
            baseline_file=args.baseline,
            mode=args.mode,
        )
        if result.get("status") == "error":
            sys.stderr.write(f"Error: {result.get('message')}\n")
            return 1

        if args.mode == "create":
            print(f"Created baseline: {result['baseline_file']} ({result['total_files_hashed']} files hashed)")
        else:
            tampered = result.get("tampering_detected")
            state_msg = "TAMPERING DETECTED" if tampered else "INTEGRITY VERIFIED CLEAN"
            print(f"Status: {state_msg}")
            print(f"Modified: {result['modified_count']} | Added: {result['added_count']} | Removed: {result['removed_count']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Integrity baseline error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
