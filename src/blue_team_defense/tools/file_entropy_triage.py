"""File entropy triage tool for detecting packed, compressed, or encrypted payloads."""

from __future__ import annotations

import argparse
import collections
import math
import os
import sys
from typing import Any, Dict, List, Optional

from blue_team_defense.tools._privacy import (
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    sanitize_ioc_text,
    verify_open_regular_handle,
    verify_regular_file_lstat,
)

_MAX_TRIAGE_BYTES = 128 * 1024 * 1024


def _shannon_from_counts(counts: collections.Counter[int], length: int) -> float:
    if length <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 4)


def calculate_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    return _shannon_from_counts(collections.Counter(data), len(data))


def execute_file_entropy_triage(
    file_path: str,
    chunk_size: int = 2048,
    threshold: float = 7.2,
) -> Dict[str, Any]:
    """Analyze file entropy in sequential chunks to detect packing or encryption."""
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        return {
            "status": "error",
            "message": f"Invalid chunk_size ({chunk_size}): must be a positive integer.",
        }
    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not math.isfinite(float(threshold))
        or threshold < 0.0
        or threshold > 8.0
    ):
        return {
            "status": "error",
            "message": f"Invalid threshold ({threshold}): must be a finite number between 0.0 and 8.0.",
        }
    if has_control_chars(file_path):
        return {
            "status": "error",
            "message": "Target file path must be a clean string without control characters.",
        }
    if is_symlink_or_reparse(file_path) or has_symlink_or_reparse_ancestor(file_path):
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Refusing symlink/reparse target file: {file_path}"),
        }
    try:
        pre_stat = verify_regular_file_lstat(file_path)
    except FileNotFoundError:
        return {
            "status": "error",
            "message": sanitize_ioc_text(f"Target file not found: {file_path}"),
        }
    except (OSError, ValueError) as exc:
        return {
            "status": "error",
            "message": sanitize_ioc_text(str(exc)),
        }
    file_size = getattr(pre_stat, "st_size", 0)
    if file_size > _MAX_TRIAGE_BYTES:
        return {
            "status": "error",
            "message": sanitize_ioc_text(
                f"Target file exceeds maximum triage size ({_MAX_TRIAGE_BYTES} bytes): {file_path}"
            ),
        }

    chunk_entropies: List[Dict[str, Any]] = []
    total_counts: collections.Counter[int] = collections.Counter()
    total_bytes_read = 0

    try:
        with open(file_path, "rb") as f:
            fst = verify_open_regular_handle(file_path, f, pre_stat)
            if fst is not None and getattr(fst, "st_size", 0) > _MAX_TRIAGE_BYTES:
                return {
                    "status": "error",
                    "message": sanitize_ioc_text(
                        f"Target file exceeds maximum triage size ({_MAX_TRIAGE_BYTES} bytes): {file_path}"
                    ),
                }
            offset = 0
            while total_bytes_read <= _MAX_TRIAGE_BYTES:
                step = min(chunk_size, _MAX_TRIAGE_BYTES + 1 - total_bytes_read)
                chunk = f.read(step)
                if not chunk:
                    break
                chunk_len = len(chunk)
                if total_bytes_read + chunk_len > _MAX_TRIAGE_BYTES:
                    return {
                        "status": "error",
                        "message": sanitize_ioc_text(
                            f"Target file exceeds maximum triage size ({_MAX_TRIAGE_BYTES} bytes): {file_path}"
                        ),
                    }
                ent = calculate_shannon_entropy(chunk)
                chunk_entropies.append({
                    "offset": offset,
                    "length": chunk_len,
                    "entropy": ent,
                    "exceeds_threshold": ent >= threshold,
                })
                total_counts.update(chunk)
                total_bytes_read += chunk_len
                offset += chunk_len
    except (OSError, ValueError) as exc:
        return {
            "status": "error",
            "message": sanitize_ioc_text(str(exc)),
        }

    overall_entropy = _shannon_from_counts(total_counts, total_bytes_read)
    high_entropy_chunks = sum(1 for c in chunk_entropies if c["exceeds_threshold"])
    high_entropy_ratio = round(high_entropy_chunks / len(chunk_entropies), 2) if chunk_entropies else 0.0

    # Classification
    if overall_entropy >= 7.5:
        classification = "ENCRYPTED_OR_PACKED"
    elif overall_entropy >= 6.8:
        classification = "COMPRESSED_OR_HIGH_ENTROPY"
    elif overall_entropy >= 4.5:
        classification = "NATIVE_CODE_OR_DATA"
    else:
        classification = "PLAIN_TEXT_OR_SPARSE"

    return {
        "status": "success",
        "file_path": sanitize_ioc_text(os.path.abspath(file_path)),
        "file_size_bytes": file_size,
        "overall_entropy": overall_entropy,
        "classification": classification,
        "entropy_threshold": threshold,
        "total_chunks": len(chunk_entropies),
        "high_entropy_chunks_count": high_entropy_chunks,
        "high_entropy_ratio": high_entropy_ratio,
        "chunk_samples": chunk_entropies[:10],
    }


def build_parser() -> argparse.ArgumentParser:
    """Build command line argument parser for file entropy triage."""
    parser = argparse.ArgumentParser(
        description="File entropy triage tool for detecting packed, compressed, or encrypted payloads."
    )
    parser.add_argument("--file", "-f", required=True, help="Path to target file for entropy analysis")
    parser.add_argument("--chunk-size", "-c", type=int, default=2048, help="Byte chunk size for block analysis (default: 2048)")
    parser.add_argument("--threshold", "-t", type=float, default=7.2, help="Entropy threshold (default: 7.2 bits)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for file entropy triage."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = execute_file_entropy_triage(
            file_path=args.file,
            chunk_size=args.chunk_size,
            threshold=args.threshold,
        )
        if result.get("status") == "error":
            sys.stderr.write(f"Error: {result.get('message')}\n")
            return 1

        print(f"File: {result['file_path']} ({result['file_size_bytes']} bytes)")
        print(f"Overall Entropy: {result['overall_entropy']}/8.0 bits")
        print(f"Classification: {result['classification']}")
        print(f"High Entropy Chunks: {result['high_entropy_chunks_count']}/{result['total_chunks']} ({result['high_entropy_ratio'] * 100}%)")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Entropy triage error: {sanitize_ioc_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
