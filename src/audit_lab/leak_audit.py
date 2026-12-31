"""Backward-compatible facade re-exporting non-executing OCI/local leak scanning."""

from __future__ import annotations

from audit_lab.oci_scan import (
    BACKUP_SUFFIXES,
    DEFAULT_FORBIDDEN_NAMES,
    DEFAULT_SCAN_DIRS,
    MAX_SCAN_FILE_BYTES,
    LeakFinding,
    LeakReport,
    audit_image_leaks,
    scan_git_history_local,
    scan_image_tar_path,
    scan_local_directory,
    scan_text_blobs,
)

__all__ = [
    "BACKUP_SUFFIXES",
    "DEFAULT_FORBIDDEN_NAMES",
    "DEFAULT_SCAN_DIRS",
    "MAX_SCAN_FILE_BYTES",
    "LeakFinding",
    "LeakReport",
    "audit_image_leaks",
    "scan_git_history_local",
    "scan_image_tar_path",
    "scan_local_directory",
    "scan_text_blobs",
]
