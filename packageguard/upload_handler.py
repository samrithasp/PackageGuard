"""Safe upload handling and strict ZIP extraction validation.

PackageGuard treats every uploaded file as untrusted:
- Never executes uploaded Python files.
- Never writes extracted ZIP entries to disk; reads eligible files directly into memory.
- Enforces file type, file size, entry count, uncompressed total size, and compression ratio limits.
- Blocks ZIP path traversal (..), absolute paths, Windows drive prefixes, backslashes, and symlinks.
"""

from __future__ import annotations

import io
import os
import posixpath
import re
import stat
import zipfile
from typing import Tuple

from .config import (
    ALLOWED_ARCHIVE_EXTENSIONS,
    ALLOWED_PY_EXTENSIONS,
    MAX_COMPRESSION_RATIO,
    MAX_EXTRACTED_TOTAL_BYTES,
    MAX_PY_FILE_BYTES,
    MAX_REQ_FILE_BYTES,
    MAX_ZIP_BYTES,
    MAX_ZIP_ENTRIES,
)
from .models import UploadedTextFile


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_UNSAFE_DISPLAY_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_filename(name: str) -> str:
    """Return a clean, display-safe relative filename without control chars."""
    cleaned = _UNSAFE_DISPLAY_RE.sub("", name).replace("\\", "/").strip()
    return cleaned or "unnamed_file"


def validate_safe_zip_member_path(member_name: str) -> Tuple[bool, str, str]:
    """Validate that a ZIP member path cannot escape an extraction root.

    Returns (is_safe, normalized_posix_path, reason_if_unsafe).
    """
    if not member_name or "\x00" in member_name:
        return False, "", "Contains empty path or null byte."

    # Reject Windows drive letters (e.g., C:\foo or C:foo)
    if _WINDOWS_DRIVE_RE.match(member_name):
        return False, "", "Contains a drive-letter prefix (absolute path)."

    # Normalize backslashes so Windows-style traversal like ..\evil.py is caught
    slash_normalized = member_name.replace("\\", "/")

    # Reject absolute POSIX/UNC paths
    if slash_normalized.startswith("/"):
        return False, "", "Contains an absolute or UNC path."

    # Reject explicit parent traversal components BEFORE normalization
    parts = slash_normalized.split("/")
    if any(part == ".." for part in parts):
        return False, "", "Contains parent directory traversal ('..')."

    # Normalize redundant slashes / '.' components
    normalized = posixpath.normpath(slash_normalized)
    if normalized in ("", ".", "..") or normalized.startswith("../") or normalized.startswith("/"):
        return False, "", "Resolves outside the safe project root."

    return True, normalized, ""


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    """Detect POSIX symbolic links stored inside a ZIP archive."""
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def _is_requirements_filename(normalized_path: str) -> bool:
    """Match requirements.txt or requirements-*.txt (e.g., requirements_sample.txt)."""
    base = posixpath.basename(normalized_path).lower()
    return base == "requirements.txt" or (
        base.startswith("requirements") and base.endswith(".txt")
    )


def validate_single_python_upload(filename: str, data: bytes) -> Tuple[UploadedTextFile | None, str | None]:
    """Validate a single uploaded .py file."""
    safe_name = sanitize_filename(os.path.basename(filename.replace("\\", "/")))
    _, ext = os.path.splitext(safe_name.lower())
    if ext not in ALLOWED_PY_EXTENSIONS:
        return None, f"Skipped '{safe_name}': only .py Python files are supported here."
    if len(data) > MAX_PY_FILE_BYTES:
        limit_mb = MAX_PY_FILE_BYTES // (1024 * 1024)
        return None, f"Skipped '{safe_name}': exceeds the {limit_mb} MB per-file size limit."
    return UploadedTextFile(
        filename=safe_name,
        content_bytes=data,
        size_bytes=len(data),
        source="upload",
    ), None


def validate_requirements_upload(filename: str, data: bytes) -> Tuple[UploadedTextFile | None, str | None]:
    """Validate an uploaded requirements.txt file."""
    safe_name = sanitize_filename(os.path.basename(filename.replace("\\", "/")))
    if not safe_name.lower().endswith(".txt"):
        return None, f"Skipped '{safe_name}': dependency file must be a .txt file."
    if len(data) > MAX_REQ_FILE_BYTES:
        limit_mb = MAX_REQ_FILE_BYTES // (1024 * 1024)
        return None, f"Skipped '{safe_name}': exceeds the {limit_mb} MB dependency file limit."
    return UploadedTextFile(
        filename=safe_name,
        content_bytes=data,
        size_bytes=len(data),
        source="upload",
    ), None


def extract_zip_safely(
    archive_name: str,
    data: bytes,
) -> Tuple[list[UploadedTextFile], list[UploadedTextFile], list[str]]:
    """Safely inspect and read eligible files from an uploaded ZIP archive in memory.

    Returns:
        (python_files, requirement_files, warnings)
    """
    safe_archive = sanitize_filename(os.path.basename(archive_name.replace("\\", "/")))
    warnings: list[str] = []
    py_files: list[UploadedTextFile] = []
    req_files: list[UploadedTextFile] = []

    _, ext = os.path.splitext(safe_archive.lower())
    if ext not in ALLOWED_ARCHIVE_EXTENSIONS:
        warnings.append(f"Rejected '{safe_archive}': only .zip archives are accepted.")
        return py_files, req_files, warnings

    if len(data) > MAX_ZIP_BYTES:
        limit_mb = MAX_ZIP_BYTES // (1024 * 1024)
        warnings.append(f"Rejected '{safe_archive}': exceeds the {limit_mb} MB archive limit.")
        return py_files, req_files, warnings

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except (zipfile.BadZipFile, OSError, ValueError):
        warnings.append(f"Rejected '{safe_archive}': not a valid or readable ZIP archive.")
        return py_files, req_files, warnings

    with zf:
        entries = zf.infolist()
        if len(entries) > MAX_ZIP_ENTRIES:
            warnings.append(
                f"Rejected '{safe_archive}': contains {len(entries)} entries "
                f"(limit is {MAX_ZIP_ENTRIES})."
            )
            return py_files, req_files, warnings

        total_read_bytes = 0
        seen_paths: set[str] = set()

        for info in entries:
            if info.is_dir():
                continue

            # Block encrypted entries safely (cannot scan without secrets)
            if info.flag_bits & 0x1:
                warnings.append(
                    f"Skipped encrypted entry inside '{safe_archive}'."
                )
                continue

            # Block symlinks
            if _is_zip_symlink(info):
                warnings.append(
                    f"Blocked symbolic link entry inside '{safe_archive}' for safety."
                )
                continue

            # Anti-zip-slip path validation
            is_safe, norm_path, reason = validate_safe_zip_member_path(info.filename)
            if not is_safe:
                warnings.append(
                    f"Blocked unsafe ZIP path '{sanitize_filename(info.filename)}': {reason}"
                )
                continue

            # Skip common cache/virtualenv noise safely
            parts_lower = [p.lower() for p in norm_path.split("/")]
            if "__pycache__" in parts_lower or ".git" in parts_lower:
                continue

            is_py = norm_path.lower().endswith(".py")
            is_req = _is_requirements_filename(norm_path)
            if not is_py and not is_req:
                continue

            # Check declared compression ratio & single-file limits before reading
            per_file_limit = MAX_PY_FILE_BYTES if is_py else MAX_REQ_FILE_BYTES
            if info.file_size > per_file_limit:
                warnings.append(
                    f"Skipped '{norm_path}': uncompressed size exceeds safety limit."
                )
                continue

            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                warnings.append(
                    f"Blocked '{norm_path}': suspicious compression ratio (possible zip bomb)."
                )
                continue

            if total_read_bytes + info.file_size > MAX_EXTRACTED_TOTAL_BYTES:
                warnings.append(
                    f"Stopped reading '{safe_archive}': total uncompressed size limit reached."
                )
                break

            # Read strictly bounded bytes (protects against lying ZIP headers)
            try:
                with zf.open(info, mode="r") as member_stream:
                    raw = member_stream.read(per_file_limit + 1)
            except (RuntimeError, zipfile.BadZipFile, OSError, EOFError):
                warnings.append(f"Skipped '{norm_path}': could not safely read archive entry.")
                continue

            if len(raw) > per_file_limit:
                warnings.append(
                    f"Skipped '{norm_path}': actual uncompressed content exceeded limit."
                )
                continue

            if total_read_bytes + len(raw) > MAX_EXTRACTED_TOTAL_BYTES:
                warnings.append(
                    f"Stopped reading '{safe_archive}': total uncompressed content limit reached."
                )
                break

            # Deduplicate repeated normalized paths
            if norm_path in seen_paths:
                warnings.append(f"Skipped duplicate entry '{norm_path}' inside '{safe_archive}'.")
                continue
            seen_paths.add(norm_path)

            total_read_bytes += len(raw)
            uploaded = UploadedTextFile(
                filename=norm_path,
                content_bytes=raw,
                size_bytes=len(raw),
                source="zip",
            )
            if is_py:
                py_files.append(uploaded)
            else:
                req_files.append(uploaded)

    if not py_files and not req_files and not warnings:
        warnings.append(
            f"No Python (.py) or requirements.txt files were found in '{safe_archive}'."
        )

    return py_files, req_files, warnings
