"""Safe temporary file handling and archive security guards."""

import os
import posixpath
import stat
import tempfile
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List


class UnsafeArchiveError(ValueError):
    """Raised when an archive violates path traversal, symlink, or zip-bomb limits."""


@dataclass
class ZipSafetyReport:
    """Metadata and security flags gathered while inspecting a ZIP container."""

    entry_count: int = 0
    total_compressed_bytes: int = 0
    total_uncompressed_bytes: int = 0
    max_compression_ratio: float = 0.0
    entries: List[str] = field(default_factory=list)
    truncated_entries: bool = False
    has_encrypted_entries: bool = False
    suspicious_entries: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@contextmanager
def safe_temp_file(data: bytes, suffix: str = ".bin") -> Iterator[Path]:
    """Write bytes to a restricted temporary file and guarantee deletion afterward."""
    fd, raw_path = tempfile.mkstemp(prefix="neuronix_", suffix=suffix)
    path = Path(raw_path)
    try:
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
        yield path
    finally:
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass


def is_unsafe_archive_path(member_name: str) -> bool:
    """Detect path traversal, absolute paths, or Windows drive prefixes in archive members."""
    if not member_name:
        return True
    if "\x00" in member_name:
        return True
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    cleaned = posixpath.normpath(normalized)
    if cleaned == ".." or cleaned.startswith("../") or "/../" in f"/{normalized}":
        return True
    return False


def is_symlink_zipinfo(info: zipfile.ZipInfo) -> bool:
    """Return True if the ZIP entry external attributes indicate a POSIX symlink."""
    unix_mode = info.external_attr >> 16
    return stat.S_ISLNK(unix_mode)


def inspect_zip_safety(
    zf: zipfile.ZipFile,
    max_entries: int = 500,
    max_uncompressed_bytes: int = 100 * 1024 * 1024,
    max_compression_ratio: float = 100.0,
) -> ZipSafetyReport:
    """Inspect ZIP central directory for traversal, symlinks, and zip-bomb indicators."""
    report = ZipSafetyReport()
    infos = zf.infolist()
    report.entry_count = len(infos)

    if report.entry_count > max_entries:
        report.errors.append(
            f"Archive contains {report.entry_count} entries, exceeding the limit of {max_entries}."
        )

    for idx, info in enumerate(infos):
        name = info.filename
        if idx < 100:
            report.entries.append(name)
        else:
            report.truncated_entries = True

        if is_unsafe_archive_path(name):
            report.errors.append(f"Unsafe archive entry path detected: {name}")

        if is_symlink_zipinfo(info):
            report.errors.append(f"Symbolic link entry detected in archive: {name}")

        if info.flag_bits & 0x1:
            report.has_encrypted_entries = True

        report.total_compressed_bytes += max(0, info.compress_size)
        report.total_uncompressed_bytes += max(0, info.file_size)

        if info.file_size > 1024 * 1024:
            if info.compress_size == 0:
                report.errors.append(
                    f"Suspicious zero-compressed-size large entry (zip-bomb indicator): {name}"
                )
            else:
                ratio = info.file_size / info.compress_size
                if ratio > report.max_compression_ratio:
                    report.max_compression_ratio = round(ratio, 2)
                if ratio > max_compression_ratio:
                    report.errors.append(
                        f"Extreme compression ratio ({ratio:.1f}:1) in entry '{name}' (zip-bomb guard)."
                    )

        lower = name.lower()
        if any(
            lower.endswith(ext)
            for ext in (".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".apk", ".dll")
        ):
            report.suspicious_entries.append(name)

    if report.total_uncompressed_bytes > max_uncompressed_bytes:
        mb = report.total_uncompressed_bytes / (1024 * 1024)
        limit_mb = max_uncompressed_bytes / (1024 * 1024)
        report.errors.append(
            f"Total uncompressed archive size ({mb:.1f} MB) exceeds limit ({limit_mb:.1f} MB)."
        )

    return report


def safe_read_zip_member(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    max_bytes: int = 2 * 1024 * 1024,
) -> bytes:
    """Read a ZIP member with a hard byte cap so crafted sizes cannot exhaust memory."""
    if is_unsafe_archive_path(info.filename) or is_symlink_zipinfo(info):
        raise UnsafeArchiveError(f"Refusing to read unsafe entry: {info.filename}")
    with zf.open(info, "r") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        return data[:max_bytes]
    return data
