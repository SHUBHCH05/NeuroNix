"""Input validation and filename sanitization helpers."""

import re
from pathlib import Path
from typing import Optional, Set

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

SUPPORTED_FILE_EXTENSIONS: Set[str] = {
    ".pdf",
    ".apk",
    ".zip",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".bmp",
}

SUPPORTED_AUDIO_EXTENSIONS: Set[str] = {
    ".mp3",
    ".wav",
    ".m4a",
    ".aac",
}

EXTENSION_TO_CATEGORY = {
    ".pdf": "pdf",
    ".apk": "apk",
    ".zip": "zip",
    ".doc": "doc",
    ".docx": "docx",
    ".xls": "xls",
    ".xlsx": "xlsx",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".webp": "image",
    ".gif": "image",
    ".bmp": "image",
}


def sanitize_filename(filename: Optional[str], fallback: str = "upload.bin") -> str:
    """Strip directory paths and unsafe control characters from an uploaded filename."""
    if not filename:
        return fallback
    # Normalize Windows/POSIX separators before taking basename
    normalized = filename.replace("\\", "/")
    base = Path(normalized).name
    cleaned = re.sub(r"[^\w.\-() ]+", "_", base).strip()
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned[:180]


def get_file_extension(filename: str) -> str:
    """Return lowercased file extension including leading dot."""
    return Path(filename).suffix.lower()


def is_valid_sha256(value: str) -> bool:
    """Validate that a string is a 64-character hex SHA-256 digest."""
    return bool(SHA256_RE.match(value.strip()))


def validate_supported_file_extension(filename: str) -> str:
    """Return normalized extension if supported, otherwise raise ValueError."""
    ext = get_file_extension(filename)
    if ext not in SUPPORTED_FILE_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_FILE_EXTENSIONS))
        raise ValueError(
            f"Unsupported file type '{ext or 'unknown'}'. Supported formats: {allowed}."
        )
    return ext


def validate_supported_audio_extension(filename: str) -> str:
    """Return normalized audio extension if supported, otherwise raise ValueError."""
    ext = get_file_extension(filename)
    if ext not in SUPPORTED_AUDIO_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_AUDIO_EXTENSIONS))
        raise ValueError(
            f"Unsupported audio format '{ext or 'unknown'}'. Supported formats: {allowed}."
        )
    return ext
