"""Analysis endpoints for messages, file hashes, and uploaded files."""

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database.session import get_db
from app.i18n import normalize_language
from app.schemas.analyze import (
    FileAnalyzeResponse,
    FileHashCheckRequest,
    FileHashCheckResponse,
    MessageAnalyzeRequest,
    MessageAnalyzeResponse,
)
from app.schemas.call_settings import CallAnalyzeResponse
from app.security.logging import get_logger
from app.security.validators import (
    sanitize_filename,
    validate_supported_audio_extension,
    validate_supported_file_extension,
)
from app.services.call_analyzer import InvalidAudioError, analyze_call_recording
from app.services.file_analyzer import analyze_uploaded_file, check_file_hash
from app.services.message_analyzer import analyze_message

logger = get_logger(__name__)

router = APIRouter(prefix="/api/analyze", tags=["analyze"])


@router.post("/message", response_model=MessageAnalyzeResponse)
async def analyze_message_endpoint(
    payload: MessageAnalyzeRequest,
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> MessageAnalyzeResponse:
    """Analyze a suspicious text message for fraud, impersonation, and malicious links."""
    logger.info(
        "Analyzing message request (platform=%s, save_to_history=%s)",
        payload.source_platform or "unspecified",
        payload.save_to_history,
    )
    return await analyze_message(payload, settings, db)


@router.post("/file/hash-check", response_model=FileHashCheckResponse)
async def file_hash_check_endpoint(
    payload: FileHashCheckRequest,
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> FileHashCheckResponse:
    """Check a file SHA-256 hash against threat intelligence before uploading bytes."""
    logger.info(
        "Running SHA-256 hash check (sha256_prefix=%s, size=%d)",
        payload.sha256[:12],
        payload.file_size,
    )
    return await check_file_hash(payload, settings, db)


@router.post("/file", response_model=FileAnalyzeResponse)
async def analyze_file_endpoint(
    file: UploadFile = File(...),
    external_upload_consent: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    language: str = Form(default="en"),
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> FileAnalyzeResponse:
    """Inspect an uploaded file safely without executing it."""
    safe_name = sanitize_filename(file.filename, fallback="upload.bin")
    try:
        validate_supported_file_extension(safe_name)
    except ValueError as exc:
        raise HTTPException(status_code=415, detail=str(exc)) from exc

    max_bytes = settings.max_file_size_bytes
    chunks = []
    total_read = 0
    chunk_size = 256 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds maximum allowed size of {settings.max_file_size_mb} MB.",
            )
        chunks.append(chunk)

    file_bytes = b"".join(chunks)
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    logger.info(
        "Analyzing uploaded file (ext=%s, size=%d, consent=%s)",
        safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else "unknown",
        len(file_bytes),
        external_upload_consent,
    )
    return await analyze_uploaded_file(
        file_bytes=file_bytes,
        raw_filename=safe_name,
        content_type=file.content_type,
        external_upload_consent=external_upload_consent,
        save_to_history=save_to_history,
        language=normalize_language(language),
        settings=settings,
        db=db,
    )


@router.post("/call", response_model=CallAnalyzeResponse)
async def analyze_call_endpoint(
    file: UploadFile = File(...),
    caller_phone: Optional[str] = Form(default=None),
    caller_name: Optional[str] = Form(default=None),
    is_saved_contact: bool = Form(default=False),
    context: Optional[str] = Form(default=None),
    external_consent: bool = Form(default=False),
    save_to_history: bool = Form(default=True),
    language: str = Form(default="en"),
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> CallAnalyzeResponse:
    """Validate call audio, extract metadata, and transcribe/analyze with consent."""
    safe_name = sanitize_filename(file.filename, fallback="recording.wav")
    try:
        validate_supported_audio_extension(safe_name)
    except ValueError as exc:
        raise HTTPException(status_code=415, detail=str(exc)) from exc

    max_bytes = settings.max_audio_size_bytes
    chunks = []
    total_read = 0
    chunk_size = 256 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Audio file exceeds maximum allowed size of {settings.max_audio_size_mb} MB.",
            )
        chunks.append(chunk)

    audio_bytes = b"".join(chunks)
    if not audio_bytes:
        raise HTTPException(status_code=400, detail="Uploaded audio file is empty.")

    logger.info(
        "Analyzing call recording (ext=%s, size=%d, consent=%s)",
        safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else "unknown",
        len(audio_bytes),
        external_consent,
    )
    try:
        return await analyze_call_recording(
            audio_bytes=audio_bytes,
            raw_filename=safe_name,
            caller_phone=caller_phone,
            caller_name=caller_name,
            is_saved_contact=is_saved_contact,
            context=context,
            external_consent=external_consent,
            save_to_history=save_to_history,
            language=normalize_language(language),
            settings=settings,
            db=db,
        )
    except InvalidAudioError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
