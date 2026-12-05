"""Call recording validation, metadata extraction, transcription, and fraud analysis."""

import re
import wave
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

import mutagen
from sqlalchemy.orm import Session

from app.config import Settings
from app.integrations.gemini import GeminiClient
from app.schemas.call_settings import AudioMetadata, CallAnalyzeResponse
from app.schemas.common import (
    AIInterpretation,
    ExtractedIndicators,
    RiskCategory,
    ScannerFindings,
)
from app.security.file_guards import safe_temp_file
from app.security.validators import sanitize_filename, validate_supported_audio_extension
from app.services.history_service import create_incident
from app.services.indicator_extractor import extract_indicators
from app.services.message_analyzer import SCAM_RULES
from app.services.risk_engine import classify_risk

EXT_TO_AUDIO_MIME = {
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
}


class InvalidAudioError(ValueError):
    """Raised when uploaded audio bytes do not match a valid audio container."""


def _validate_audio_header(data: bytes, ext: str) -> None:
    if len(data) < 12:
        raise InvalidAudioError("Audio file is too small to contain valid audio headers.")

    if ext == ".wav":
        if not (data[:4] == b"RIFF" and data[8:12] == b"WAVE"):
            raise InvalidAudioError("Invalid WAV header (expected RIFF/WAVE).")
    elif ext == ".mp3":
        is_id3 = data[:3] == b"ID3"
        is_mpeg_sync = data[0] == 0xFF and (data[1] & 0xE0) == 0xE0
        if not (is_id3 or is_mpeg_sync):
            raise InvalidAudioError("Invalid MP3 header (expected ID3 tag or MPEG frame sync).")
    elif ext == ".m4a":
        if data[4:8] != b"ftyp":
            raise InvalidAudioError("Invalid M4A container (missing ISO BMFF ftyp box).")
    elif ext == ".aac":
        is_adts = data[0] == 0xFF and (data[1] & 0xF0) == 0xF0
        is_adif = data[:4] == b"ADIF"
        is_mp4 = data[4:8] == b"ftyp"
        if not (is_adts or is_adif or is_mp4):
            raise InvalidAudioError("Invalid AAC header (expected ADTS/ADIF/MP4 audio frame).")


def _extract_audio_metadata(path: Path, ext: str, file_size: int) -> AudioMetadata:
    duration: Optional[float] = None
    sample_rate: Optional[int] = None
    channels: Optional[int] = None
    bitrate_kbps: Optional[int] = None

    if ext == ".wav":
        try:
            with wave.open(str(path), "rb") as wav_f:
                frames = wav_f.getnframes()
                rate = wav_f.getframerate()
                channels = wav_f.getnchannels()
                sample_rate = rate
                if rate > 0:
                    duration = round(frames / float(rate), 2)
                    sampwidth = wav_f.getsampwidth()
                    bitrate_kbps = int((rate * channels * sampwidth * 8) / 1000)
        except wave.Error as exc:
            raise InvalidAudioError(f"Corrupted WAV file: {exc}") from exc
    else:
        try:
            audio = mutagen.File(str(path))
            if audio is not None and getattr(audio, "info", None) is not None:
                info = audio.info
                if getattr(info, "length", None):
                    duration = round(float(info.length), 2)
                if getattr(info, "sample_rate", None):
                    sample_rate = int(info.sample_rate)
                if getattr(info, "channels", None):
                    channels = int(info.channels)
                if getattr(info, "bitrate", None):
                    bitrate_kbps = int(info.bitrate / 1000)
        except Exception:
            # Keep partial metadata if container header was valid
            pass

    return AudioMetadata(
        audio_format=ext.lstrip(".").upper(),
        duration_seconds=duration,
        sample_rate_hz=sample_rate,
        channels=channels,
        bitrate_kbps=bitrate_kbps,
        file_size=file_size,
    )


def _analyze_call_text(
    text: str,
    is_saved_contact: bool,
) -> Tuple[int, List[str], List[str], List[str], List[str], List[str]]:
    """Run fraud, impersonation, urgency, credential, and app-install checks on call text."""
    score = 0
    warning_signs: List[str] = []
    suspicious_statements: List[str] = []
    suspicious_indicators: List[str] = []
    detected_tactics: List[str] = []
    recommendations: List[str] = []

    sentences = [
        s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()
    ]

    lowered = text.lower()
    for rule in SCAM_RULES:
        if any(re.search(pat, lowered, re.IGNORECASE | re.DOTALL) for pat in rule.patterns):
            score += rule.weight
            detected_tactics.append(rule.tactic)
            warning_signs.append(rule.warning)
            suspicious_indicators.append(f"Call matched tactic: {rule.tactic.replace('_', ' ')}")
            recommendations.append(rule.recommendation)
            for sent in sentences:
                if any(
                    re.search(pat, sent, re.IGNORECASE) for pat in rule.patterns
                ) and sent not in suspicious_statements:
                    suspicious_statements.append(sent[:240])

    # Call-specific pressure: unsaved caller claiming authority/bank + urgency
    if not is_saved_contact and score >= 25:
        score += 10
        suspicious_indicators.append("Unsaved caller exhibits social-engineering pressure.")

    return (
        score,
        list(dict.fromkeys(warning_signs)),
        suspicious_statements[:10],
        list(dict.fromkeys(suspicious_indicators)),
        list(dict.fromkeys(detected_tactics)),
        list(dict.fromkeys(recommendations)),
    )


async def analyze_call_recording(
    *,
    audio_bytes: bytes,
    raw_filename: Optional[str],
    caller_phone: Optional[str],
    caller_name: Optional[str],
    is_saved_contact: bool,
    context: Optional[str],
    external_consent: bool,
    save_to_history: bool,
    settings: Settings,
    db: Session,
) -> CallAnalyzeResponse:
    """Validate audio, extract metadata, optionally transcribe via Gemini, and detect call scams."""
    safe_name = sanitize_filename(raw_filename, fallback="recording.wav")
    ext = validate_supported_audio_extension(safe_name)
    _validate_audio_header(audio_bytes, ext)

    with safe_temp_file(audio_bytes, suffix=ext) as temp_path:
        audio_meta = _extract_audio_metadata(temp_path, ext, len(audio_bytes))

    mime_type = EXT_TO_AUDIO_MIME[ext]
    gemini_client = GeminiClient(settings)

    transcript: Optional[str] = None
    transcription_status: str
    transcription_error: Optional[str] = None
    consent_required = False
    privacy_explanation: Optional[str] = None
    ai_interpretation: Optional[AIInterpretation] = None

    if not external_consent:
        consent_required = True
        transcription_status = "skipped_no_consent"
        privacy_explanation = (
            "Audio file was validated locally without transmitting audio externally. "
            "Grant external_consent=true to send this recording for speech transcription and transcript analysis."
        )
    elif not gemini_client.is_configured:
        transcription_status = "unavailable"
        transcription_error = (
            "External speech transcription service is not configured; no transcript was generated."
        )
    else:
        gem_res = await gemini_client.transcribe_audio(audio_bytes, mime_type)
        if gem_res.success:
            transcription_status = "completed"
            transcript = gem_res.transcript or ""
            ai_interpretation = gem_res.ai_interpretation
        else:
            transcription_status = "failed"
            transcription_error = (
                gem_res.error
                or "External audio transcription failed; no transcript was generated."
            )

    combined_text = "\n".join(part for part in (transcript, context) if part)
    indicators: ExtractedIndicators = extract_indicators(
        combined_text,
        sender_phone=caller_phone,
    )

    score = 0
    warning_signs: List[str] = []
    suspicious_statements: List[str] = []
    suspicious_indicators: List[str] = []
    confirmed_indicators: List[str] = []
    detected_tactics: List[str] = []
    recommendations: List[str] = []

    if combined_text.strip():
        (
            score,
            warning_signs,
            suspicious_statements,
            suspicious_indicators,
            detected_tactics,
            recommendations,
        ) = _analyze_call_text(combined_text, is_saved_contact)

    inconclusive = transcript is None and score < 50
    risk_category, final_score, confidence = classify_risk(
        score,
        inconclusive=inconclusive,
    )

    if ai_interpretation is None:
        is_fallback = external_consent and gemini_client.is_configured
        if transcript is None:
            summary = (
                "Call audio metadata extracted, but speech transcription did not run or was unavailable."
            )
            reasoning = privacy_explanation or transcription_error or "No transcript available."
        else:
            summary = f"Transcript analysis assessed call risk as {risk_category.value} ({final_score}/100)."
            reasoning = (
                " ".join(warning_signs[:3])
                if warning_signs
                else "No social-engineering phrases matched in available text."
            )
        ai_interpretation = AIInterpretation(
            mode="fallback_heuristic" if is_fallback else "simulated",
            is_fallback=is_fallback,
            summary=summary,
            detected_tactics=detected_tactics,
            reasoning=reasoning,
            disclaimer="Advisory assessment only; voice or audio characteristics never prove caller identity.",
        )

    scanner_findings = ScannerFindings(
        provider="static_only",
        status="completed",
        queried_externally=False,
        static_findings=[
            f"Audio validated: {audio_meta.audio_format}, size={audio_meta.file_size} bytes, duration={audio_meta.duration_seconds}s."
        ],
        note="Audio container checks validate format only and cannot verify caller identity.",
    )

    if risk_category in (RiskCategory.HIGH_RISK, RiskCategory.CRITICAL_RISK):
        recommendations.extend(
            [
                "Hang up or cease communication with the caller immediately.",
                "Never share OTPs, banking PINs, or install remote-access apps requested during a call.",
                "Call the organization's official published number independently to verify.",
            ]
        )
    elif risk_category == RiskCategory.INCONCLUSIVE:
        recommendations.extend(
            [
                "Verify the caller's identity through an independent official contact number.",
                "Enable external transcription consent only if you are comfortable submitting the recording.",
            ]
        )
    else:
        recommendations.append(
            "Remember that caller ID and voice alone never prove identity; verify unexpected requests independently."
        )
    deduped_recs = list(dict.fromkeys(recommendations))[:6]

    if transcript is None:
        explanation = (
            f"Call recording '{safe_name}' validated ({audio_meta.audio_format}, "
            f"{audio_meta.duration_seconds or 'unknown'}s). "
            + (privacy_explanation or transcription_error or "Transcript unavailable.")
        )
    else:
        explanation = (
            f"Call recording '{safe_name}' assessed as {risk_category.value} ({final_score}/100). "
            + (
                " ".join(warning_signs[:3])
                if warning_signs
                else "No strong fraud indicators matched in the transcript."
            )
        )

    incident_id: Optional[str] = None
    created_at = datetime.now(timezone.utc)
    if save_to_history:
        caller_label = caller_name or caller_phone or "Unknown Caller"
        incident = create_incident(
            db,
            analysis_type="call",
            risk_category=risk_category,
            risk_score=final_score,
            confidence=confidence,
            title=f"Call: {caller_label}",
            source_platform="Phone Call",
            sender_phone=caller_phone,
            sender_name=caller_name,
            filename=safe_name,
            file_size=audio_meta.file_size,
            mime_type=mime_type,
            content_preview=(transcript[:160] if transcript else context[:160] if context else None),
            warning_signs=warning_signs,
            suspicious_indicators=suspicious_indicators,
            confirmed_indicators=confirmed_indicators,
            extracted_indicators=indicators,
            explanation=explanation,
            scanner_findings=scanner_findings,
            ai_interpretation=ai_interpretation,
            recommended_actions=deduped_recs,
            metadata={
                "audio_metadata": audio_meta.model_dump(),
                "transcription_status": transcription_status,
                "suspicious_statements": suspicious_statements,
                "is_saved_contact": is_saved_contact,
                "detected_tactics": detected_tactics,
            },
        )
        incident_id = incident.id
        created_at = incident.created_at

    return CallAnalyzeResponse(
        incident_id=incident_id,
        filename=safe_name,
        caller_phone=caller_phone,
        caller_name=caller_name,
        is_saved_contact=is_saved_contact,
        consent_required=consent_required,
        privacy_explanation=privacy_explanation,
        audio_metadata=audio_meta,
        transcription_status=transcription_status,
        transcript=transcript,
        transcription_error=transcription_error,
        risk_category=risk_category,
        risk_score=final_score,
        confidence=confidence,
        warning_signs=warning_signs,
        suspicious_statements=suspicious_statements,
        suspicious_indicators=suspicious_indicators,
        confirmed_indicators=confirmed_indicators,
        extracted_indicators=indicators,
        explanation=explanation,
        scanner_findings=scanner_findings,
        ai_interpretation=ai_interpretation,
        recommended_actions=deduped_recs,
        created_at=created_at,
    )
