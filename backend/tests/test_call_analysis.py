"""Tests for call recording validation, metadata, transcription consent, and scam detection."""

import io
import wave

from fastapi.testclient import TestClient

from app.integrations.gemini import GeminiAudioResult, GeminiClient
from app.schemas.common import AIInterpretation


def _make_wav_bytes(duration_seconds: float = 1.0, sample_rate: int = 8000) -> bytes:
    buf = io.BytesIO()
    n_frames = int(duration_seconds * sample_rate)
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * n_frames)
    return buf.getvalue()


def test_call_rejects_unsupported_empty_and_corrupted_audio(client: TestClient) -> None:
    r_bad_ext = client.post(
        "/api/analyze/call",
        files={"file": ("voice.ogg", b"OggS\x00\x02", "audio/ogg")},
    )
    assert r_bad_ext.status_code == 415

    r_empty = client.post(
        "/api/analyze/call",
        files={"file": ("empty.wav", b"", "audio/wav")},
    )
    assert r_empty.status_code == 400

    r_fake_wav = client.post(
        "/api/analyze/call",
        files={"file": ("fake.wav", b"NOT_A_WAV_FILE_PAYLOAD", "audio/wav")},
    )
    assert r_fake_wav.status_code == 400


def test_call_without_consent_extracts_metadata_and_never_fabricates_transcript(
    client: TestClient,
) -> None:
    wav_data = _make_wav_bytes(duration_seconds=1.5, sample_rate=8000)
    resp = client.post(
        "/api/analyze/call",
        files={"file": ("call1.wav", wav_data, "audio/wav")},
        data={
            "caller_phone": "+919988776655",
            "is_saved_contact": "false",
            "external_consent": "false",
            "save_to_history": "false",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["consent_required"] is True
    assert body["transcription_status"] == "skipped_no_consent"
    assert body["transcript"] is None
    assert body["risk_category"] == "Inconclusive"
    assert body["audio_metadata"]["audio_format"] == "WAV"
    assert body["audio_metadata"]["duration_seconds"] == 1.5
    assert body["audio_metadata"]["sample_rate_hz"] == 8000
    assert "never prove" in body["voice_identity_disclaimer"].lower()


def test_call_with_consent_unavailable_never_fabricates_transcript(
    client: TestClient, test_settings, monkeypatch
) -> None:
    test_settings.gemini_api_key = "fake-key"

    async def _fail_transcribe(self, audio_bytes, mime_type, language="en"):
        return GeminiAudioResult(
            success=False,
            error="External audio transcription unavailable (status 401).",
        )

    monkeypatch.setattr(GeminiClient, "transcribe_audio", _fail_transcribe)

    mp3_stub = b"ID3\x03\x00\x00\x00\x00\x00\x00" + b"\xff\xfb\x90\x00" * 16
    resp = client.post(
        "/api/analyze/call",
        files={"file": ("call2.mp3", mp3_stub, "audio/mpeg")},
        data={"external_consent": "true", "save_to_history": "false"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["transcription_status"] == "failed"
    assert body["transcript"] is None
    assert "unavailable" in body["transcription_error"].lower()


def test_call_transcribed_scam_analysis_and_history_save(
    client: TestClient, test_settings, monkeypatch
) -> None:
    test_settings.gemini_api_key = "fake-key"

    async def _scam_transcribe(self, audio_bytes, mime_type, language="en"):
        return GeminiAudioResult(
            success=True,
            transcript=(
                "This is CBI Cyber Branch calling about an illegal parcel. "
                "You are under digital arrest. Do not tell anyone, install AnyDesk now, "
                "and share your OTP to clear your account."
            ),
            ai_interpretation=AIInterpretation(
                mode="gemini",
                is_fallback=False,
                summary="High-pressure impersonation and remote-access scam call.",
                detected_tactics=["digital_arrest", "remote_access", "otp_theft"],
                reasoning="Caller impersonates CBI and requests AnyDesk and OTP.",
            ),
        )

    monkeypatch.setattr(GeminiClient, "transcribe_audio", _scam_transcribe)

    wav_data = _make_wav_bytes(duration_seconds=2.0)
    resp = client.post(
        "/api/analyze/call",
        files={"file": ("scam_call.wav", wav_data, "audio/wav")},
        data={
            "caller_phone": "+911122334455",
            "caller_name": "Unknown CBI",
            "is_saved_contact": "false",
            "external_consent": "true",
            "save_to_history": "true",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["incident_id"] is not None
    assert body["transcription_status"] == "completed"
    assert "digital arrest" in body["transcript"].lower()
    assert body["risk_category"] == "Critical Risk"
    assert body["risk_score"] >= 75
    assert len(body["suspicious_statements"]) >= 1
    assert "never prove" in body["voice_identity_disclaimer"].lower()

    # Verify persisted in history
    hist = client.get(f"/api/history/{body['incident_id']}")
    assert hist.status_code == 200
    assert hist.json()["analysis_type"] == "call"
