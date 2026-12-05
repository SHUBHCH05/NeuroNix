"""Tests for English (en), Hindi (hi), and Marathi (mr) multilingual support."""

import hashlib
import io
import wave

from fastapi.testclient import TestClient

from app.i18n import normalize_language


def _make_wav_bytes() -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(b"\x00\x00" * 4000)
    return buf.getvalue()


def test_normalize_language_and_health_capabilities(client: TestClient) -> None:
    assert normalize_language("hi-IN") == "hi"
    assert normalize_language("mr_IN") == "mr"
    assert normalize_language("en-US") == "en"
    assert normalize_language("fr-FR") == "en"
    assert normalize_language(None) == "en"

    resp = client.get("/health")
    assert resp.status_code == 200
    caps = resp.json()["capabilities"]
    assert caps["multilingual"] is True
    assert caps["supported_languages"] == ["en", "hi", "mr"]


def test_settings_preferred_language_roundtrip(client: TestClient) -> None:
    r_get = client.get("/api/settings")
    assert r_get.status_code == 200
    assert r_get.json()["preferred_language"] == "en"

    r_put = client.put(
        "/api/settings",
        json={
            "save_history_by_default": True,
            "external_upload_consent_default": False,
            "external_call_analysis_consent": False,
            "history_retention_days": 30,
            "redact_sensitive_previews": True,
            "preferred_call_monitor_mode": "unsaved_only",
            "preferred_language": "mr-IN",
        },
    )
    assert r_put.status_code == 200
    assert r_put.json()["preferred_language"] == "mr"
    assert client.get("/api/settings").json()["preferred_language"] == "mr"


def test_hindi_and_marathi_message_scam_detection_and_localization(client: TestClient) -> None:
    # Hindi Devanagari scam message
    r_hi = client.post(
        "/api/analyze/message",
        json={
            "content": "तुरंत अपना एसबीआई खाता केवाईसी अपडेट करें वरना खाता बंद होगा। अपना ओटीपी बताएं।",
            "language": "hi-IN",
            "save_to_history": True,
        },
    )
    assert r_hi.status_code == 200
    b_hi = r_hi.json()
    assert b_hi["risk_category"] in ("High Risk", "Critical Risk")
    assert "जोखिम" in b_hi["explanation"]
    assert any("OTP" in w or "ओटीपी" in w or "KYC" in w for w in b_hi["warning_signs"])
    assert "SBI" in b_hi["extracted_indicators"]["impersonated_orgs"]

    # Marathi Devanagari digital arrest + OTP scam message
    r_mr = client.post(
        "/api/analyze/message",
        json={
            "content": "पोलीस सायबर सेल: तुमच्या नावावर डिजिटल अरेस्ट वॉरंट आहे. कोणालाही सांगू नका आणि ओटीपी पाठवा.",
            "language": "mr",
            "save_to_history": True,
        },
    )
    assert r_mr.status_code == 200
    b_mr = r_mr.json()
    assert b_mr["risk_category"] == "Critical Risk"
    assert "धोका" in b_mr["explanation"]
    assert len(b_mr["recommended_actions"]) >= 2


def test_hash_check_and_call_localization(client: TestClient) -> None:
    sha = hashlib.sha256(b"test-i18n").hexdigest()
    r_hash = client.post(
        "/api/analyze/file/hash-check",
        json={
            "sha256": sha,
            "filename": "doc.pdf",
            "file_size": 9,
            "language": "hi",
        },
    )
    assert r_hash.status_code == 200
    assert "अनुमति" in r_hash.json()["privacy_explanation"]

    r_call = client.post(
        "/api/analyze/call",
        files={"file": ("call.wav", _make_wav_bytes(), "audio/wav")},
        data={"external_consent": "false", "save_to_history": "false", "language": "mr"},
    )
    assert r_call.status_code == 200
    b_call = r_call.json()
    assert b_call["risk_category"] == "Inconclusive"
    assert "संमती" in b_call["privacy_explanation"]
    assert "ओळख" in b_call["voice_identity_disclaimer"]


def test_correlate_and_training_localization(client: TestClient) -> None:
    # Seed incident for correlation
    client.post(
        "/api/analyze/message",
        json={
            "content": "SBI KYC link http://evil-i18n.xyz/kyc",
            "save_to_history": True,
            "language": "en",
        },
    )
    r_corr = client.post(
        "/api/threat-intelligence/correlate",
        json={"domains": ["evil-i18n.xyz"], "language": "mr"},
    )
    assert r_corr.status_code == 200
    b_corr = r_corr.json()
    assert b_corr["total_related"] >= 1
    assert "डोमेन" in b_corr["related_incidents"][0]["evidence"][0]
    assert "गुन्हेगार" in b_corr["attribution_disclaimer"]

    # Training scenarios in Hindi
    r_scn_hi = client.get("/api/training/scenarios?language=hi")
    assert r_scn_hi.status_code == 200
    b_scn = r_scn_hi.json()
    assert b_scn["total"] == 7
    assert "खाता" in b_scn["scenarios"][0]["title"]

    # Submit training answer in Marathi
    r_sub_mr = client.post(
        "/api/training/submit",
        json={
            "scenario_id": b_scn["scenarios"][0]["id"],
            "selected_option_id": "opt_official",
            "language": "mr",
        },
    )
    assert r_sub_mr.status_code == 200
    assert r_sub_mr.json()["is_correct"] is True
    assert "बँक" in r_sub_mr.json()["safety_takeaway"] or "बँका" in r_sub_mr.json()["explanation"]
