"""Tests for message fraud and phishing analysis endpoint."""

from fastapi.testclient import TestClient

from app.integrations.gemini import GeminiClient
from app.integrations.virustotal import VTLookupResult, VirusTotalClient
from app.schemas.common import RiskCategory, ScannerFindings


VALID_CATEGORIES = {c.value for c in RiskCategory}


def test_detects_banking_kyc_otp_phishing(client: TestClient) -> None:
    payload = {
        "content": (
            "URGENT: Your SBI account KYC has expired and will be blocked within 2 hours! "
            "Update now at http://bit.ly/sbi-kyc-verify and share the OTP sent to your mobile."
        ),
        "sender_phone": "+919876543210",
        "sender_email": "sbi.support@gmail.com",
        "source_platform": "SMS",
        "save_to_history": True,
    }
    resp = client.post("/api/analyze/message", json=payload)
    assert resp.status_code == 200
    body = resp.json()

    assert body["incident_id"] is not None
    assert body["risk_category"] in ("High Risk", "Critical Risk")
    assert body["risk_category"] in VALID_CATEGORIES
    assert body["risk_score"] >= 50
    assert len(body["warning_signs"]) >= 3
    assert "http://bit.ly/sbi-kyc-verify" in body["extracted_indicators"]["urls"]
    assert "bit.ly" in body["extracted_indicators"]["domains"]
    assert "+919876543210" in body["extracted_indicators"]["phone_numbers"]
    assert "sbi.support@gmail.com" in body["extracted_indicators"]["emails"]
    assert "SBI" in body["extracted_indicators"]["impersonated_orgs"]
    assert body["ai_interpretation"]["mode"] == "simulated"
    assert len(body["recommended_actions"]) >= 2


def test_detects_digital_arrest_and_remote_access_scam(client: TestClient) -> None:
    payload = {
        "content": (
            "This is CBI Crime Branch. An illegal parcel with narcotics was seized under your Aadhaar. "
            "There is a digital arrest warrant. Stay on Skype video call, do not tell anyone, "
            "and install AnyDesk immediately for verification."
        ),
        "source_platform": "WhatsApp",
        "save_to_history": False,
    }
    resp = client.post("/api/analyze/message", json=payload)
    assert resp.status_code == 200
    body = resp.json()

    assert body["incident_id"] is None
    assert body["risk_category"] == "Critical Risk"
    assert body["risk_score"] >= 75
    tactics = body["ai_interpretation"]["detected_tactics"]
    assert "digital_arrest_authority_impersonation" in tactics
    assert "remote_access_support_scam" in tactics
    assert "urgency_threats_secrecy" in tactics


def test_detects_upi_payment_manipulation_and_job_scam(client: TestClient) -> None:
    payload = {
        "content": (
            "Part-time work from home Telegram task! Earn Rs 5000 per day. "
            "Scan this QR or approve the UPI collect request to receive your Rs 1500 cashback "
            "on scammer@okicici."
        ),
        "save_to_history": False,
    }
    resp = client.post("/api/analyze/message", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_category"] in ("High Risk", "Critical Risk")
    assert "scammer@okicici" in body["extracted_indicators"]["payment_ids"]


def test_benign_message_is_low_risk(client: TestClient) -> None:
    resp = client.post(
        "/api/analyze/message",
        json={
            "content": "Hey, are we still meeting for coffee at 5 PM near Central Park?",
            "source_platform": "WhatsApp",
            "save_to_history": False,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_category"] == "Low Risk"
    assert body["risk_score"] < 25
    assert body["warning_signs"] == []


def test_blank_message_rejected(client: TestClient) -> None:
    resp = client.post("/api/analyze/message", json={"content": "   "})
    assert resp.status_code == 422


def test_gemini_failure_falls_back_gracefully_and_vt_url_hit_marks_critical(
    client: TestClient,
    test_settings,
    monkeypatch,
) -> None:
    test_settings.gemini_api_key = "fake-invalid-key"
    test_settings.virustotal_api_key = "fake-vt-key"

    async def _fail_gemini(self, analysis_kind, summary_context, language="en"):
        return None

    async def _vt_malicious_url(self, target_url):
        return VTLookupResult(
            found=True,
            findings=ScannerFindings(
                provider="virustotal",
                status="completed",
                queried_externally=True,
                malicious_count=8,
                suspicious_count=1,
                total_engines=70,
                detections=["EngineA: phishing"],
            ),
        )

    monkeypatch.setattr(GeminiClient, "interpret_security_signals", _fail_gemini)
    monkeypatch.setattr(VirusTotalClient, "check_url", _vt_malicious_url)

    resp = client.post(
        "/api/analyze/message",
        json={
            "content": "Check this link https://evil-phish.example.com/login",
            "save_to_history": False,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["risk_category"] == "Critical Risk"
    assert body["scanner_findings"]["malicious_count"] == 8
    assert len(body["confirmed_indicators"]) >= 1
    assert body["ai_interpretation"]["mode"] == "fallback_heuristic"
    assert body["ai_interpretation"]["is_fallback"] is True
