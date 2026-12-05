"""Tests for threat intelligence indicator correlation and security training scenarios."""

import hashlib
import io

from fastapi.testclient import TestClient
from pypdf import PdfWriter


def _sample_pdf(bytes_tag: bytes = b"") -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    if bytes_tag:
        writer.add_metadata({"/Subject": bytes_tag.decode("ascii", errors="ignore")})
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_correlate_across_stored_incidents(client: TestClient) -> None:
    # Create two related incidents sharing phone, domain/URL, and impersonated org
    r1 = client.post(
        "/api/analyze/message",
        json={
            "content": "SBI KYC blocked! Update at http://fake-kyc.xyz/sbi or call +919876543210",
            "sender_phone": "+919876543210",
            "source_platform": "SMS",
            "save_to_history": True,
        },
    )
    assert r1.status_code == 200
    inc1_id = r1.json()["incident_id"]

    r2 = client.post(
        "/api/analyze/message",
        json={
            "content": "Reminder: SBI account suspended. Visit http://fake-kyc.xyz/login now.",
            "sender_email": "help@fake-kyc.xyz",
            "source_platform": "Email",
            "save_to_history": True,
        },
    )
    assert r2.status_code == 200
    inc2_id = r2.json()["incident_id"]

    # Create unrelated incident
    client.post(
        "/api/analyze/message",
        json={
            "content": "Lunch at 1 PM?",
            "save_to_history": True,
        },
    )

    # Correlate by incident_id
    r_corr = client.post(
        "/api/threat-intelligence/correlate",
        json={"incident_id": inc1_id},
    )
    assert r_corr.status_code == 200
    body = r_corr.json()
    assert body["total_related"] == 1
    assert body["related_incidents"][0]["incident_id"] == inc2_id
    assert "fake-kyc.xyz" in body["shared_indicator_summary"]["domains"]
    assert "SBI" in body["shared_indicator_summary"]["impersonated_orgs"]
    assert len(body["timeline"]) == 1
    assert "do not prove the same threat actor" in body["attribution_disclaimer"].lower()

    # Correlate directly by hash after storing a file
    pdf_bytes = _sample_pdf(b"unique-marker")
    sha = hashlib.sha256(pdf_bytes).hexdigest()
    r_file = client.post(
        "/api/analyze/file",
        files={"file": ("notice.pdf", pdf_bytes, "application/pdf")},
        data={"save_to_history": "true"},
    )
    assert r_file.status_code == 200

    r_hash_corr = client.post(
        "/api/threat-intelligence/correlate",
        json={"hashes": [sha]},
    )
    assert r_hash_corr.status_code == 200
    b_hash = r_hash_corr.json()
    assert b_hash["total_related"] == 1
    assert b_hash["overall_similarity"] == "Exact Indicator Match"
    assert sha in b_hash["shared_indicator_summary"]["hashes"]


def test_correlate_missing_incident_returns_404(client: TestClient) -> None:
    resp = client.post(
        "/api/threat-intelligence/correlate",
        json={"incident_id": "non-existent-id"},
    )
    assert resp.status_code == 404


def test_training_scenarios_cover_all_7_categories_and_submit(client: TestClient) -> None:
    r_list = client.get("/api/training/scenarios")
    assert r_list.status_code == 200
    body = r_list.json()
    assert body["total"] == 7
    assert len(body["categories"]) == 7

    # Filter by category
    first_cat = body["categories"][0]
    r_filtered = client.get(f"/api/training/scenarios?category={first_cat}")
    assert r_filtered.status_code == 200
    assert r_filtered.json()["total"] == 1

    # Submit correct answer for first scenario
    scn = body["scenarios"][0]
    r_sub_ok = client.post(
        "/api/training/submit",
        json={"scenario_id": scn["id"], "selected_option_id": "opt_official"},
    )
    assert r_sub_ok.status_code == 200
    ok_body = r_sub_ok.json()
    assert ok_body["is_correct"] is True
    assert ok_body["score_awarded"] == 100
    assert len(ok_body["red_flags"]) >= 2

    # Submit wrong answer
    r_sub_bad = client.post(
        "/api/training/submit",
        json={"scenario_id": scn["id"], "selected_option_id": "opt_click"},
    )
    assert r_sub_bad.status_code == 200
    bad_body = r_sub_bad.json()
    assert bad_body["is_correct"] is False
    assert bad_body["score_awarded"] == 0
    assert bad_body["correct_option_id"] == "opt_official"

    # Unknown scenario -> 404, invalid option -> 422
    assert (
        client.post(
            "/api/training/submit",
            json={"scenario_id": "missing", "selected_option_id": "opt_click"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/training/submit",
            json={"scenario_id": scn["id"], "selected_option_id": "invalid_opt"},
        ).status_code
        == 422
    )
