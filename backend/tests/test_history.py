"""Tests for incident history list, detail, delete, and clear endpoints."""

import io

from fastapi.testclient import TestClient
from pypdf import PdfWriter


def _sample_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_history_crud_lifecycle(client: TestClient) -> None:
    # Create message incident
    r_msg = client.post(
        "/api/analyze/message",
        json={
            "content": "Urgent KYC update! Share OTP at http://bit.ly/fake-kyc",
            "source_platform": "SMS",
            "save_to_history": True,
        },
    )
    assert r_msg.status_code == 200
    msg_id = r_msg.json()["incident_id"]
    assert msg_id

    # Create file incident
    r_file = client.post(
        "/api/analyze/file",
        files={"file": ("sample.pdf", _sample_pdf(), "application/pdf")},
        data={"save_to_history": "true"},
    )
    assert r_file.status_code == 200
    file_id = r_file.json()["incident_id"]
    assert file_id

    # List all
    r_list = client.get("/api/history")
    assert r_list.status_code == 200
    list_body = r_list.json()
    assert list_body["total"] == 2
    assert len(list_body["items"]) == 2

    # Filter by analysis_type
    r_filtered = client.get("/api/history?analysis_type=file")
    assert r_filtered.status_code == 200
    assert r_filtered.json()["total"] == 1
    assert r_filtered.json()["items"][0]["incident_id"] == file_id

    # Get single detail
    r_detail = client.get(f"/api/history/{msg_id}")
    assert r_detail.status_code == 200
    detail = r_detail.json()
    assert detail["incident_id"] == msg_id
    assert detail["source_platform"] == "SMS"
    assert len(detail["warning_signs"]) >= 1

    # Delete single item
    r_del = client.delete(f"/api/history/{msg_id}")
    assert r_del.status_code == 200
    assert r_del.json() == {"deleted": True, "incident_id": msg_id}

    # Missing item returns 404
    assert client.get(f"/api/history/{msg_id}").status_code == 404
    assert client.delete(f"/api/history/{msg_id}").status_code == 404

    # Clear remaining history
    r_clear = client.delete("/api/history")
    assert r_clear.status_code == 200
    assert r_clear.json()["deleted_count"] == 1
    assert client.get("/api/history").json()["total"] == 0
