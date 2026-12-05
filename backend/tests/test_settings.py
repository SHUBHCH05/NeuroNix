"""Tests for privacy, retention, and consent settings endpoints."""

from fastapi.testclient import TestClient


def test_get_and_update_settings(client: TestClient) -> None:
    r_get = client.get("/api/settings")
    assert r_get.status_code == 200
    defaults = r_get.json()
    assert defaults["save_history_by_default"] is True
    assert defaults["external_upload_consent_default"] is False
    assert defaults["external_call_analysis_consent"] is False
    assert defaults["history_retention_days"] == 30
    assert defaults["preferred_call_monitor_mode"] == "unsaved_only"

    updated_payload = {
        "save_history_by_default": False,
        "external_upload_consent_default": True,
        "external_call_analysis_consent": True,
        "history_retention_days": 90,
        "redact_sensitive_previews": True,
        "preferred_call_monitor_mode": "all_calls",
    }
    r_put = client.put("/api/settings", json=updated_payload)
    assert r_put.status_code == 200
    body = r_put.json()
    assert body["save_history_by_default"] is False
    assert body["external_upload_consent_default"] is True
    assert body["external_call_analysis_consent"] is True
    assert body["history_retention_days"] == 90
    assert body["preferred_call_monitor_mode"] == "all_calls"

    # Confirm persisted on subsequent GET
    r_get2 = client.get("/api/settings")
    assert r_get2.status_code == 200
    assert r_get2.json()["history_retention_days"] == 90
    assert r_get2.json()["preferred_call_monitor_mode"] == "all_calls"


def test_settings_validation_rejects_out_of_range_retention(client: TestClient) -> None:
    r_bad = client.put(
        "/api/settings",
        json={
            "save_history_by_default": True,
            "external_upload_consent_default": False,
            "external_call_analysis_consent": False,
            "history_retention_days": 0,
            "redact_sensitive_previews": True,
            "preferred_call_monitor_mode": "disabled",
        },
    )
    assert r_bad.status_code == 422
