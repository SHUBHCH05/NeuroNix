"""Tests for file hash check, safe static inspection, and archive security guards."""

import hashlib
import io
import struct
import zipfile

from fastapi.testclient import TestClient
from PIL import Image
from pypdf import PdfWriter

from app.integrations.virustotal import VTLookupResult, VirusTotalClient
from app.schemas.common import ScannerFindings


def _make_clean_png() -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (32, 32), color=(255, 255, 255))
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_clean_pdf() -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_malicious_pdf() -> bytes:
    # Minimal valid PDF containing /OpenAction and /JavaScript markers
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n"
        b"3 0 obj << /S /JavaScript /JS (app.alert('phish')) >> endobj\n"
        b"xref\n0 4\n0000000000 65535 f \n"
        b"trailer << /Root 1 0 R >>\n%%EOF"
    )


def _make_apk_with_plain_manifest() -> bytes:
    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.fake.bankkyc"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE" />
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
    <application android:label="BankKYC">
        <activity android:name=".MainActivity" />
    </application>
</manifest>
"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n035\x00https://evil-c2.xyz/collect")
    return buf.getvalue()


def _make_binary_axml(package_name: str, perms: list[str]) -> bytes:
    """Build a minimal valid Android binary AXML manifest chunk for testing."""
    strings = ["manifest", "package", "uses-permission", "name", package_name] + perms

    # Build UTF-16LE string pool
    pool_blobs = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(pool_blobs))
        encoded = s.encode("utf-16-le")
        pool_blobs += struct.pack("<H", len(s)) + encoded + b"\x00\x00"
    while len(pool_blobs) % 4 != 0:
        pool_blobs += b"\x00"

    sp_header_size = 28
    offsets_bytes = b"".join(struct.pack("<I", off) for off in offsets)
    strings_start = sp_header_size + len(offsets_bytes)
    sp_size = strings_start + len(pool_blobs)
    sp_chunk = (
        struct.pack(
            "<HHI5I",
            0x0001,
            sp_header_size,
            sp_size,
            len(strings),
            0,
            0,  # UTF-16
            strings_start,
            0,
        )
        + offsets_bytes
        + bytes(pool_blobs)
    )

    def _start_elem(tag_idx: int, attrs: list[tuple[int, int]]) -> bytes:
        attr_bytes = b""
        for n_idx, v_idx in attrs:
            # ns=-1, name=n_idx, rawValue=v_idx, size=8, res0=0, dataType=0x03 (string), data=v_idx
            attr_bytes += struct.pack("<iiiHBBI", -1, n_idx, v_idx, 8, 0, 0x03, v_idx)
        elem_hdr_size = 16
        total_size = 36 + len(attr_bytes)
        return (
            struct.pack(
                "<HHIII",
                0x0102,
                elem_hdr_size,
                total_size,
                1,
                0xFFFFFFFF,
            )
            + struct.pack("<IIHHHH", 0xFFFFFFFF, tag_idx, 20, 20, len(attrs), 0)
            + struct.pack("<HH", 0, 0)
            + attr_bytes
        )

    body = _start_elem(0, [(1, 4)])
    for i in range(len(perms)):
        body += _start_elem(2, [(3, 5 + i)])

    total_xml_size = 8 + len(sp_chunk) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total_xml_size) + sp_chunk + body


def test_hash_check_unknown_requires_consent(client: TestClient) -> None:
    sha = hashlib.sha256(b"sample-file").hexdigest()
    resp = client.post(
        "/api/analyze/file/hash-check",
        json={
            "sha256": sha,
            "filename": "statement.pdf",
            "file_size": 11,
            "mime_type": "application/pdf",
            "save_to_history": False,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["known_threat"] is False
    assert body["consent_required"] is True
    assert body["risk_category"] == "Inconclusive"
    assert "consent" in body["privacy_explanation"].lower()


def test_hash_check_invalid_sha256_rejected(client: TestClient) -> None:
    resp = client.post(
        "/api/analyze/file/hash-check",
        json={"sha256": "not-a-sha256", "filename": "a.pdf", "file_size": 10},
    )
    assert resp.status_code == 422


def test_hash_check_known_malicious_and_zero_detection_paths(
    client: TestClient, test_settings, monkeypatch
) -> None:
    test_settings.virustotal_api_key = "fake-vt-key"
    sha = hashlib.sha256(b"malware").hexdigest()

    async def _known_bad(self, target_sha):
        return VTLookupResult(
            found=True,
            findings=ScannerFindings(
                provider="virustotal",
                status="completed",
                queried_externally=True,
                malicious_count=12,
                total_engines=72,
                detections=["AvEngine: Android.Trojan.Banker"],
            ),
        )

    monkeypatch.setattr(VirusTotalClient, "check_file_hash", _known_bad)
    resp = client.post(
        "/api/analyze/file/hash-check",
        json={"sha256": sha, "filename": "update.apk", "file_size": 1024},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["known_threat"] is True
    assert body["consent_required"] is False
    assert body["risk_category"] == "Critical Risk"

    async def _known_clean(self, target_sha):
        return VTLookupResult(
            found=True,
            findings=ScannerFindings(
                provider="virustotal",
                status="completed",
                queried_externally=True,
                malicious_count=0,
                harmless_count=65,
                total_engines=65,
            ),
        )

    monkeypatch.setattr(VirusTotalClient, "check_file_hash", _known_clean)
    resp2 = client.post(
        "/api/analyze/file/hash-check",
        json={"sha256": sha, "filename": "notes.pdf", "file_size": 500},
    )
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["known_threat"] is False
    assert body2["risk_category"] == "Low Risk"
    assert "do not guarantee" in body2["privacy_explanation"].lower()


def test_reject_unsupported_empty_and_oversized_files(client: TestClient) -> None:
    # Unsupported extension
    resp = client.post(
        "/api/analyze/file",
        files={"file": ("script.exe", b"MZ...", "application/octet-stream")},
    )
    assert resp.status_code == 415

    # Empty file
    resp_empty = client.post(
        "/api/analyze/file",
        files={"file": ("empty.pdf", b"", "application/pdf")},
    )
    assert resp_empty.status_code == 400

    # Oversized file (> 1 MB configured in test_settings)
    big_bytes = b"A" * (1024 * 1024 + 100)
    resp_big = client.post(
        "/api/analyze/file",
        files={"file": ("huge.pdf", big_bytes, "application/pdf")},
    )
    assert resp_big.status_code == 413


def test_pdf_clean_and_malicious_inspection(client: TestClient) -> None:
    clean = _make_clean_pdf()
    r1 = client.post(
        "/api/analyze/file",
        files={"file": ("clean.pdf", clean, "application/pdf")},
        data={"save_to_history": "false"},
    )
    assert r1.status_code == 200
    assert r1.json()["risk_category"] == "Low Risk"
    assert r1.json()["file_inspection"]["has_javascript"] is False

    bad = _make_malicious_pdf()
    r2 = client.post(
        "/api/analyze/file",
        files={"file": ("invoice.pdf", bad, "application/pdf")},
        data={"save_to_history": "false"},
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["risk_category"] in ("High Risk", "Critical Risk")
    assert b2["file_inspection"]["has_javascript"] is True
    assert b2["file_inspection"]["has_auto_action"] is True


def test_docx_macro_and_image_masquerade_detection(client: TestClient) -> None:
    # DOCX with embedded vbaProject.bin and external rels
    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/vbaProject.bin", b"macro-payload")
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<Relationships><Relationship Target="http://evil.xyz/stage2" TargetMode="External"/></Relationships>',
        )
    r_doc = client.post(
        "/api/analyze/file",
        files={"file": ("offer.docx", docx_buf.getvalue(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        data={"save_to_history": "false"},
    )
    assert r_doc.status_code == 200
    body_doc = r_doc.json()
    assert body_doc["file_inspection"]["has_macros"] is True
    assert body_doc["risk_category"] in ("High Risk", "Critical Risk")

    # Clean PNG vs disguised PE executable as .jpg
    r_png = client.post(
        "/api/analyze/file",
        files={"file": ("photo.png", _make_clean_png(), "image/png")},
        data={"save_to_history": "false"},
    )
    assert r_png.status_code == 200
    assert r_png.json()["risk_category"] == "Low Risk"

    r_fake_img = client.post(
        "/api/analyze/file",
        files={"file": ("receipt.jpg", b"MZ\x90\x00\x03\x00\x00\x00PE", "image/jpeg")},
        data={"save_to_history": "false"},
    )
    assert r_fake_img.status_code == 200
    assert r_fake_img.json()["risk_category"] == "Critical Risk"
    assert r_fake_img.json()["file_inspection"]["format_mismatch"] is True


def test_zip_path_traversal_and_zip_bomb_guards(client: TestClient) -> None:
    # Path traversal ZIP
    trav_buf = io.BytesIO()
    with zipfile.ZipFile(trav_buf, "w") as zf:
        zf.writestr("../../etc/cron.d/pwn", b"bad")
    r_trav = client.post(
        "/api/analyze/file",
        files={"file": ("traversal.zip", trav_buf.getvalue(), "application/zip")},
        data={"save_to_history": "false"},
    )
    assert r_trav.status_code == 200
    b_trav = r_trav.json()
    assert b_trav["risk_category"] == "Critical Risk"
    assert len(b_trav["file_inspection"]["safety_errors"]) >= 1

    # Zip bomb (> 2MB uncompressed test limit & extreme compression ratio)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.txt", b"0" * (3 * 1024 * 1024))
    r_bomb = client.post(
        "/api/analyze/file",
        files={"file": ("bomb.zip", bomb_buf.getvalue(), "application/zip")},
        data={"save_to_history": "false"},
    )
    assert r_bomb.status_code == 200
    b_bomb = r_bomb.json()
    assert b_bomb["risk_category"] == "Critical Risk"
    assert len(b_bomb["file_inspection"]["safety_errors"]) >= 1


def test_apk_inspection_plain_and_binary_axml(client: TestClient) -> None:
    apk1 = _make_apk_with_plain_manifest()
    r1 = client.post(
        "/api/analyze/file",
        files={"file": ("BankKYC.apk", apk1, "application/vnd.android.package-archive")},
        data={"save_to_history": "false"},
    )
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["risk_category"] == "Critical Risk"
    assert b1["file_inspection"]["package_name"] == "com.fake.bankkyc"
    assert len(b1["file_inspection"]["suspicious_permission_combos"]) >= 2
    assert "https://evil-c2.xyz/collect" in b1["file_inspection"]["embedded_urls"]

    # Binary AXML APK
    axml = _make_binary_axml(
        "com.spy.axmlapp",
        ["android.permission.READ_SMS", "android.permission.INTERNET"],
    )
    apk2_buf = io.BytesIO()
    with zipfile.ZipFile(apk2_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("META-INF/CERT.RSA", b"sig")
    r2 = client.post(
        "/api/analyze/file",
        files={"file": ("spy.apk", apk2_buf.getvalue(), "application/vnd.android.package-archive")},
        data={"save_to_history": "false"},
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["file_inspection"]["manifest_format"] == "binary_axml"
    assert b2["file_inspection"]["package_name"] == "com.spy.axmlapp"
    assert b2["file_inspection"]["is_v1_signed"] is True
    assert "android.permission.READ_SMS" in b2["file_inspection"]["permissions"]


def test_external_upload_consent_gate(client: TestClient, test_settings, monkeypatch) -> None:
    test_settings.virustotal_api_key = "fake-vt-key"
    upload_calls = {"count": 0}

    async def _not_found(self, sha256):
        return VTLookupResult(
            found=False,
            findings=ScannerFindings(
                provider="virustotal",
                status="not_found",
                queried_externally=True,
            ),
        )

    async def _upload(self, file_bytes, filename):
        upload_calls["count"] += 1
        return VTLookupResult(
            found=True,
            findings=ScannerFindings(
                provider="virustotal",
                status="completed",
                queried_externally=True,
                malicious_count=0,
                harmless_count=50,
                total_engines=50,
            ),
        )

    monkeypatch.setattr(VirusTotalClient, "check_file_hash", _not_found)
    monkeypatch.setattr(VirusTotalClient, "upload_file", _upload)

    # Without consent -> upload MUST NOT run
    r_no = client.post(
        "/api/analyze/file",
        files={"file": ("doc.pdf", _make_clean_pdf(), "application/pdf")},
        data={"external_upload_consent": "false", "save_to_history": "false"},
    )
    assert r_no.status_code == 200
    assert r_no.json()["consent_required"] is True
    assert r_no.json()["scanner_findings"]["status"] == "skipped_no_consent"
    assert upload_calls["count"] == 0

    # With consent -> upload runs
    r_yes = client.post(
        "/api/analyze/file",
        files={"file": ("doc.pdf", _make_clean_pdf(), "application/pdf")},
        data={"external_upload_consent": "true", "save_to_history": "false"},
    )
    assert r_yes.status_code == 200
    assert r_yes.json()["consent_required"] is False
    assert r_yes.json()["scanner_findings"]["status"] == "completed"
    assert upload_calls["count"] == 1


def test_xlsx_and_legacy_doc_inspection(client: TestClient) -> None:
    import openpyxl

    wb = openpyxl.Workbook()
    ws = wb.active
    ws["A1"] = "Click http://bit.ly/fake-bonus to claim"
    xlsx_buf = io.BytesIO()
    wb.save(xlsx_buf)

    r_xlsx = client.post(
        "/api/analyze/file",
        files={
            "file": (
                "bonus.xlsx",
                xlsx_buf.getvalue(),
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            )
        },
        data={"save_to_history": "false"},
    )
    assert r_xlsx.status_code == 200
    b_xlsx = r_xlsx.json()
    assert b_xlsx["file_type"] == "xlsx"
    assert "http://bit.ly/fake-bonus" in b_xlsx["extracted_indicators"]["urls"]

    # Legacy .doc with OLE2 header + AutoOpen macro marker
    ole_payload = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 32 + b"_VBA_PROJECT AutoOpen https://evil.top/drop"
    r_doc = client.post(
        "/api/analyze/file",
        files={"file": ("invoice.doc", ole_payload, "application/msword")},
        data={"save_to_history": "false"},
    )
    assert r_doc.status_code == 200
    b_doc = r_doc.json()
    assert b_doc["file_type"] == "doc"
    assert b_doc["risk_category"] in ("High Risk", "Critical Risk")
    assert "AutoOpen" in b_doc["file_inspection"]["macro_markers"]

