"""Safe static file inspection and privacy-gated external threat intelligence service."""

import hashlib
import io
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import openpyxl
from docx import Document
from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from sqlalchemy.orm import Session

from app.config import Settings
from app.integrations.gemini import GeminiClient
from app.integrations.virustotal import VirusTotalClient
from app.schemas.analyze import (
    FileAnalyzeResponse,
    FileHashCheckRequest,
    FileHashCheckResponse,
)
from app.schemas.common import (
    AIInterpretation,
    ExtractedIndicators,
    RiskCategory,
    ScannerFindings,
)
from app.security.file_guards import inspect_zip_safety, safe_read_zip_member, safe_temp_file
from app.security.validators import (
    EXTENSION_TO_CATEGORY,
    sanitize_filename,
    validate_supported_file_extension,
)
from app.services.apk_inspector import inspect_apk
from app.services.history_service import create_incident
from app.services.indicator_extractor import extract_indicators, inspect_url_heuristics
from app.services.risk_engine import classify_risk

URL_TEXT_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
PE_MAGIC = b"MZ"
ELF_MAGIC = b"\x7fELF"


def _inspect_pdf(path: Path) -> Tuple[int, List[str], List[str], Dict[str, Any]]:
    score = 0
    warnings: List[str] = []
    confirmed: List[str] = []
    urls: List[str] = []
    has_js = False
    has_open_action = False
    has_embedded_files = False
    page_count = 0
    metadata: Dict[str, Any] = {}

    raw_bytes = path.read_bytes()
    if b"/JavaScript" in raw_bytes or b"/JS" in raw_bytes:
        has_js = True
        score += 35
        confirmed.append("PDF contains embedded JavaScript actions (/JavaScript or /JS).")
        warnings.append("PDF includes active JavaScript triggers, which are commonly abused in phishing/malware lures.")
    if b"/OpenAction" in raw_bytes or b"/AA" in raw_bytes:
        has_open_action = True
        score += 20
        confirmed.append("PDF defines automatic trigger actions (/OpenAction or /AA).")
        warnings.append("PDF is configured to run an automatic action when opened.")
    if b"/Launch" in raw_bytes:
        score += 40
        confirmed.append("PDF contains a /Launch action capable of invoking external commands.")
        warnings.append("PDF attempts to launch an external program or file.")
    if b"/EmbeddedFiles" in raw_bytes:
        has_embedded_files = True
        score += 20
        confirmed.append("PDF contains embedded file attachments (/EmbeddedFiles).")

    urls.extend(URL_TEXT_RE.findall(raw_bytes.decode("latin-1", errors="ignore")))

    try:
        reader = PdfReader(str(path), strict=False)
        page_count = len(reader.pages)
        if reader.metadata:
            for k, v in reader.metadata.items():
                metadata[str(k).lstrip("/")] = str(v)[:120]

        for page in reader.pages[:20]:
            annots = page.get("/Annots")
            if annots:
                for annot in annots:
                    obj = annot.get_object()
                    action = obj.get("/A") if isinstance(obj, dict) else None
                    if isinstance(action, dict) and "/URI" in action:
                        urls.append(str(action["/URI"]))
            extracted_txt = page.extract_text() or ""
            urls.extend(URL_TEXT_RE.findall(extracted_txt))
    except Exception as exc:
        warnings.append(f"PDF structure could not be fully parsed ({type(exc).__name__}).")
        score += 15

    deduped_urls = list(dict.fromkeys(urls))[:30]
    details = {
        "page_count": page_count,
        "metadata": metadata,
        "has_javascript": has_js,
        "has_auto_action": has_open_action,
        "has_embedded_files": has_embedded_files,
        "extracted_urls": deduped_urls,
    }
    return score, warnings, confirmed, details


def _inspect_ooxml(path: Path, ext: str, settings: Settings) -> Tuple[int, List[str], List[str], Dict[str, Any]]:
    score = 0
    warnings: List[str] = []
    confirmed: List[str] = []
    urls: List[str] = []
    has_macros = False
    external_rels: List[str] = []
    metadata: Dict[str, Any] = {}

    if not zipfile.is_zipfile(path):
        raw_head = path.read_bytes()[:16]
        if raw_head.startswith(OLE2_MAGIC):
            warnings.append("File uses legacy binary Office format inside a modern extension.")
            score += 20
        else:
            warnings.append("Document archive structure is invalid or corrupted.")
            score += 25
        return score, warnings, confirmed, {"valid_ooxml": False}

    with zipfile.ZipFile(path, "r") as zf:
        safety = inspect_zip_safety(
            zf,
            max_entries=settings.max_zip_entries,
            max_uncompressed_bytes=settings.max_zip_uncompressed_bytes,
            max_compression_ratio=settings.max_zip_compression_ratio,
        )
        if safety.errors:
            score += 55
            confirmed.extend(safety.errors)
            warnings.append("Document archive triggered zip-bomb or path-traversal safety guards.")
            return score, warnings, confirmed, {
                "valid_ooxml": False,
                "safety_errors": safety.errors,
            }

        for name in zf.namelist():
            lower = name.lower()
            if "vbaproject.bin" in lower or lower.endswith(".bin"):
                has_macros = True
            if lower.endswith(".rels"):
                rel_bytes = safe_read_zip_member(zf, zf.getinfo(name), max_bytes=512 * 1024)
                rel_text = rel_bytes.decode("utf-8", errors="replace")
                if 'TargetMode="External"' in rel_text or "TargetMode='External'" in rel_text:
                    found_urls = URL_TEXT_RE.findall(rel_text)
                    external_rels.extend(found_urls)
                    urls.extend(found_urls)

    if has_macros:
        score += 45
        confirmed.append("Office document contains embedded VBA macro binary (vbaProject.bin).")
        warnings.append("Document contains executable macros which are frequently used to deliver malware.")
    if external_rels:
        score += 25
        confirmed.append(f"Document references {len(external_rels)} external target(s) in XML relationships.")
        warnings.append("Document links to external URLs or remote templates.")

    try:
        if ext == ".docx":
            doc = Document(str(path))
            cp = doc.core_properties
            metadata = {
                "author": cp.author or "",
                "title": cp.title or "",
                "last_modified_by": cp.last_modified_by or "",
            }
            for para in doc.paragraphs[:200]:
                urls.extend(URL_TEXT_RE.findall(para.text))
        elif ext == ".xlsx":
            wb = openpyxl.load_workbook(str(path), read_only=True, data_only=True)
            metadata = {
                "sheet_names": wb.sheetnames[:20],
                "creator": wb.properties.creator or "",
            }
            for sheet in wb.worksheets[:10]:
                for row_idx, row in enumerate(sheet.iter_rows(values_only=True)):
                    if row_idx > 200:
                        break
                    for cell in row[:30]:
                        if isinstance(cell, str) and "http" in cell.lower():
                            urls.extend(URL_TEXT_RE.findall(cell))
            wb.close()
    except Exception as exc:
        warnings.append(f"Partial document parsing issue ({type(exc).__name__}).")

    deduped_urls = list(dict.fromkeys(urls))[:30]
    details = {
        "valid_ooxml": True,
        "has_macros": has_macros,
        "external_relationships": list(dict.fromkeys(external_rels))[:20],
        "metadata": metadata,
        "extracted_urls": deduped_urls,
    }
    return score, warnings, confirmed, details


def _inspect_legacy_office(path: Path) -> Tuple[int, List[str], List[str], Dict[str, Any]]:
    data = path.read_bytes()[: 4 * 1024 * 1024]
    score = 0
    warnings: List[str] = []
    confirmed: List[str] = []
    is_ole2 = data.startswith(OLE2_MAGIC)

    if not is_ole2:
        warnings.append("Legacy Office file header does not match standard OLE2 format.")
        score += 20

    macro_markers = [b"_VBA_PROJECT", b"AutoOpen", b"Document_Open", b"Workbook_Open", b"WScript.Shell"]
    found_markers = [m.decode("ascii") for m in macro_markers if m in data]
    if found_markers:
        score += 45
        confirmed.append(f"Legacy Office binary contains macro/script indicators: {', '.join(found_markers)}.")
        warnings.append("Document contains legacy macro execution markers.")

    urls = list(dict.fromkeys(URL_TEXT_RE.findall(data.decode("latin-1", errors="ignore"))))[:20]
    details = {
        "is_ole2": is_ole2,
        "macro_markers": found_markers,
        "extracted_urls": urls,
    }
    return score, warnings, confirmed, details


def _inspect_image(path: Path, ext: str) -> Tuple[int, List[str], List[str], Dict[str, Any]]:
    data = path.read_bytes()
    score = 0
    warnings: List[str] = []
    confirmed: List[str] = []
    urls: List[str] = []

    if data.startswith(PE_MAGIC) or data.startswith(ELF_MAGIC):
        score += 75
        confirmed.append("File disguised with an image extension actually has an executable binary header.")
        warnings.append("Executable payload masquerading as an image file.")
        return score, warnings, confirmed, {"format_mismatch": True, "detected_header": "executable"}

    if data.lstrip()[:20].lower().startswith((b"<!doctype html", b"<html", b"<script")):
        score += 55
        confirmed.append("File with image extension contains HTML/script content.")
        warnings.append("HTML/script payload masquerading as an image.")
        return score, warnings, confirmed, {"format_mismatch": True, "detected_header": "html_script"}

    try:
        with Image.open(io.BytesIO(data)) as img:
            img.verify()
        with Image.open(io.BytesIO(data)) as img:
            fmt = (img.format or "").lower()
            size = img.size
            info_keys = sorted(str(k) for k in img.info.keys())[:15]
            for val in img.info.values():
                if isinstance(val, str):
                    urls.extend(URL_TEXT_RE.findall(val))
                elif isinstance(val, bytes):
                    urls.extend(URL_TEXT_RE.findall(val.decode("latin-1", errors="ignore")))

        expected = {".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".gif": "gif", ".webp": "webp", ".bmp": "bmp"}
        if expected.get(ext) and fmt and expected[ext] != fmt:
            score += 20
            warnings.append(f"Image extension ({ext}) does not match actual image format ({fmt}).")

        return score, warnings, confirmed, {
            "verified_image": True,
            "actual_format": fmt,
            "dimensions": {"width": size[0], "height": size[1]},
            "metadata_keys": info_keys,
            "extracted_urls": list(dict.fromkeys(urls))[:10],
        }
    except (UnidentifiedImageError, Exception) as exc:
        score += 30
        warnings.append(f"Image failed structural verification ({type(exc).__name__}).")
        return score, warnings, confirmed, {"verified_image": False}


def _inspect_zip_container(path: Path, settings: Settings) -> Tuple[int, List[str], List[str], Dict[str, Any], bool]:
    if not zipfile.is_zipfile(path):
        return 30, ["File does not have a valid ZIP archive header."], [], {"valid_zip": False}, True

    with zipfile.ZipFile(path, "r") as zf:
        safety = inspect_zip_safety(
            zf,
            max_entries=settings.max_zip_entries,
            max_uncompressed_bytes=settings.max_zip_uncompressed_bytes,
            max_compression_ratio=settings.max_zip_compression_ratio,
        )

    score = 0
    warnings: List[str] = []
    confirmed: List[str] = []
    inconclusive = False

    if safety.errors:
        score += 80
        confirmed.extend(safety.errors)
        warnings.append("Archive violated security limits (path traversal, symlink, or zip-bomb protection).")
    if safety.suspicious_entries:
        score += min(45, len(safety.suspicious_entries) * 15)
        confirmed.append(
            f"Archive contains executable or script entries: {', '.join(safety.suspicious_entries[:5])}."
        )
        warnings.append("ZIP contains potentially executable files.")
    if safety.has_encrypted_entries:
        score += 20
        warnings.append("Archive contains password-encrypted entries that cannot be inspected statically.")
        inconclusive = score < 50

    details = {
        "valid_zip": True,
        "entry_count": safety.entry_count,
        "entries": safety.entries,
        "truncated_entries": safety.truncated_entries,
        "total_compressed_bytes": safety.total_compressed_bytes,
        "total_uncompressed_bytes": safety.total_uncompressed_bytes,
        "max_compression_ratio": safety.max_compression_ratio,
        "has_encrypted_entries": safety.has_encrypted_entries,
        "suspicious_entries": safety.suspicious_entries,
        "safety_errors": safety.errors,
    }
    return score, warnings, confirmed, details, inconclusive


def _inspect_apk_container(path: Path, settings: Settings) -> Tuple[int, List[str], List[str], Dict[str, Any]]:
    if not zipfile.is_zipfile(path):
        return 45, ["APK file is not a valid ZIP package."], [], {"valid_apk": False}

    with zipfile.ZipFile(path, "r") as zf:
        safety = inspect_zip_safety(
            zf,
            max_entries=max(settings.max_zip_entries, 2000),
            max_uncompressed_bytes=settings.max_zip_uncompressed_bytes,
            max_compression_ratio=settings.max_zip_compression_ratio,
        )
        if safety.errors:
            return (
                80,
                ["APK archive triggered path-traversal or zip-bomb safety guards."],
                safety.errors,
                {"valid_apk": False, "safety_errors": safety.errors},
            )
        apk_info = inspect_apk(zf)

    score = 0
    warnings: List[str] = []
    confirmed: List[str] = []

    if not apk_info["has_manifest"]:
        score += 30
        warnings.append("APK is missing AndroidManifest.xml.")
    if not apk_info["is_v1_signed"]:
        score += 15
        warnings.append("APK lacks META-INF v1 signature files (may use v2/v3 signing only or be unsigned).")

    high_risk_perms = apk_info["high_risk_permissions"]
    if high_risk_perms:
        score += min(45, len(high_risk_perms) * 10)
        perm_names = [p["permission"].split(".")[-1] for p in high_risk_perms]
        confirmed.append(f"APK requests sensitive permissions: {', '.join(perm_names[:8])}.")
        warnings.append("APK requests high-risk permissions that can access sensitive device data.")

    for combo in apk_info["suspicious_permission_combos"]:
        score += 20
        confirmed.append(combo)
        warnings.append(combo)

    return score, warnings, confirmed, apk_info


async def check_file_hash(
    request: FileHashCheckRequest,
    settings: Settings,
    db: Session,
) -> FileHashCheckResponse:
    """Check SHA-256 against threat intelligence before any file upload."""
    safe_name = sanitize_filename(request.filename, fallback="unknown.bin")
    vt_client = VirusTotalClient(settings)
    vt_res = await vt_client.check_file_hash(request.sha256)
    findings = vt_res.findings

    warning_signs: List[str] = []
    confirmed_indicators: List[str] = []
    suspicious_indicators: List[str] = []
    known_threat = False
    consent_required = False
    score = 0
    inconclusive = False

    if findings.status == "completed" and (findings.malicious_count > 0 or findings.suspicious_count > 0):
        known_threat = True
        score = min(100, 65 + findings.malicious_count * 5 + findings.suspicious_count * 3)
        confirmed_indicators.append(
            f"External threat intelligence matched SHA-256 ({findings.malicious_count} malicious, {findings.suspicious_count} suspicious)."
        )
        warning_signs.append("This file hash is flagged by external security engines.")
        privacy_explanation = (
            "File hash matched existing threat intelligence records; no file bytes were uploaded."
        )
    elif findings.status == "completed":
        score = 10
        privacy_explanation = (
            "File hash was found in external threat intelligence with zero engine detections. "
            "Zero detections do not guarantee a file is safe; upload for full static inspection if unsure."
        )
    else:
        consent_required = True
        inconclusive = True
        score = 20
        suspicious_indicators.append("File hash is unknown to external threat intelligence.")
        privacy_explanation = (
            "This file hash is not present in external threat intelligence (or external lookup is unavailable). "
            "No file contents have been uploaded externally. Explicit consent is required before sending the file to an external scanner."
        )

    risk_category, final_score, confidence = classify_risk(
        score,
        inconclusive=inconclusive,
        confirmed_malicious=findings.malicious_count > 0,
    )

    recommendations = (
        [
            "Do not open or install this file.",
            "Delete the file if received from an untrusted source.",
        ]
        if known_threat
        else [
            "Run local static inspection before opening the file.",
            "Only grant external upload consent if the file does not contain private or confidential documents.",
        ]
    )

    incident_id: Optional[str] = None
    created_at = datetime.now(timezone.utc)
    if request.save_to_history:
        incident = create_incident(
            db,
            analysis_type="file_hash",
            risk_category=risk_category,
            risk_score=final_score,
            confidence=confidence,
            title=f"Hash Check: {safe_name}",
            filename=safe_name,
            file_sha256=request.sha256,
            file_size=request.file_size,
            mime_type=request.mime_type,
            warning_signs=warning_signs,
            suspicious_indicators=suspicious_indicators,
            confirmed_indicators=confirmed_indicators,
            extracted_indicators=ExtractedIndicators(hashes=[request.sha256]),
            explanation=privacy_explanation,
            scanner_findings=findings,
            ai_interpretation=AIInterpretation(
                mode="simulated",
                is_fallback=False,
                summary="Hash-only pre-check completed without uploading file bytes.",
                detected_tactics=[],
                reasoning=privacy_explanation,
            ),
            recommended_actions=recommendations,
            metadata={"known_threat": known_threat, "consent_required": consent_required},
        )
        incident_id = incident.id
        created_at = incident.created_at

    return FileHashCheckResponse(
        sha256=request.sha256,
        filename=safe_name,
        known_threat=known_threat,
        consent_required=consent_required,
        privacy_explanation=privacy_explanation,
        risk_category=risk_category,
        risk_score=final_score,
        confidence=confidence,
        warning_signs=warning_signs,
        confirmed_indicators=confirmed_indicators,
        suspicious_indicators=suspicious_indicators,
        scanner_findings=findings,
        recommended_actions=recommendations,
        incident_id=incident_id,
        created_at=created_at,
    )


async def analyze_uploaded_file(
    *,
    file_bytes: bytes,
    raw_filename: Optional[str],
    content_type: Optional[str],
    external_upload_consent: bool,
    save_to_history: bool,
    settings: Settings,
    db: Session,
) -> FileAnalyzeResponse:
    """Safely inspect an uploaded file locally and optionally query/upload to VirusTotal."""
    safe_name = sanitize_filename(raw_filename, fallback="upload.bin")
    ext = validate_supported_file_extension(safe_name)
    file_category = EXTENSION_TO_CATEGORY[ext]
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    file_size = len(file_bytes)
    mime_type = content_type or "application/octet-stream"

    score = 0
    warning_signs: List[str] = []
    confirmed_indicators: List[str] = []
    suspicious_indicators: List[str] = []
    file_inspection: Dict[str, Any] = {}
    inconclusive = False

    with safe_temp_file(file_bytes, suffix=ext) as temp_path:
        if ext == ".pdf":
            s, w, c, file_inspection = _inspect_pdf(temp_path)
            score += s
            warning_signs.extend(w)
            confirmed_indicators.extend(c)
        elif ext in (".docx", ".xlsx"):
            s, w, c, file_inspection = _inspect_ooxml(temp_path, ext, settings)
            score += s
            warning_signs.extend(w)
            confirmed_indicators.extend(c)
        elif ext in (".doc", ".xls"):
            s, w, c, file_inspection = _inspect_legacy_office(temp_path)
            score += s
            warning_signs.extend(w)
            confirmed_indicators.extend(c)
        elif ext == ".apk":
            s, w, c, file_inspection = _inspect_apk_container(temp_path, settings)
            score += s
            warning_signs.extend(w)
            confirmed_indicators.extend(c)
        elif ext == ".zip":
            s, w, c, file_inspection, inc = _inspect_zip_container(temp_path, settings)
            score += s
            warning_signs.extend(w)
            confirmed_indicators.extend(c)
            inconclusive = inc
        else:
            s, w, c, file_inspection = _inspect_image(temp_path, ext)
            score += s
            warning_signs.extend(w)
            confirmed_indicators.extend(c)

    extracted_urls = list(
        file_inspection.get("extracted_urls") or file_inspection.get("embedded_urls") or []
    )
    url_score, url_findings = inspect_url_heuristics(extracted_urls)
    score += url_score
    for uf in url_findings:
        suspicious_indicators.append(uf)
        warning_signs.append(uf)

    extracted = extract_indicators("\n".join(extracted_urls), explicit_urls=extracted_urls)
    if sha256 not in extracted.hashes:
        extracted.hashes.insert(0, sha256)

    # Privacy-gated Threat Intelligence check
    vt_client = VirusTotalClient(settings)
    hash_res = await vt_client.check_file_hash(sha256)
    scanner_findings = hash_res.findings
    consent_required = False
    privacy_explanation: Optional[str] = None

    if hash_res.found:
        if scanner_findings.malicious_count > 0 or scanner_findings.suspicious_count > 0:
            score += min(50, scanner_findings.malicious_count * 6 + scanner_findings.suspicious_count * 3)
            confirmed_indicators.append(
                f"External threat intelligence detected threats ({scanner_findings.malicious_count} malicious, {scanner_findings.suspicious_count} suspicious)."
            )
            warning_signs.append("External security engines flagged this file hash as malicious/suspicious.")
    elif scanner_findings.status == "not_found":
        if external_upload_consent:
            upload_res = await vt_client.upload_file(file_bytes, safe_name)
            scanner_findings = upload_res.findings
            if scanner_findings.malicious_count > 0 or scanner_findings.suspicious_count > 0:
                score += min(50, scanner_findings.malicious_count * 6 + scanner_findings.suspicious_count * 3)
                confirmed_indicators.append(
                    f"External file scan flagged threats ({scanner_findings.malicious_count} malicious)."
                )
        else:
            consent_required = True
            privacy_explanation = (
                "File hash is not indexed in external threat intelligence. Local static inspection completed "
                "without sending file bytes externally. Enable external upload consent to submit this file for multi-engine scanning."
            )
            scanner_findings = ScannerFindings(
                provider="virustotal",
                status="skipped_no_consent",
                queried_externally=False,
                static_findings=confirmed_indicators[:10],
                note="External file upload skipped because external_upload_consent is false. Zero detections do not guarantee safety.",
            )
    else:
        # VT unavailable / no API key
        scanner_findings.static_findings = confirmed_indicators[:10]
        if not vt_client.is_configured and not external_upload_consent:
            privacy_explanation = (
                "Local static inspection completed. External multi-engine lookup is not configured."
            )

    scanner_findings.static_findings = list(dict.fromkeys(scanner_findings.static_findings + confirmed_indicators))[:15]

    confirmed_malicious = scanner_findings.malicious_count > 0 or any(
        "zip-bomb" in item.lower() or "path traversal" in item.lower() or "masquerading" in item.lower()
        for item in confirmed_indicators + warning_signs
    )

    risk_category, final_score, confidence = classify_risk(
        score,
        inconclusive=inconclusive and not scanner_findings.queried_externally,
        confirmed_malicious=confirmed_malicious,
    )

    gemini_client = GeminiClient(settings)
    ai_interpretation: Optional[AIInterpretation] = None
    if gemini_client.is_configured:
        ai_context = {
            "file_type": file_category,
            "file_size": file_size,
            "confirmed_static_findings": confirmed_indicators[:8],
            "warning_signs": warning_signs[:8],
            "url_domains": extracted.domains[:8],
            "scanner_malicious_count": scanner_findings.malicious_count,
            "preliminary_risk": risk_category.value,
        }
        ai_interpretation = await gemini_client.interpret_security_signals("file", ai_context)

    if ai_interpretation is None:
        ai_interpretation = AIInterpretation(
            mode="fallback_heuristic" if gemini_client.is_configured else "simulated",
            is_fallback=gemini_client.is_configured,
            summary=(
                f"Local static inspection rated this {file_category.upper()} file as {risk_category.value} ({final_score}/100)."
            ),
            detected_tactics=[file_category, "static_inspection"],
            reasoning=" ".join(warning_signs[:3])
            if warning_signs
            else "No dangerous static structures were identified, though zero detections do not guarantee safety.",
            disclaimer="Advisory interpretation separate from deterministic static and external scanner findings.",
        )

    explanation = (
        f"{file_category.upper()} file '{safe_name}' assessed as {risk_category.value} ({final_score}/100). "
        + (
            " ".join(warning_signs[:3])
            if warning_signs
            else "No static red flags detected, though zero detections do not prove the file is safe."
        )
    )

    recommended_actions: List[str] = []
    if risk_category in (RiskCategory.HIGH_RISK, RiskCategory.CRITICAL_RISK):
        recommended_actions.append("Do not open, execute, or install this file.")
        if file_category == "apk":
            recommended_actions.append("Never install APKs shared via chat links or unknown senders.")
        recommended_actions.append("Delete the file and block the sender if unexpected.")
    elif consent_required:
        recommended_actions.append("Review local findings before deciding whether to grant external scan consent.")
        recommended_actions.append("Only open files from verified, expected senders.")
    else:
        recommended_actions.append("Even with low static risk, verify the sender before opening.")

    incident_id: Optional[str] = None
    created_at = datetime.now(timezone.utc)
    if save_to_history:
        incident = create_incident(
            db,
            analysis_type="file",
            risk_category=risk_category,
            risk_score=final_score,
            confidence=confidence,
            title=f"File: {safe_name}",
            filename=safe_name,
            file_sha256=sha256,
            file_size=file_size,
            mime_type=mime_type,
            warning_signs=list(dict.fromkeys(warning_signs)),
            suspicious_indicators=list(dict.fromkeys(suspicious_indicators)),
            confirmed_indicators=list(dict.fromkeys(confirmed_indicators)),
            extracted_indicators=extracted,
            explanation=explanation,
            scanner_findings=scanner_findings,
            ai_interpretation=ai_interpretation,
            recommended_actions=recommended_actions,
            metadata={"file_type": file_category, "file_inspection": file_inspection},
        )
        incident_id = incident.id
        created_at = incident.created_at

    return FileAnalyzeResponse(
        incident_id=incident_id,
        filename=safe_name,
        file_type=file_category,
        mime_type=mime_type,
        file_size=file_size,
        sha256=sha256,
        consent_required=consent_required,
        privacy_explanation=privacy_explanation,
        risk_category=risk_category,
        risk_score=final_score,
        confidence=confidence,
        warning_signs=list(dict.fromkeys(warning_signs)),
        suspicious_indicators=list(dict.fromkeys(suspicious_indicators)),
        confirmed_indicators=list(dict.fromkeys(confirmed_indicators)),
        extracted_indicators=extracted,
        file_inspection=file_inspection,
        explanation=explanation,
        scanner_findings=scanner_findings,
        ai_interpretation=ai_interpretation,
        recommended_actions=recommended_actions,
        created_at=created_at,
    )
