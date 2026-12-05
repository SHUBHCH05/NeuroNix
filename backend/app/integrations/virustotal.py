"""VirusTotal v3 integration with privacy consent gates and graceful degradation."""

import asyncio
import base64
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from app.config import Settings
from app.schemas.common import ScannerFindings
from app.security.logging import get_logger

logger = get_logger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"


@dataclass
class VTLookupResult:
    """Normalized outcome of a VirusTotal v3 lookup or upload."""

    found: bool
    findings: ScannerFindings
    raw_attributes: Optional[Dict[str, Any]] = None


class VirusTotalClient:
    """Async VirusTotal v3 API client with safe mock/unavailable fallback."""

    def __init__(self, settings: Settings) -> None:
        self.api_key = settings.virustotal_api_key.strip()
        self.timeout = settings.external_api_timeout_seconds

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def _headers(self) -> Dict[str, str]:
        return {"x-apikey": self.api_key, "Accept": "application/json"}

    @staticmethod
    def _parse_analysis_stats(
        stats: Dict[str, Any],
        results: Optional[Dict[str, Any]] = None,
        queried_externally: bool = True,
    ) -> ScannerFindings:
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = malicious + suspicious + harmless + undetected

        detections: List[str] = []
        if isinstance(results, dict):
            for engine_name, engine_info in results.items():
                if not isinstance(engine_info, dict):
                    continue
                category = engine_info.get("category", "")
                if category in ("malicious", "suspicious"):
                    verdict = engine_info.get("result") or category
                    detections.append(f"{engine_name}: {verdict}")
                if len(detections) >= 15:
                    break

        note = (
            "Detections reported by external multi-engine threat intelligence."
            if (malicious + suspicious) > 0
            else "Zero external engine detections do not guarantee a file or URL is safe."
        )
        return ScannerFindings(
            provider="virustotal",
            status="completed",
            queried_externally=queried_externally,
            malicious_count=malicious,
            suspicious_count=suspicious,
            harmless_count=harmless,
            undetected_count=undetected,
            total_engines=total,
            detections=detections,
            note=note,
        )

    async def check_file_hash(self, sha256: str) -> VTLookupResult:
        """Query VirusTotal v3 for an existing SHA-256 file report without uploading bytes."""
        if not self.is_configured:
            return VTLookupResult(
                found=False,
                findings=ScannerFindings(
                    provider="simulated",
                    status="unavailable",
                    queried_externally=False,
                    note="External threat intelligence API key not configured; running local static inspection only.",
                ),
            )

        url = f"{VT_BASE_URL}/files/{sha256}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url, headers=self._headers())

            if resp.status_code == 200:
                data = resp.json().get("data", {})
                attrs = data.get("attributes", {})
                findings = self._parse_analysis_stats(
                    attrs.get("last_analysis_stats", {}),
                    attrs.get("last_analysis_results", {}),
                    queried_externally=True,
                )
                return VTLookupResult(found=True, findings=findings, raw_attributes=attrs)

            if resp.status_code == 404:
                return VTLookupResult(
                    found=False,
                    findings=ScannerFindings(
                        provider="virustotal",
                        status="not_found",
                        queried_externally=True,
                        note="File hash not found in external threat intelligence database. Zero detections do not guarantee safety.",
                    ),
                )

            logger.warning("VirusTotal hash lookup returned HTTP %s", resp.status_code)
            return VTLookupResult(
                found=False,
                findings=ScannerFindings(
                    provider="virustotal",
                    status="unavailable",
                    queried_externally=False,
                    note=f"External threat intelligence returned status {resp.status_code}; relying on local static inspection.",
                ),
            )
        except Exception as exc:
            logger.warning("VirusTotal hash lookup failed: %s", type(exc).__name__)
            return VTLookupResult(
                found=False,
                findings=ScannerFindings(
                    provider="virustotal",
                    status="unavailable",
                    queried_externally=False,
                    note="External threat intelligence unreachable; relying on local static inspection.",
                ),
            )

    async def upload_file(self, file_bytes: bytes, filename: str) -> VTLookupResult:
        """Upload a file to VirusTotal v3 (only after explicit user consent)."""
        if not self.is_configured:
            return VTLookupResult(
                found=False,
                findings=ScannerFindings(
                    provider="simulated",
                    status="unavailable",
                    queried_externally=False,
                    note="External threat intelligence API key not configured; upload skipped.",
                ),
            )

        try:
            async with httpx.AsyncClient(timeout=max(self.timeout, 30.0)) as client:
                files = {"file": (filename, file_bytes, "application/octet-stream")}
                resp = await client.post(
                    f"{VT_BASE_URL}/files",
                    headers={"x-apikey": self.api_key},
                    files=files,
                )
                if resp.status_code not in (200, 201):
                    logger.warning("VirusTotal file upload returned HTTP %s", resp.status_code)
                    return VTLookupResult(
                        found=False,
                        findings=ScannerFindings(
                            provider="virustotal",
                            status="unavailable",
                            queried_externally=False,
                            note=f"External upload returned status {resp.status_code}; relying on local static inspection.",
                        ),
                    )

                analysis_id = resp.json().get("data", {}).get("id")
                if analysis_id:
                    await asyncio.sleep(1.0)
                    poll = await client.get(
                        f"{VT_BASE_URL}/analyses/{analysis_id}",
                        headers=self._headers(),
                    )
                    if poll.status_code == 200:
                        attrs = poll.json().get("data", {}).get("attributes", {})
                        stats = attrs.get("stats", {})
                        results = attrs.get("results", {})
                        findings = self._parse_analysis_stats(
                            stats, results, queried_externally=True
                        )
                        if attrs.get("status") != "completed" and findings.total_engines == 0:
                            findings.status = "submitted"
                            findings.note = (
                                "File submitted to external scanner; analysis is still queued."
                            )
                        return VTLookupResult(found=True, findings=findings, raw_attributes=attrs)

                return VTLookupResult(
                    found=False,
                    findings=ScannerFindings(
                        provider="virustotal",
                        status="submitted",
                        queried_externally=True,
                        note="File submitted for external scanning; awaiting engine results.",
                    ),
                )
        except Exception as exc:
            logger.warning("VirusTotal file upload failed: %s", type(exc).__name__)
            return VTLookupResult(
                found=False,
                findings=ScannerFindings(
                    provider="virustotal",
                    status="unavailable",
                    queried_externally=False,
                    note="External file upload failed; relying on local static inspection.",
                ),
            )

    async def check_url(self, target_url: str) -> VTLookupResult:
        """Query VirusTotal v3 URL reputation report using base64url-encoded URL ID."""
        if not self.is_configured:
            return VTLookupResult(
                found=False,
                findings=ScannerFindings(
                    provider="simulated",
                    status="unavailable",
                    queried_externally=False,
                    note="External URL intelligence API key not configured.",
                ),
            )

        url_id = base64.urlsafe_b64encode(target_url.encode("utf-8")).decode("ascii").rstrip("=")
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(
                    f"{VT_BASE_URL}/urls/{url_id}",
                    headers=self._headers(),
                )
            if resp.status_code == 200:
                attrs = resp.json().get("data", {}).get("attributes", {})
                findings = self._parse_analysis_stats(
                    attrs.get("last_analysis_stats", {}),
                    attrs.get("last_analysis_results", {}),
                    queried_externally=True,
                )
                return VTLookupResult(found=True, findings=findings, raw_attributes=attrs)
            if resp.status_code == 404:
                return VTLookupResult(
                    found=False,
                    findings=ScannerFindings(
                        provider="virustotal",
                        status="not_found",
                        queried_externally=True,
                        note="URL not indexed in external threat intelligence.",
                    ),
                )
            logger.warning("VirusTotal URL lookup returned HTTP %s", resp.status_code)
        except Exception as exc:
            logger.warning("VirusTotal URL lookup failed: %s", type(exc).__name__)

        return VTLookupResult(
            found=False,
            findings=ScannerFindings(
                provider="virustotal",
                status="unavailable",
                queried_externally=False,
                note="External URL lookup unavailable; relying on local heuristic checks.",
            ),
        )
