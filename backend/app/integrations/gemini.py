"""Gemini AI integration with clean fallback to deterministic heuristic interpretation."""

import base64
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import httpx

from app.config import Settings
from app.i18n import LANGUAGE_DISPLAY_NAMES, normalize_language, t
from app.schemas.common import AIInterpretation
from app.security.logging import get_logger

logger = get_logger(__name__)

GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


@dataclass
class GeminiAudioResult:
    """Outcome of Gemini audio transcription (never fabricated on failure)."""

    success: bool
    transcript: Optional[str] = None
    error: Optional[str] = None
    ai_interpretation: Optional[AIInterpretation] = None


class GeminiClient:
    """Async Gemini client that never exposes credentials and falls back gracefully."""

    def __init__(self, settings: Settings) -> None:
        self.api_key = settings.gemini_api_key.strip()
        self.model = settings.gemini_model.strip() or "gemini-2.0-flash"
        self.timeout = settings.external_api_timeout_seconds

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    async def interpret_security_signals(
        self,
        analysis_kind: str,
        summary_context: Dict[str, Any],
        language: str = "en",
    ) -> Optional[AIInterpretation]:
        """Request structured advisory interpretation from Gemini, or return None on failure."""
        if not self.is_configured:
            return None

        norm_lang = normalize_language(language)
        lang_name = LANGUAGE_DISPLAY_NAMES.get(norm_lang, "English")
        endpoint = f"{GEMINI_API_BASE}/{self.model}:generateContent"
        system_instruction = (
            "You are a defensive cybersecurity analyst. Given structured fraud/malware "
            "signals, return ONLY valid JSON with keys: "
            "'summary' (concise 1-2 sentence assessment), "
            "'detected_tactics' (array of short tactic strings), and "
            "'reasoning' (concise explanation grounded strictly in the provided signals). "
            f"Write 'summary' and 'reasoning' in {lang_name}. "
            "Never mention Gemini, VirusTotal, FastAPI, or SQLite. "
            "Never claim zero detections prove safety. Never invent facts not in the signals."
        )
        user_prompt = (
            f"Analyze this {analysis_kind} security assessment context:\n"
            f"{json.dumps(summary_context, ensure_ascii=True)}"
        )

        payload = {
            "systemInstruction": {"parts": [{"text": system_instruction}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.2,
                "maxOutputTokens": 400,
                "responseMimeType": "application/json",
            },
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(
                    endpoint,
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": self.api_key,
                    },
                    json=payload,
                )

            if resp.status_code != 200:
                logger.warning(
                    "Gemini interpretation returned HTTP %s; falling back to deterministic heuristic mode.",
                    resp.status_code,
                )
                return None

            body = resp.json()
            candidates = body.get("candidates") or []
            if not candidates:
                return None
            parts = candidates[0].get("content", {}).get("parts") or []
            if not parts:
                return None
            raw_text = parts[0].get("text", "").strip()
            parsed = json.loads(raw_text)

            tactics = parsed.get("detected_tactics") or []
            if not isinstance(tactics, list):
                tactics = []
            tactics = [str(item) for item in tactics[:10]]

            return AIInterpretation(
                mode="gemini",
                is_fallback=False,
                summary=str(parsed.get("summary", ""))[:600],
                detected_tactics=tactics,
                reasoning=str(parsed.get("reasoning", ""))[:1200],
                disclaimer=t(norm_lang, "ai_disclaimer_advisory"),
            )
        except Exception as exc:
            logger.warning(
                "Gemini interpretation unavailable (%s); falling back to deterministic heuristic mode.",
                type(exc).__name__,
            )
            return None

    async def transcribe_audio(
        self,
        audio_bytes: bytes,
        mime_type: str,
        language: str = "en",
    ) -> GeminiAudioResult:
        """Transcribe call audio using Gemini multimodal API without ever fabricating text."""
        norm_lang = normalize_language(language)
        if not self.is_configured:
            return GeminiAudioResult(
                success=False,
                error=t(norm_lang, "call_transcription_unavailable"),
            )

        lang_name = LANGUAGE_DISPLAY_NAMES.get(norm_lang, "English")
        endpoint = f"{GEMINI_API_BASE}/{self.model}:generateContent"
        encoded_audio = base64.b64encode(audio_bytes).decode("ascii")
        prompt = (
            "Transcribe the spoken audio verbatim into plain text and summarize any "
            "fraud or social-engineering tactics if present. Return ONLY valid JSON with keys: "
            "'transcript' (exact verbatim transcript string in the spoken language, empty string if silence/inaudible), "
            "'summary' (concise 1-2 sentence assessment), "
            "'detected_tactics' (array of short tactic strings), and "
            "'reasoning' (concise explanation). "
            f"Write 'summary' and 'reasoning' in {lang_name}. "
            "Never claim voice proves caller identity, and never mention Gemini, VirusTotal, FastAPI, or SQLite."
        )
        payload = {
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {"text": prompt},
                        {
                            "inlineData": {
                                "mimeType": mime_type,
                                "data": encoded_audio,
                            }
                        },
                    ],
                }
            ],
            "generationConfig": {
                "temperature": 0.1,
                "maxOutputTokens": 1200,
                "responseMimeType": "application/json",
            },
        }

        try:
            async with httpx.AsyncClient(timeout=max(self.timeout, 30.0)) as client:
                resp = await client.post(
                    endpoint,
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": self.api_key,
                    },
                    json=payload,
                )

            if resp.status_code != 200:
                logger.warning(
                    "Gemini audio transcription returned HTTP %s.",
                    resp.status_code,
                )
                return GeminiAudioResult(
                    success=False,
                    error=f"External audio transcription unavailable (status {resp.status_code}).",
                )

            body = resp.json()
            candidates = body.get("candidates") or []
            if not candidates:
                return GeminiAudioResult(
                    success=False,
                    error="External audio transcription returned no candidates.",
                )
            parts = candidates[0].get("content", {}).get("parts") or []
            if not parts:
                return GeminiAudioResult(
                    success=False,
                    error="External audio transcription returned empty content.",
                )

            parsed = json.loads(parts[0].get("text", "").strip())
            transcript = str(parsed.get("transcript", "")).strip()
            tactics = parsed.get("detected_tactics") or []
            if not isinstance(tactics, list):
                tactics = []

            ai_interp = AIInterpretation(
                mode="gemini",
                is_fallback=False,
                summary=str(parsed.get("summary", ""))[:600],
                detected_tactics=[str(t_item) for t_item in tactics[:10]],
                reasoning=str(parsed.get("reasoning", ""))[:1200],
                disclaimer=t(norm_lang, "voice_identity_disclaimer"),
            )
            return GeminiAudioResult(
                success=True,
                transcript=transcript,
                ai_interpretation=ai_interp,
            )
        except Exception as exc:
            logger.warning(
                "Gemini audio transcription failed (%s).",
                type(exc).__name__,
            )
            return GeminiAudioResult(
                success=False,
                error=f"External audio transcription failed ({type(exc).__name__}).",
            )
