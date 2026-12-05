"""Message fraud and social-engineering analyzer."""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.config import Settings
from app.i18n import localize_risk_label, normalize_language, t
from app.integrations.gemini import GeminiClient
from app.integrations.virustotal import VirusTotalClient
from app.schemas.analyze import MessageAnalyzeRequest, MessageAnalyzeResponse
from app.schemas.common import AIInterpretation, ExtractedIndicators, ScannerFindings
from app.services.history_service import create_incident
from app.services.indicator_extractor import (
    FREE_EMAIL_DOMAINS,
    extract_indicators,
    inspect_url_heuristics,
)
from app.services.risk_engine import classify_risk


@dataclass(frozen=True)
class ScamRule:
    tactic: str
    weight: int
    patterns: Tuple[str, ...]


SCAM_RULES: Tuple[ScamRule, ...] = (
    ScamRule(
        tactic="otp_credential_theft",
        weight=35,
        patterns=(
            r"\b(?:share|send|verify|enter|confirm|forward)\b.{0,30}\b(?:otp|one[- ]time password|pin|cvv|mpin|upi pin|password|passcode|netbanking)\b",
            r"\b(?:otp|cvv|mpin|atm pin)\b.{0,25}\b(?:required|needed|mandatory|expire|verify)\b",
            r"(?:ओटीपी|पिन|सीवीवी|पासवर्ड).{0,30}(?:बताएं|बताओ|भेजें|भेजो|शेयर|सांगा|पाठवा|शेअर|टाका|दाखवा)",
            r"(?:share karo|bhejo|batao|sanga|pathva).{0,25}\b(?:otp|pin|cvv|password)\b",
        ),
    ),
    ScamRule(
        tactic="fake_kyc_or_account_block",
        weight=30,
        patterns=(
            r"\b(?:kyc|pan card|aadhaar|aadhar|sim)\b.{0,30}\b(?:update|pending|expired|suspended|blocked|deactivated|freeze|verify)\b",
            r"\b(?:account|card|upi|wallet|electricity|power)\b.{0,25}\b(?:blocked|suspended|disconnected|terminated|frozen)\b",
            r"(?:केवाईसी|केवायसी|खाता|खाते|बँक खाते|बैंक खाता|सिम).{0,35}(?:बंद|ब्लॉक|निलंबित|अपडेट|सत्यापित|अद्यतन)",
            r"(?:khata|khate|sim|kyc).{0,25}(?:band|block|update|expire)",
        ),
    ),
    ScamRule(
        tactic="digital_arrest_authority_impersonation",
        weight=40,
        patterns=(
            r"\b(?:digital arrest|money laundering|narcotics|illegal parcel|drugs found|customs seized|arrest warrant|non[- ]bailable)\b",
            r"\b(?:cbi|enforcement directorate|cyber crime|crime branch|trai|supreme court|police)\b.{0,35}\b(?:case|fir|legal action|warrant|video call|skype|whatsapp call|clearance)\b",
            r"(?:डिजिटल अरेस्ट|अटक|गिरफ्तार|गिरफ्तारी|पार्सल|ड्रग्स|वारंट|वॉरंट)",
            r"(?:सीबीआई|पुलिस|पोलीस|कस्टम|सायबर|साइबर).{0,35}(?:केस|कार्रवाई|कारवाई|वीडियो कॉल|व्हिडिओ कॉल|जांच|तपास)",
        ),
    ),
    ScamRule(
        tactic="remote_access_support_scam",
        weight=35,
        patterns=(
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen share|remote support)\b",
            r"\b(?:customer care|helpline|support agent|refund team)\b.{0,35}\b(?:install|download|apk|code|id)\b",
            r"(?:एनीडेस्क|टीमव्यूअर|स्क्रीन शेयर|स्क्रीन शेअर|ऐप डाउनलोड|ऍप डाउनलोड|इंस्टॉल करा|इंस्टॉल करें)",
        ),
    ),
    ScamRule(
        tactic="payment_manipulation",
        weight=30,
        patterns=(
            r"\b(?:scan|approve|accept)\b.{0,25}\b(?:qr|collect request|payment request)\b.{0,25}\b(?:receive|claim|refund|cashback|prize)\b",
            r"\b(?:enter upi pin|pay rs|transfer|deposit|processing fee|security deposit|registration fee)\b.{0,25}\b(?:claim|unlock|release|refund|prize|lottery|winning)\b",
            r"(?:यूपीआई|क्यूआर कोड|पेमेंट रिक्वेस्ट|रिफंड|कॅशबॅक|कैशबैक|इनाम|बक्षीस).{0,35}(?:पिन|स्कैन|स्कॅन|पैसे मिलेंगे|पैसे मिळतील|मंजूर|स्वीकार)",
        ),
    ),
    ScamRule(
        tactic="fake_job_task_scam",
        weight=28,
        patterns=(
            r"\b(?:part[- ]time job|work from home|telegram task|like and subscribe|review task|daily income|earn rs|per day)\b",
            r"\b(?:prepaid task|recharge task|merchant task|guaranteed salary)\b",
            r"(?:नौकरी|नोकरी|घर बैठे|घरबसल्या|पार्ट टाइम|रोज कमाई|टास्क|प्रीपेड टास्क).{0,35}(?:कमाएं|कमवा|रुपये|जमा|डिपॉझिट)",
        ),
    ),
    ScamRule(
        tactic="investment_crypto_fraud",
        weight=28,
        patterns=(
            r"\b(?:guaranteed return|100% profit|double your money|vip trading|crypto signal|insider tip|risk[- ]free return)\b",
            r"\b(?:forex|usdt|bitcoin|stock group|ipo allotment)\b.{0,30}\b(?:profit|guaranteed|join|whatsapp|telegram)\b",
            r"(?:गुंतवणूक|निवेश|दोगुना|दुप्पट|गारंटीड रिटर्न|हमीभाव परतावा|क्रिप्टो|ट्रेडिंग ग्रुप|मुनाफा|नफा)",
        ),
    ),
    ScamRule(
        tactic="urgency_threats_secrecy",
        weight=18,
        patterns=(
            r"\b(?:within \d+ (?:hour|hours|min|mins|minutes)|urgent|immediately|today only|last warning|final notice)\b",
            r"\b(?:do not tell anyone|keep confidential|stay on the call|do not disconnect|secret investigation)\b",
            r"(?:तुरंत|त्वरित|तात्काळ|अंतिम चेतावनी|शेवटची सूचना|किसी को मत बताना|कोणालाही सांगू नका|कॉल मत काटना|कॉल कट करू नका)",
            r"\b(?:abhi karo|turant|konala sangu naka)\b",
        ),
    ),
)


def _build_fallback_ai(
    tactics: List[str],
    warning_signs: List[str],
    risk_category_value: str,
    is_fallback: bool,
    language: str,
) -> AIInterpretation:
    if not warning_signs:
        return AIInterpretation(
            mode="fallback_heuristic" if is_fallback else "simulated",
            is_fallback=is_fallback,
            summary=t(language, "msg_ai_clean_summary"),
            detected_tactics=[],
            reasoning=t(language, "msg_ai_clean_reasoning"),
            disclaimer=t(language, "ai_disclaimer_no_proof"),
        )

    tactic_label = ", ".join(tactics) if tactics else "suspicious indicators"
    risk_label = localize_risk_label(risk_category_value, language)
    return AIInterpretation(
        mode="fallback_heuristic" if is_fallback else "simulated",
        is_fallback=is_fallback,
        summary=t(
            language,
            "msg_ai_flagged_summary",
            risk_label=risk_label,
            tactics=tactic_label,
        ),
        detected_tactics=tactics,
        reasoning=" ".join(warning_signs[:3]),
        disclaimer=t(language, "ai_disclaimer_advisory"),
    )


async def analyze_message(
    request: MessageAnalyzeRequest,
    settings: Settings,
    db: Session,
) -> MessageAnalyzeResponse:
    """Analyze a text message for fraud, impersonation, and malicious URLs."""
    lang = normalize_language(request.language)
    text = request.content
    indicators: ExtractedIndicators = extract_indicators(
        text,
        explicit_urls=request.urls,
        sender_phone=request.sender_phone,
        sender_email=request.sender_email,
    )

    score = 0
    warning_signs: List[str] = []
    suspicious_indicators: List[str] = []
    confirmed_indicators: List[str] = []
    detected_tactics: List[str] = []
    recommendations: List[str] = []

    lowered = text.lower()
    for rule in SCAM_RULES:
        if any(re.search(pat, lowered, re.IGNORECASE | re.DOTALL) for pat in rule.patterns):
            score += rule.weight
            detected_tactics.append(rule.tactic)
            warning_signs.append(t(lang, f"rule_warn_{rule.tactic}"))
            suspicious_indicators.append(
                t(lang, "msg_pattern_matched", tactic=rule.tactic.replace("_", " "))
            )
            recommendations.append(t(lang, f"rule_rec_{rule.tactic}"))

    # URL heuristic inspection
    url_score, url_findings = inspect_url_heuristics(indicators.urls, language=lang)
    score += url_score
    for finding in url_findings:
        warning_signs.append(finding)
        suspicious_indicators.append(finding)

    # Sender vs claimed organization mismatch checks
    if indicators.impersonated_orgs and request.sender_email:
        sender_domain = request.sender_email.split("@")[-1].lower()
        if sender_domain in FREE_EMAIL_DOMAINS:
            score += 22
            msg = t(
                lang,
                "msg_sender_free_email",
                orgs=", ".join(indicators.impersonated_orgs),
                domain=sender_domain,
            )
            warning_signs.append(msg)
            suspicious_indicators.append(msg)

    if indicators.impersonated_orgs and indicators.urls:
        org_tokens = {
            tok.lower()
            for org in indicators.impersonated_orgs
            for tok in re.split(r"[\s/]+", org)
            if len(tok) >= 3
        }
        for domain in indicators.domains:
            if not any(tok in domain for tok in org_tokens):
                score += 12
                msg = t(
                    lang,
                    "msg_org_domain_mismatch",
                    orgs=", ".join(indicators.impersonated_orgs),
                    domain=domain,
                )
                suspicious_indicators.append(msg)
                break

    if indicators.payment_ids and (
        "refund" in lowered
        or "prize" in lowered
        or "kyc" in lowered
        or "verify" in lowered
        or "रिफंड" in text
        or "इनाम" in text
        or "परतावा" in text
    ):
        score += 15
        suspicious_indicators.append(
            t(lang, "msg_upi_with_lure", handles=", ".join(indicators.payment_ids[:3]))
        )

    # Optional external URL reputation check (capped at 2 URLs)
    vt_client = VirusTotalClient(settings)
    scanner_findings = ScannerFindings(
        provider="virustotal" if vt_client.is_configured else "simulated",
        status="completed" if not indicators.urls else "unavailable",
        queried_externally=False,
        note=t(lang, "scanner_note_no_urls") if not indicators.urls else t(lang, "scanner_note_unavailable"),
    )
    confirmed_malicious = False

    if indicators.urls:
        if vt_client.is_configured:
            agg_malicious = 0
            agg_suspicious = 0
            agg_harmless = 0
            agg_undetected = 0
            agg_total = 0
            agg_detections: List[str] = []
            queried_any = False
            last_status = "not_found"

            for target_url in indicators.urls[:2]:
                vt_res = await vt_client.check_url(target_url)
                f = vt_res.findings
                if f.queried_externally:
                    queried_any = True
                if f.status == "completed":
                    last_status = "completed"
                agg_malicious += f.malicious_count
                agg_suspicious += f.suspicious_count
                agg_harmless += f.harmless_count
                agg_undetected += f.undetected_count
                agg_total = max(agg_total, f.total_engines)
                agg_detections.extend(f.detections)

            if agg_malicious > 0 or agg_suspicious > 0:
                confirmed_malicious = agg_malicious > 0
                score += min(45, agg_malicious * 10 + agg_suspicious * 5)
                confirmed_indicators.append(
                    t(
                        lang,
                        "msg_vt_url_hit",
                        malicious=agg_malicious,
                        suspicious=agg_suspicious,
                    )
                )
            scanner_findings = ScannerFindings(
                provider="virustotal",
                status=last_status if queried_any else "unavailable",
                queried_externally=queried_any,
                malicious_count=agg_malicious,
                suspicious_count=agg_suspicious,
                harmless_count=agg_harmless,
                undetected_count=agg_undetected,
                total_engines=agg_total,
                detections=agg_detections[:15],
                static_findings=url_findings,
                note=(
                    t(lang, "scanner_note_url_detected")
                    if (agg_malicious + agg_suspicious) > 0
                    else t(lang, "scanner_note_url_zero")
                ),
            )
        else:
            scanner_findings = ScannerFindings(
                provider="simulated",
                status="unavailable",
                queried_externally=False,
                static_findings=url_findings,
                note=t(lang, "scanner_note_unavailable"),
            )

    risk_category, final_score, confidence = classify_risk(
        score,
        confirmed_malicious=confirmed_malicious,
    )

    # AI Interpretation (never sends raw secrets; falls back cleanly on error/missing key)
    gemini_client = GeminiClient(settings)
    ai_interpretation: Optional[AIInterpretation] = None
    if gemini_client.is_configured:
        ai_context = {
            "source_platform": request.source_platform or "unknown",
            "detected_tactics": detected_tactics,
            "warning_signs": warning_signs,
            "impersonated_orgs": indicators.impersonated_orgs,
            "url_domains": indicators.domains,
            "url_heuristic_findings": url_findings,
            "scanner_malicious_count": scanner_findings.malicious_count,
            "risk_score_preliminary": final_score,
            "context_note": (request.context or "")[:300],
        }
        ai_interpretation = await gemini_client.interpret_security_signals(
            "message", ai_context, language=lang
        )

    if ai_interpretation is None:
        ai_interpretation = _build_fallback_ai(
            detected_tactics,
            warning_signs,
            risk_category.value,
            is_fallback=gemini_client.is_configured,
            language=lang,
        )

    risk_label = localize_risk_label(risk_category.value, lang)
    detail = (
        " ".join(warning_signs[:3])
        if warning_signs
        else t(lang, "msg_explanation_clean_detail")
    )
    explanation = t(
        lang,
        "msg_explanation",
        risk_label=risk_label,
        score=final_score,
        detail=detail,
    )

    base_actions = [
        t(lang, "msg_action_no_click"),
        t(lang, "msg_action_verify_official"),
    ]
    deduped_recs = list(dict.fromkeys(recommendations + base_actions))[:6]

    incident_id: Optional[str] = None
    created_at = None
    if request.save_to_history:
        platform_label = request.source_platform or "Message"
        title = (
            f"{platform_label}: {', '.join(indicators.impersonated_orgs[:2])}"
            if indicators.impersonated_orgs
            else f"{platform_label} Security Check"
        )
        preview = text[:160] + ("..." if len(text) > 160 else "")
        incident = create_incident(
            db,
            analysis_type="message",
            risk_category=risk_category,
            risk_score=final_score,
            confidence=confidence,
            title=title,
            source_platform=request.source_platform,
            sender_phone=request.sender_phone,
            sender_email=request.sender_email,
            sender_name=request.sender_name,
            content_preview=preview,
            warning_signs=warning_signs,
            suspicious_indicators=suspicious_indicators,
            confirmed_indicators=confirmed_indicators,
            extracted_indicators=indicators,
            explanation=explanation,
            scanner_findings=scanner_findings,
            ai_interpretation=ai_interpretation,
            recommended_actions=deduped_recs,
            metadata={"detected_tactics": detected_tactics},
        )
        incident_id = incident.id
        created_at = incident.created_at

    if created_at is None:
        from datetime import datetime, timezone

        created_at = datetime.now(timezone.utc)

    return MessageAnalyzeResponse(
        incident_id=incident_id,
        risk_category=risk_category,
        risk_score=final_score,
        confidence=confidence,
        warning_signs=warning_signs,
        suspicious_indicators=suspicious_indicators,
        confirmed_indicators=confirmed_indicators,
        extracted_indicators=indicators,
        explanation=explanation,
        scanner_findings=scanner_findings,
        ai_interpretation=ai_interpretation,
        recommended_actions=deduped_recs,
        created_at=created_at,
    )
