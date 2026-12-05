"""Message fraud and social-engineering analyzer."""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.config import Settings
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
    warning: str
    recommendation: str


SCAM_RULES: Tuple[ScamRule, ...] = (
    ScamRule(
        tactic="otp_credential_theft",
        weight=35,
        patterns=(
            r"\b(?:share|send|verify|enter|confirm|forward)\b.{0,30}\b(?:otp|one[- ]time password|pin|cvv|mpin|upi pin|password|passcode|netbanking)\b",
            r"\b(?:otp|cvv|mpin|atm pin)\b.{0,25}\b(?:required|needed|mandatory|expire|verify)\b",
        ),
        warning="Requests sensitive authentication credentials (OTP, PIN, CVV, or password).",
        recommendation="Never share an OTP, PIN, CVV, or password with anyone—legitimate banks and support teams never ask for them.",
    ),
    ScamRule(
        tactic="fake_kyc_or_account_block",
        weight=30,
        patterns=(
            r"\b(?:kyc|pan card|aadhaar|aadhar|sim)\b.{0,30}\b(?:update|pending|expired|suspended|blocked|deactivated|freeze|verify)\b",
            r"\b(?:account|card|upi|wallet|electricity|power)\b.{0,25}\b(?:blocked|suspended|disconnected|terminated|frozen)\b",
        ),
        warning="Uses fake KYC expiration or account/service disconnection claims.",
        recommendation="Verify account or KYC status exclusively inside the official app or by calling the number on the back of your card.",
    ),
    ScamRule(
        tactic="digital_arrest_authority_impersonation",
        weight=40,
        patterns=(
            r"\b(?:digital arrest|money laundering|narcotics|illegal parcel|drugs found|customs seized|arrest warrant|non[- ]bailable)\b",
            r"\b(?:cbi|enforcement directorate|cyber crime|crime branch|trai|supreme court|police)\b.{0,35}\b(?:case|fir|legal action|warrant|video call|skype|whatsapp call|clearance)\b",
        ),
        warning="Exhibits 'digital arrest' or law-enforcement impersonation intimidation tactics.",
        recommendation="Law enforcement does not conduct 'digital arrests' or demand clearance payments over phone or video calls. Disconnect immediately.",
    ),
    ScamRule(
        tactic="remote_access_support_scam",
        weight=35,
        patterns=(
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen share|remote support)\b",
            r"\b(?:customer care|helpline|support agent|refund team)\b.{0,35}\b(?:install|download|apk|code|id)\b",
        ),
        warning="Directs victim to install remote-access software or unverified support tools.",
        recommendation="Never install screen-sharing or remote-access apps at the request of an unsolicited caller or support message.",
    ),
    ScamRule(
        tactic="payment_manipulation",
        weight=30,
        patterns=(
            r"\b(?:scan|approve|accept)\b.{0,25}\b(?:qr|collect request|payment request)\b.{0,25}\b(?:receive|claim|refund|cashback|prize)\b",
            r"\b(?:enter upi pin|pay rs|transfer|deposit|processing fee|security deposit|registration fee)\b.{0,25}\b(?:claim|unlock|release|refund|prize|lottery|winning)\b",
        ),
        warning="Contains payment manipulation tricks (such as approving a collect/QR request to 'receive' money or paying an advance fee).",
        recommendation="You never need to enter a UPI PIN or pay a fee to receive a refund, prize, or transfer.",
    ),
    ScamRule(
        tactic="fake_job_task_scam",
        weight=28,
        patterns=(
            r"\b(?:part[- ]time job|work from home|telegram task|like and subscribe|review task|daily income|earn rs|per day)\b",
            r"\b(?:prepaid task|recharge task|merchant task|guaranteed salary)\b",
        ),
        warning="Matches fake job or prepaid online task-scam recruitment patterns.",
        recommendation="Be wary of unsolicited work-from-home offers paying for simple likes, reviews, or requiring upfront deposits.",
    ),
    ScamRule(
        tactic="investment_crypto_fraud",
        weight=28,
        patterns=(
            r"\b(?:guaranteed return|100% profit|double your money|vip trading|crypto signal|insider tip|risk[- ]free return)\b",
            r"\b(?:forex|usdt|bitcoin|stock group|ipo allotment)\b.{0,30}\b(?:profit|guaranteed|join|whatsapp|telegram)\b",
        ),
        warning="Promises unrealistic or guaranteed investment/crypto returns.",
        recommendation="Avoid unsolicited investment groups promising guaranteed high returns.",
    ),
    ScamRule(
        tactic="urgency_threats_secrecy",
        weight=18,
        patterns=(
            r"\b(?:within \d+ (?:hour|hours|min|mins|minutes)|urgent|immediately|today only|last warning|final notice)\b",
            r"\b(?:do not tell anyone|keep confidential|stay on the call|do not disconnect|secret investigation)\b",
        ),
        warning="Applies high-pressure urgency, threats, or secrecy instructions to prevent verification.",
        recommendation="Pause and verify independently with a trusted contact or official channel before taking any action.",
    ),
)

_ACTION_BASE = [
    "Do not click links, call back numbers in the message, or download attached files.",
    "Verify any claim directly through the organization's official website or app.",
]


def _build_fallback_ai(
    tactics: List[str],
    warning_signs: List[str],
    risk_category_label: str,
    is_fallback: bool,
) -> AIInterpretation:
    if not warning_signs:
        return AIInterpretation(
            mode="fallback_heuristic" if is_fallback else "simulated",
            is_fallback=is_fallback,
            summary="No strong social-engineering patterns were detected by heuristic analysis, though caution is always advised with unsolicited messages.",
            detected_tactics=[],
            reasoning="Automated rule checks did not match known scam scripts or suspicious link structures.",
            disclaimer="Advisory assessment only; absence of flagged patterns does not guarantee legitimacy.",
        )

    tactic_label = ", ".join(tactics) if tactics else "suspicious indicators"
    return AIInterpretation(
        mode="fallback_heuristic" if is_fallback else "simulated",
        is_fallback=is_fallback,
        summary=f"Message exhibits {risk_category_label.lower()} social-engineering signals involving {tactic_label}.",
        detected_tactics=tactics,
        reasoning=" ".join(warning_signs[:3]),
        disclaimer="Heuristic fallback assessment; verify independently through official channels.",
    )


async def analyze_message(
    request: MessageAnalyzeRequest,
    settings: Settings,
    db: Session,
) -> MessageAnalyzeResponse:
    """Analyze a text message for fraud, impersonation, and malicious URLs."""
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
            warning_signs.append(rule.warning)
            suspicious_indicators.append(f"Pattern matched: {rule.tactic.replace('_', ' ')}")
            recommendations.append(rule.recommendation)

    # URL heuristic inspection
    url_score, url_findings = inspect_url_heuristics(indicators.urls)
    score += url_score
    for finding in url_findings:
        warning_signs.append(finding)
        suspicious_indicators.append(finding)

    # Sender vs claimed organization mismatch checks
    if indicators.impersonated_orgs and request.sender_email:
        sender_domain = request.sender_email.split("@")[-1].lower()
        if sender_domain in FREE_EMAIL_DOMAINS:
            score += 22
            msg = f"Sender claims {', '.join(indicators.impersonated_orgs)} affiliation but uses a free email provider ({sender_domain})."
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
                msg = f"Message references {', '.join(indicators.impersonated_orgs)} while linking to unrelated domain '{domain}'."
                suspicious_indicators.append(msg)
                break

    if indicators.payment_ids and ("refund" in lowered or "prize" in lowered or "kyc" in lowered or "verify" in lowered):
        score += 15
        suspicious_indicators.append(
            f"Contains payment handle(s) ({', '.join(indicators.payment_ids[:3])}) alongside verification/refund wording."
        )

    # Optional external URL reputation check (capped at 2 URLs)
    vt_client = VirusTotalClient(settings)
    scanner_findings = ScannerFindings(
        provider="virustotal" if vt_client.is_configured else "simulated",
        status="completed" if not indicators.urls else "unavailable",
        queried_externally=False,
        note="No external URLs present to query." if not indicators.urls else "External URL reputation not queried.",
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
                    f"External threat intelligence flagged linked URL ({agg_malicious} malicious, {agg_suspicious} suspicious engine verdicts)."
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
                    "External URL intelligence reported malicious detections."
                    if (agg_malicious + agg_suspicious) > 0
                    else "Zero external URL detections do not guarantee a link is safe."
                ),
            )
        else:
            scanner_findings = ScannerFindings(
                provider="simulated",
                status="unavailable",
                queried_externally=False,
                static_findings=url_findings,
                note="External threat intelligence API key not configured; local URL heuristics applied.",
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
            "message", ai_context
        )

    if ai_interpretation is None:
        ai_interpretation = _build_fallback_ai(
            detected_tactics,
            warning_signs,
            risk_category.value,
            is_fallback=gemini_client.is_configured,
        )

    explanation = (
        f"Risk assessed as {risk_category.value} ({final_score}/100). "
        + (
            " ".join(warning_signs[:3])
            if warning_signs
            else "No strong scam indicators were matched locally; still verify unfamiliar senders independently."
        )
    )

    deduped_recs = list(dict.fromkeys(recommendations + _ACTION_BASE))[:6]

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
