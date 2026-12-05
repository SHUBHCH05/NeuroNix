"""Deterministic extraction of IOCs (phones, URLs, domains, emails, payment IDs, hashes)."""

import re
from typing import Iterable, List, Set, Tuple
from urllib.parse import urlparse

from app.i18n import t
from app.schemas.common import ExtractedIndicators

URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b",
)
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)?\d{3,5}[\s.-]?\d{4,5}(?!\w)"
)
UPI_RE = re.compile(
    r"\b[a-zA-Z0-9._-]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank|axisbank|kotak|pingpay)\b",
    re.IGNORECASE,
)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")

KNOWN_ORGS = {
    "RBI": ["rbi", "reserve bank", "रिजर्व बैंक", "आरबीआई", "रिझर्व्ह बँक"],
    "SBI": ["sbi", "state bank of india", "yono", "एसबीआई", "भारतीय स्टेट बैंक", "स्टेट बँक"],
    "HDFC Bank": ["hdfc", "एचडीएफसी"],
    "ICICI Bank": ["icici", "आईसीआईसीआई"],
    "Axis Bank": ["axis bank", "एक्सिस बैंक"],
    "Kotak Bank": ["kotak", "कोटक"],
    "Paytm": ["paytm", "पेटीएम"],
    "PhonePe": ["phonepe", "फोनपे"],
    "Google Pay": ["google pay", "gpay", "गूगल पे", "गुगल पे"],
    "Police / Cyber Cell": ["cyber cell", "cyber police", "police department", "crime branch", "पुलिस", "पोलीस", "साइबर सेल", "सायबर सेल", "क्राइम ब्रांच"],
    "CBI": ["cbi", "central bureau of investigation", "सीबीआई"],
    "Enforcement Directorate": ["enforcement directorate", "ed notice", "प्रवर्तन निदेशालय"],
    "Income Tax Department": ["income tax", "incometax", "tax refund", "आयकर"],
    "TRAI": ["trai", "telecom regulatory", "ट्राई"],
    "Customs / Courier": ["customs", "fedex", "dhl", "bluedart", "india post", "कस्टम", "पार्सल"],
    "UIDAI / Aadhaar": ["uidai", "aadhaar", "aadhar", "आधार"],
    "EPFO": ["epfo", "provident fund", "पीएफ"],
    "Amazon": ["amazon", "अमेज़न", "अ‍ॅमेझॉन"],
    "Microsoft": ["microsoft", "windows defender"],
    "WhatsApp": ["whatsapp", "व्हाट्सएप", "व्हॉट्सअ‍ॅप"],
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".loan",
    ".buzz",
    ".work",
    ".vip",
    ".icu",
    ".cfd",
    ".sbs",
}

FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "yandex.com",
    "mail.com",
}


def _dedupe_preserve(items: Iterable[str], limit: int = 30) -> List[str]:
    seen: Set[str] = set()
    result: List[str] = []
    for item in items:
        cleaned = item.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
        if len(result) >= limit:
            break
    return result


def extract_domain(url: str) -> str:
    candidate = url if "://" in url else f"http://{url}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().strip(".")
        return host
    except ValueError:
        return ""


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"[^\d+]", "", raw)
    digit_count = len(digits.lstrip("+"))
    if 10 <= digit_count <= 15:
        return digits
    return ""


def extract_indicators(
    text: str,
    explicit_urls: Iterable[str] = (),
    sender_phone: str | None = None,
    sender_email: str | None = None,
) -> ExtractedIndicators:
    """Extract phones, URLs, domains, emails, payment IDs, hashes, and impersonated orgs."""
    urls_raw = URL_RE.findall(text or "")
    all_urls = _dedupe_preserve([u.rstrip(".,;:!?") for u in list(urls_raw) + list(explicit_urls)])

    emails_raw = EMAIL_RE.findall(text or "")
    if sender_email:
        emails_raw.append(sender_email.strip().lower())
    upi_matches = UPI_RE.findall(text or "")
    upi_set = {u.lower() for u in upi_matches}

    emails = _dedupe_preserve(
        [e.lower() for e in emails_raw if e.lower() not in upi_set]
    )

    domains: List[str] = []
    for url in all_urls:
        host = extract_domain(url)
        if host:
            domains.append(host)
    for email in emails:
        if "@" in email:
            domains.append(email.split("@", 1)[1].lower())
    domains = _dedupe_preserve(domains)

    phones: List[str] = []
    if sender_phone:
        norm = normalize_phone(sender_phone)
        if norm:
            phones.append(norm)
    for match in PHONE_RE.findall(text or ""):
        norm = normalize_phone(match)
        # Avoid flagging plain 10+ digit timestamps or reference IDs without formatting if overly repetitive
        if norm and not norm.startswith("00000"):
            phones.append(norm)
    phones = _dedupe_preserve(phones)

    hashes = _dedupe_preserve(
        [h.lower() for h in SHA256_RE.findall(text or "") + MD5_RE.findall(text or "")]
    )

    lowered = (text or "").lower()
    impersonated: List[str] = []
    for org_label, keywords in KNOWN_ORGS.items():
        if any(kw in lowered for kw in keywords):
            impersonated.append(org_label)

    return ExtractedIndicators(
        phone_numbers=phones,
        urls=all_urls,
        domains=domains,
        emails=emails,
        payment_ids=_dedupe_preserve(upi_matches),
        hashes=hashes,
        impersonated_orgs=_dedupe_preserve(impersonated),
    )


def inspect_url_heuristics(urls: List[str], language: str = "en") -> Tuple[int, List[str]]:
    """Inspect URLs for phishing/obfuscation traits and return (score_delta, findings)."""
    score = 0
    findings: List[str] = []
    ip_re = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

    for url in urls[:15]:
        host = extract_domain(url)
        if not host:
            continue
        if host in URL_SHORTENERS:
            score += 18
            findings.append(t(language, "url_shortener", host=host))
        if ip_re.match(host):
            score += 25
            findings.append(t(language, "url_ip_literal", host=host))
        if "xn--" in host:
            score += 22
            findings.append(t(language, "url_punycode", host=host))
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            score += 15
            findings.append(t(language, "url_risky_tld", host=host))
        if "@" in url.split("://", 1)[-1].split("/", 1)[0]:
            score += 25
            findings.append(t(language, "url_at_syntax", host=host))
        if url.lower().startswith("http://") and any(
            kw in url.lower() for kw in ("kyc", "login", "verify", "bank", "pay", "update", "apk")
        ):
            score += 14
            findings.append(t(language, "url_http_sensitive", host=host))
        if host.count("-") >= 3 or len(host) > 45:
            score += 10
            findings.append(t(language, "url_long_hyphen", host=host))

    return min(score, 45), _dedupe_preserve(findings, limit=10)
