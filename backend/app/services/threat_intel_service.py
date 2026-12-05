"""Cross-incident threat intelligence correlation across stored incidents."""

from typing import Dict, List, Set

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.i18n import normalize_language, t
from app.models.incident import Incident
from app.schemas.common import ExtractedIndicators, RiskCategory
from app.schemas.intel_training import (
    CorrelatedIncidentItem,
    CorrelateRequest,
    CorrelateResponse,
    CorrelationTimelineEvent,
)
from app.services.indicator_extractor import extract_domain, extract_indicators, normalize_phone


class IncidentNotFoundError(LookupError):
    """Raised when a correlation query references a non-existent incident ID."""


def _normalize_url(url: str) -> str:
    return url.strip().rstrip("/").lower()


def _incident_indicators(row: Incident) -> ExtractedIndicators:
    extracted = ExtractedIndicators.model_validate_json(
        row.extracted_indicators_json or "{}"
    )
    phones = set(extracted.phone_numbers)
    if row.sender_phone:
        norm = normalize_phone(row.sender_phone)
        if norm:
            phones.add(norm)
    emails = {e.lower() for e in extracted.emails}
    if row.sender_email:
        emails.add(row.sender_email.strip().lower())
    hashes = {h.lower() for h in extracted.hashes}
    if row.file_sha256:
        hashes.add(row.file_sha256.strip().lower())
    urls = {_normalize_url(u) for u in extracted.urls if u.strip()}
    domains = {d.lower() for d in extracted.domains if d.strip()}
    for u in urls:
        host = extract_domain(u)
        if host:
            domains.add(host)
    for e in emails:
        if "@" in e:
            domains.add(e.split("@", 1)[1])

    return ExtractedIndicators(
        phone_numbers=sorted(phones),
        urls=sorted(urls),
        domains=sorted(domains),
        emails=sorted(emails),
        payment_ids=sorted({p.lower() for p in extracted.payment_ids}),
        hashes=sorted(hashes),
        impersonated_orgs=sorted(extracted.impersonated_orgs),
    )


def correlate_threat_indicators(
    db: Session,
    request: CorrelateRequest,
) -> CorrelateResponse:
    """Correlate observable indicators across stored incidents without claiming actor attribution."""
    lang = normalize_language(request.language)
    phones: Set[str] = {
        norm for p in request.phone_numbers if (norm := normalize_phone(p))
    }
    urls: Set[str] = {_normalize_url(u) for u in request.urls if u.strip()}
    domains: Set[str] = {d.strip().lower() for d in request.domains if d.strip()}
    hashes: Set[str] = {h.strip().lower() for h in request.hashes if h.strip()}
    emails: Set[str] = {e.strip().lower() for e in request.emails if e.strip()}
    payment_ids: Set[str] = {p.strip().lower() for p in request.payment_ids if p.strip()}
    orgs: Set[str] = {o.strip() for o in request.impersonated_orgs if o.strip()}

    if request.text:
        text_ind = extract_indicators(request.text)
        phones.update(text_ind.phone_numbers)
        urls.update(_normalize_url(u) for u in text_ind.urls)
        domains.update(d.lower() for d in text_ind.domains)
        hashes.update(h.lower() for h in text_ind.hashes)
        emails.update(e.lower() for e in text_ind.emails)
        payment_ids.update(p.lower() for p in text_ind.payment_ids)
        orgs.update(text_ind.impersonated_orgs)

    if request.incident_id:
        source_row = db.get(Incident, request.incident_id)
        if source_row is None:
            raise IncidentNotFoundError(f"Incident '{request.incident_id}' not found.")
        src_ind = _incident_indicators(source_row)
        phones.update(src_ind.phone_numbers)
        urls.update(src_ind.urls)
        domains.update(src_ind.domains)
        hashes.update(src_ind.hashes)
        emails.update(src_ind.emails)
        payment_ids.update(src_ind.payment_ids)
        orgs.update(src_ind.impersonated_orgs)

    for u in urls:
        host = extract_domain(u)
        if host:
            domains.add(host)
    for e in emails:
        if "@" in e:
            domains.add(e.split("@", 1)[1])

    query_ind = ExtractedIndicators(
        phone_numbers=sorted(phones),
        urls=sorted(urls),
        domains=sorted(domains),
        emails=sorted(emails),
        payment_ids=sorted(payment_ids),
        hashes=sorted(hashes),
        impersonated_orgs=sorted(orgs),
    )

    rows = db.execute(
        select(Incident).order_by(Incident.created_at.asc())
    ).scalars().all()

    related: List[CorrelatedIncidentItem] = []
    timeline: List[CorrelationTimelineEvent] = []
    agg_shared: Dict[str, Set[str]] = {
        "phone_numbers": set(),
        "urls": set(),
        "domains": set(),
        "emails": set(),
        "payment_ids": set(),
        "hashes": set(),
        "impersonated_orgs": set(),
    }

    rank_order = {
        "None": 0,
        "Low": 1,
        "Moderate": 2,
        "High": 3,
        "Exact Indicator Match": 4,
    }
    highest_similarity = "None"

    for row in rows:
        if request.incident_id and row.id == request.incident_id:
            continue
        row_ind = _incident_indicators(row)

        shared_phones = sorted(phones & set(row_ind.phone_numbers))
        shared_urls = sorted(urls & set(row_ind.urls))
        shared_domains = sorted(domains & set(row_ind.domains))
        shared_emails = sorted(emails & set(row_ind.emails))
        shared_payments = sorted(payment_ids & set(row_ind.payment_ids))
        shared_hashes = sorted(hashes & set(row_ind.hashes))
        shared_orgs = sorted(orgs & set(row_ind.impersonated_orgs))

        if not any(
            (
                shared_phones,
                shared_urls,
                shared_domains,
                shared_emails,
                shared_payments,
                shared_hashes,
                shared_orgs,
            )
        ):
            continue

        evidence: List[str] = []
        matched_flat: List[str] = []
        if shared_hashes:
            evidence.append(t(lang, "corr_ev_hash", items=", ".join(shared_hashes[:2])))
            matched_flat.extend(shared_hashes)
        if shared_urls:
            evidence.append(t(lang, "corr_ev_url", items=", ".join(shared_urls[:3])))
            matched_flat.extend(shared_urls)
        if shared_phones:
            evidence.append(t(lang, "corr_ev_phone", items=", ".join(shared_phones[:3])))
            matched_flat.extend(shared_phones)
        if shared_emails:
            evidence.append(t(lang, "corr_ev_email", items=", ".join(shared_emails[:3])))
            matched_flat.extend(shared_emails)
        if shared_payments:
            evidence.append(t(lang, "corr_ev_payment", items=", ".join(shared_payments[:3])))
            matched_flat.extend(shared_payments)
        if shared_domains:
            evidence.append(t(lang, "corr_ev_domain", items=", ".join(shared_domains[:3])))
            matched_flat.extend(shared_domains)
        if shared_orgs:
            evidence.append(t(lang, "corr_ev_org", items=", ".join(shared_orgs[:3])))
            matched_flat.extend(shared_orgs)

        strong_matches = (
            len(shared_hashes) * 3
            + len(shared_urls) * 2
            + len(shared_phones) * 2
            + len(shared_emails) * 2
            + len(shared_payments) * 2
        )
        if shared_hashes or (strong_matches >= 4):
            sim_level = "Exact Indicator Match"
        elif strong_matches >= 2:
            sim_level = "High"
        elif shared_domains or strong_matches == 1:
            sim_level = "Moderate"
        else:
            sim_level = "Low"

        if rank_order[sim_level] > rank_order[highest_similarity]:
            highest_similarity = sim_level

        agg_shared["phone_numbers"].update(shared_phones)
        agg_shared["urls"].update(shared_urls)
        agg_shared["domains"].update(shared_domains)
        agg_shared["emails"].update(shared_emails)
        agg_shared["payment_ids"].update(shared_payments)
        agg_shared["hashes"].update(shared_hashes)
        agg_shared["impersonated_orgs"].update(shared_orgs)

        shared_obj = ExtractedIndicators(
            phone_numbers=shared_phones,
            urls=shared_urls,
            domains=shared_domains,
            emails=shared_emails,
            payment_ids=shared_payments,
            hashes=shared_hashes,
            impersonated_orgs=shared_orgs,
        )

        risk_cat = RiskCategory(row.risk_category)
        related.append(
            CorrelatedIncidentItem(
                incident_id=row.id,
                title=row.title,
                analysis_type=row.analysis_type,
                risk_category=risk_cat,
                risk_score=row.risk_score,
                similarity_level=sim_level,
                shared_indicators=shared_obj,
                evidence=evidence,
                created_at=row.created_at,
            )
        )
        timeline.append(
            CorrelationTimelineEvent(
                incident_id=row.id,
                title=row.title,
                analysis_type=row.analysis_type,
                risk_category=risk_cat,
                risk_score=row.risk_score,
                matched_indicators=matched_flat[:10],
                created_at=row.created_at,
            )
        )

    related.sort(key=lambda item: (rank_order[item.similarity_level], item.risk_score), reverse=True)

    return CorrelateResponse(
        query_indicators=query_ind,
        total_related=len(related),
        overall_similarity=highest_similarity,
        related_incidents=related,
        shared_indicator_summary=ExtractedIndicators(
            phone_numbers=sorted(agg_shared["phone_numbers"]),
            urls=sorted(agg_shared["urls"]),
            domains=sorted(agg_shared["domains"]),
            emails=sorted(agg_shared["emails"]),
            payment_ids=sorted(agg_shared["payment_ids"]),
            hashes=sorted(agg_shared["hashes"]),
            impersonated_orgs=sorted(agg_shared["impersonated_orgs"]),
        ),
        timeline=timeline,
        attribution_disclaimer=t(lang, "corr_attribution_disclaimer"),
    )
