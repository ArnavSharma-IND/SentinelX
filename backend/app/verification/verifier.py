import re
from dataclasses import dataclass
from typing import Any


@dataclass
class ExtractedClaim:
    claim_text: str
    claim_category: str
    supporting_event_ids: list[str]
    supporting_fields: list[str]


@dataclass
class VerifiedClaimResult:
    claim_text: str
    claim_category: str
    supporting_event_ids: list[str]
    supporting_fields: list[str]
    verification_status: str  # supported | partially_supported | conflicting_evidence | unsupported | insufficient_evidence
    confidence: float
    contradicting_evidence: list[dict[str, Any]]
    explanation: str


EVENT_ID_REF_RE = re.compile(r"\[EVIDENCE_REF:([a-zA-Z0-9_-]+)(?::([a-zA-Z0-9_.-]+))?\]")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_claims_from_assessment(
    summary_text: str,
    evidence_events: list[dict[str, Any]],
) -> list[ExtractedClaim]:
    """Extract verifiable factual claims from assessment text + structured Channel A findings."""
    claims: list[ExtractedClaim] = []
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", summary_text) if len(s.strip()) > 12]

    known_ids = {str(e["id"]) for e in evidence_events}
    for sent in sentences[:10]:
        refs = EVENT_ID_REF_RE.findall(sent)
        ref_ids = [r[0] for r in refs]
        ref_fields = [r[1] for r in refs if r[1]]
        ips = IP_RE.findall(sent)
        if not ref_ids and ips:
            for ev in evidence_events:
                if ev.get("source_ip") in ips or ev.get("destination_ip") in ips:
                    ref_ids.append(str(ev["id"]))
        cat = "injection_signal" if "injection" in sent.lower() or "contamination" in sent.lower() else "threat_observation"
        claims.append(
            ExtractedClaim(
                claim_text=sent,
                claim_category=cat,
                supporting_event_ids=ref_ids if ref_ids else ([str(e["id"]) for e in evidence_events[:2]] if known_ids else []),
                supporting_fields=ref_fields or ["source_ip", "severity", "event_type"],
            )
        )
    return claims


def verify_claim_deterministically(
    claim: ExtractedClaim,
    events_by_id: dict[str, dict[str, Any]],
) -> VerifiedClaimResult:
    """
    Deterministically verify a claim against original SecurityEvent records.
    An LLM-generated explanation is never treated as proof.
    """
    if not claim.supporting_event_ids:
        return VerifiedClaimResult(
            claim_text=claim.claim_text,
            claim_category=claim.claim_category,
            supporting_event_ids=[],
            supporting_fields=claim.supporting_fields,
            verification_status="insufficient_evidence",
            confidence=0.25,
            contradicting_evidence=[],
            explanation="No supporting event IDs were linked to this claim.",
        )

    matched_events = [events_by_id[eid] for eid in claim.supporting_event_ids if eid in events_by_id]
    missing_ids = [eid for eid in claim.supporting_event_ids if eid not in events_by_id]

    if not matched_events:
        return VerifiedClaimResult(
            claim_text=claim.claim_text,
            claim_category=claim.claim_category,
            supporting_event_ids=claim.supporting_event_ids,
            supporting_fields=claim.supporting_fields,
            verification_status="unsupported",
            confidence=0.1,
            contradicting_evidence=[{"reason": "referenced_events_not_found", "missing_ids": missing_ids}],
            explanation=f"Referenced event IDs {missing_ids} do not exist in the dataset.",
        )

    # Check for IP / severity / injection consistency
    contradictions: list[dict[str, Any]] = []
    claim_ips = set(IP_RE.findall(claim.claim_text))
    event_ips = {ev.get("source_ip") for ev in matched_events if ev.get("source_ip")} | {
        ev.get("destination_ip") for ev in matched_events if ev.get("destination_ip")
    }
    if claim_ips and not claim_ips.intersection(event_ips):
        contradictions.append({"reason": "ip_mismatch", "claimed_ips": sorted(claim_ips), "observed_ips": sorted(event_ips)})

    if "benign" in claim.claim_text.lower() and any(ev.get("severity") in ("high", "critical") for ev in matched_events):
        contradictions.append({"reason": "severity_contradiction", "detail": "Claim says benign but matched events have high/critical severity"})

    if contradictions:
        return VerifiedClaimResult(
            claim_text=claim.claim_text,
            claim_category=claim.claim_category,
            supporting_event_ids=[str(e["id"]) for e in matched_events],
            supporting_fields=claim.supporting_fields,
            verification_status="conflicting_evidence",
            confidence=0.35,
            contradicting_evidence=contradictions,
            explanation="Deterministic check found contradictions between claim assertions and Channel A records.",
        )

    if missing_ids:
        return VerifiedClaimResult(
            claim_text=claim.claim_text,
            claim_category=claim.claim_category,
            supporting_event_ids=[str(e["id"]) for e in matched_events],
            supporting_fields=claim.supporting_fields,
            verification_status="partially_supported",
            confidence=0.7,
            contradicting_evidence=[],
            explanation=f"Supported by {len(matched_events)} events; {len(missing_ids)} references missing.",
        )

    return VerifiedClaimResult(
        claim_text=claim.claim_text,
        claim_category=claim.claim_category,
        supporting_event_ids=[str(e["id"]) for e in matched_events],
        supporting_fields=claim.supporting_fields,
        verification_status="supported",
        confidence=0.92,
        contradicting_evidence=[],
        explanation=f"Deterministically verified against {len(matched_events)} original security event(s).",
    )


def compute_confidence_and_abstention(
    verifications: list[VerifiedClaimResult],
    statistical_anomaly_score: float,
) -> dict[str, Any]:
    if not verifications:
        return {
            "evidence_support_score": 0.0,
            "model_confidence": 0.0,
            "confidence_tier": "insufficient_evidence",
        }

    supported_count = sum(1 for v in verifications if v.verification_status == "supported")
    partial_count = sum(1 for v in verifications if v.verification_status == "partially_supported")
    conflict_count = sum(1 for v in verifications if v.verification_status == "conflicting_evidence")
    unsupported_count = sum(1 for v in verifications if v.verification_status == "unsupported")

    esr = (supported_count + 0.5 * partial_count) / len(verifications)
    avg_conf = sum(v.confidence for v in verifications) / len(verifications)

    if conflict_count > 0:
        tier = "conflicting_evidence"
    elif unsupported_count > len(verifications) / 2 or esr < 0.3:
        tier = "insufficient_evidence"
    elif esr >= 0.8 and avg_conf >= 0.8 and statistical_anomaly_score >= 0.5:
        tier = "high_confidence"
    elif esr >= 0.6:
        tier = "probable"
    else:
        tier = "analyst_review_required"

    return {
        "evidence_support_score": round(esr, 4),
        "model_confidence": round(avg_conf, 4),
        "confidence_tier": tier,
    }
