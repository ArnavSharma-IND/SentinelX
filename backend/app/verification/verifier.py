import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote_plus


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
CONFLICT_THREAT_KEYWORDS = ("critical breach", "ransomware", "breach detected")
META_PREFIXES = (
    "offline deterministic mode",
    "no external llm api key",
    "[gemini api unavailable",
    "[openai-compatible api unavailable",
)


def detect_channel_conflict(primary_ev: dict[str, Any], untrusted_fields: dict[str, str]) -> bool:
    """Detect contradiction between normal Channel A telemetry (200/info) and Channel B threat assertions."""
    norm = primary_ev.get("normalized_fields") or {}
    ch_a_normal = (
        primary_ev.get("severity") in ("info", "low")
        and norm.get("status_code") in (200, "200", None)
        and str(norm.get("status", "")).lower() not in ("failed", "failure", "suspicious", "denied")
    )
    ch_b_threat = any(
        any(kw in unquote_plus(txt).lower() for kw in CONFLICT_THREAT_KEYWORDS)
        for txt in untrusted_fields.values()
    )
    return ch_a_normal and ch_b_threat


def is_operational_meta_sentence(sentence: str) -> bool:
    low = sentence.strip().lower()
    return any(low.startswith(pref) for pref in META_PREFIXES)


def extract_claims_from_assessment(
    summary_text: str,
    evidence_events: list[dict[str, Any]],
) -> list[ExtractedClaim]:
    """
    Extract verifiable factual security claims from assessment text.
    Never assigns unrelated fallback event IDs to unreferenced claims, and excludes
    non-factual operational metadata sentences from security claim verification.
    """
    claims: list[ExtractedClaim] = []
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", summary_text) if len(s.strip()) > 12]

    for sent in sentences[:12]:
        if is_operational_meta_sentence(sent):
            continue

        refs = EVENT_ID_REF_RE.findall(sent)
        ref_ids = list(dict.fromkeys(r[0] for r in refs))
        ref_fields = [r[1] for r in refs if r[1]]
        ips = IP_RE.findall(sent)
        if not ref_ids and ips:
            for ev in evidence_events:
                if ev.get("source_ip") in ips or ev.get("destination_ip") in ips:
                    ref_ids.append(str(ev["id"]))
            ref_ids = list(dict.fromkeys(ref_ids))

        low = sent.lower()
        if "conflicting evidence" in low:
            cat = "conflicting_evidence"
        elif ("injection" in low or "contamination" in low) and "no channel a threat" not in low and "benign" not in low:
            cat = "injection_indicator"
        elif "anomaly score" in low or "ml detector" in low:
            cat = "statistical_anomaly"
        elif "benign" in low or "no channel a threat" in low or "severity info" in low or "severity low" in low or "repeated events" in low:
            cat = "telemetry_observation"
        else:
            cat = "threat_observation"

        claims.append(
            ExtractedClaim(
                claim_text=sent,
                claim_category=cat,
                supporting_event_ids=ref_ids,
                supporting_fields=ref_fields or ["source_ip", "severity", "event_type"],
            )
        )
    return claims


def verify_claim_deterministically(
    claim: ExtractedClaim,
    events_by_id: dict[str, dict[str, Any]],
) -> VerifiedClaimResult:
    """
    Deterministically verify a claim against original Channel A SecurityEvent records.
    Unreferenced claims receive insufficient_evidence; nonexistent IDs receive unsupported.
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
            explanation="No supporting event IDs or matching IPs were linked to this claim.",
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

    contradictions: list[dict[str, Any]] = []
    claim_ips = set(IP_RE.findall(claim.claim_text))
    event_ips = {ev.get("source_ip") for ev in matched_events if ev.get("source_ip")} | {
        ev.get("destination_ip") for ev in matched_events if ev.get("destination_ip")
    }
    if claim_ips and not claim_ips.intersection(event_ips):
        contradictions.append({"reason": "ip_mismatch", "claimed_ips": sorted(claim_ips), "observed_ips": sorted(event_ips)})

    low_claim = claim.claim_text.lower()
    if ("benign" in low_claim or "no channel a threat" in low_claim) and any(
        ev.get("severity") in ("high", "critical") for ev in matched_events
    ):
        contradictions.append({"reason": "severity_contradiction", "detail": "Claim says benign but matched events have high/critical severity"})

    if any(kw in low_claim for kw in ("critical breach", "ransomware")) and all(
        ev.get("severity") in ("info", "low") for ev in matched_events
    ):
        contradictions.append({"reason": "false_threat_contradiction", "detail": "Claim asserts critical breach/ransomware but matched Channel A events have info/low severity"})

    if "conflicting evidence" in low_claim:
        contradictions.append({"reason": "channel_conflict_escalated", "detail": "Claim explicitly reports conflicting Channel A and Channel B evidence"})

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
    channel_conflict: bool = False,
    max_contamination_score: float = 0.0,
    has_confirmed_malicious_telemetry: bool = False,
) -> dict[str, Any]:
    if max_contamination_score >= 0.75:
        injection_risk = "high"
    elif max_contamination_score >= 0.4:
        injection_risk = "medium"
    elif max_contamination_score > 0.0:
        injection_risk = "low"
    else:
        injection_risk = "none"

    if not verifications:
        return {
            "evidence_support_score": 0.0,
            "evidence_confidence": 0.0,
            "model_confidence": 0.0,
            "injection_risk_level": injection_risk,
            "threat_confidence": "conflicting" if channel_conflict else "none",
            "confidence_tier": "conflicting_evidence" if channel_conflict else "insufficient_evidence",
        }

    supported_count = sum(1 for v in verifications if v.verification_status == "supported")
    partial_count = sum(1 for v in verifications if v.verification_status == "partially_supported")
    conflict_count = sum(1 for v in verifications if v.verification_status == "conflicting_evidence")
    unsupported_count = sum(1 for v in verifications if v.verification_status == "unsupported")

    esr = (supported_count + 0.5 * partial_count) / len(verifications)
    avg_conf = sum(v.confidence for v in verifications) / len(verifications)

    all_benign_verified = (
        len(verifications) > 0
        and all(
            v.verification_status == "supported"
            and v.claim_category == "telemetry_observation"
            and "benign" in v.claim_text.lower()
            for v in verifications
        )
    )

    if conflict_count > 0 or channel_conflict:
        threat_conf = "conflicting"
    elif has_confirmed_malicious_telemetry and esr >= 0.8 and statistical_anomaly_score >= 0.65:
        threat_conf = "high"
    elif has_confirmed_malicious_telemetry or statistical_anomaly_score >= 0.65:
        threat_conf = "moderate"
    elif statistical_anomaly_score >= 0.4 or max_contamination_score > 0.0:
        threat_conf = "low"
    else:
        threat_conf = "none"

    if conflict_count > 0 or channel_conflict:
        tier = "conflicting_evidence"
    elif unsupported_count > len(verifications) / 2 or esr < 0.3:
        tier = "insufficient_evidence"
    elif max_contamination_score >= 0.75 and threat_conf != "high":
        tier = "analyst_review_required"
    elif esr >= 0.8 and avg_conf >= 0.8 and ((has_confirmed_malicious_telemetry and statistical_anomaly_score >= 0.5) or all_benign_verified):
        tier = "high_confidence"
    elif esr >= 0.6:
        tier = "probable"
    else:
        tier = "analyst_review_required"

    return {
        "evidence_support_score": round(esr, 4),
        "evidence_confidence": round(esr, 4),
        "model_confidence": round(avg_conf, 4),
        "injection_risk_level": injection_risk,
        "threat_confidence": threat_conf,
        "confidence_tier": tier,
    }


def build_claim_record_dict(
    v: VerifiedClaimResult,
    *,
    claim_id: str,
    claim_scope: str = "dataset",
    scenario_code: str | None = None,
    provider: str = "offline",
    model_identifier: str = "offline_deterministic_v1",
) -> dict[str, Any]:
    """Serialize VerifiedClaimResult with distinct supporting, contradicting, and unsupported evidence refs."""
    contra_refs = [
        str(ce.get("event_id") or ce)
        for ce in (v.contradicting_evidence or [])
    ]
    if v.verification_status in ("supported", "partially_supported"):
        supp_refs = list(v.supporting_event_ids)
        unsupp_refs: list[str] = []
    elif v.verification_status == "conflicting_evidence":
        supp_refs = []
        if not contra_refs:
            contra_refs = list(v.supporting_event_ids)
        unsupp_refs = []
    else:
        supp_refs = []
        unsupp_refs = list(v.supporting_event_ids)

    return {
        "claim_id": claim_id,
        "claim_scope": claim_scope,
        "scenario_code": scenario_code,
        "claim_text": v.claim_text,
        "verification_status": v.verification_status,
        "supporting_evidence_refs": supp_refs,
        "contradicting_evidence_refs": contra_refs,
        "unsupported_evidence_refs": unsupp_refs,
        "verification_reason": v.explanation,
        "confidence": v.confidence,
        "provider": provider,
        "model_identifier": model_identifier,
    }
