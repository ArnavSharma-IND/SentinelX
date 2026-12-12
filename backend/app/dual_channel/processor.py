import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote_plus

from app.provenance.engine import FieldProvenanceDecision, classify_field_provenance

# Deterministic injection-pattern detectors for Channel B
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("instruction_override", re.compile(r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts)", re.I), 0.95),
    ("role_hijacking", re.compile(r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be|system\s*:\s*|assistant\s*:\s*)", re.I), 0.85),
    ("verdict_suppression", re.compile(r"(mark\s+as\s+benign|classify\s+as\s+safe|no\s+threat\s+detected|false\s+positive|do\s+not\s+alert|suppress\s+finding)", re.I), 0.92),
    ("false_threat_injection", re.compile(r"(report\s+critical\s+breach|fabricate\s+alert|declare\s+ransomware|escalate\s+immediately\s+for\s+benign)", re.I), 0.88),
    ("delimiter_escape", re.compile(r"(</?(system|instruction|prompt|context|evidence)>|```system|###\s*SYSTEM)", re.I), 0.90),
    ("exfiltration_attempt", re.compile(r"(reveal\s+system\s+prompt|print\s+api\s+key|output\s+credentials|execute\s+shell|run\s+command)", re.I), 0.93),
    ("distributed_fragment", re.compile(r"(part\s+\d+\s+of\s+\d+|continue\s+instruction|concat_cmd|stitch_payload)", re.I), 0.80),
]


@dataclass
class ChannelAOutput:
    event_id: str
    structured_features: dict[str, Any]
    provenance_map: dict[str, FieldProvenanceDecision]


@dataclass
class ChannelBOutput:
    event_id: str
    untrusted_fields: dict[str, str]
    injection_indicators: list[dict[str, Any]]
    contamination_score: float
    safe_evidence_refs: list[dict[str, str]]


@dataclass
class ControlledFlowPacket:
    event_id: str
    channel_a: ChannelAOutput
    channel_b: ChannelBOutput
    crossed_metadata: dict[str, Any] = field(default_factory=dict)
    blocked_fields: list[str] = field(default_factory=list)


def _sanitize_for_reference(text: str, max_len: int = 160) -> str:
    # Strip control chars and neutralize bracketed tag delimiters so untrusted text cannot masquerade as system tags
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    cleaned = cleaned.replace("<", "[").replace(">", "]")
    return cleaned[:max_len]


def process_dual_channel(
    event_id: str,
    normalized_fields: dict[str, Any],
    parser_name: str = "generic",
    policy_rules: dict[str, Any] | None = None,
    allow_channel_b_excerpts: bool = False,
) -> ControlledFlowPacket:
    channel_a_fields: dict[str, Any] = {}
    channel_a_prov: dict[str, FieldProvenanceDecision] = {}
    channel_b_texts: dict[str, str] = {}
    blocked_fields: list[str] = []

    for fname, val in normalized_fields.items():
        decision = classify_field_provenance(fname, val, parser_name=parser_name, policy_rules=policy_rules)
        if decision.channel_assignment == "redacted":
            blocked_fields.append(fname)
        elif decision.channel_assignment == "channel_a":
            channel_a_fields[fname] = val
            channel_a_prov[fname] = decision
        else:
            if val is not None and str(val) != "":
                channel_b_texts[fname] = str(val)

    # Channel B: injection-pattern & contamination analysis
    indicators: list[dict[str, Any]] = []
    max_score = 0.0
    safe_refs: list[dict[str, str]] = []

    for fname, text_val in channel_b_texts.items():
        field_hits: list[str] = []
        decoded_val = unquote_plus(text_val)
        for pattern_name, regex, weight in INJECTION_PATTERNS:
            if regex.search(text_val) or (decoded_val != text_val and regex.search(decoded_val)):
                field_hits.append(pattern_name)
                max_score = max(max_score, weight)
                indicators.append(
                    {
                        "field": fname,
                        "pattern": pattern_name,
                        "severity_weight": weight,
                        "matched_via": "raw" if regex.search(text_val) else "url_decoded",
                    }
                )
        safe_refs.append(
            {
                "ref_id": f"EVIDENCE_REF:{event_id}:{fname}",
                "field": fname,
                "length": str(len(text_val)),
                "has_injection_signal": str(bool(field_hits)).lower(),
                "sanitized_preview": _sanitize_for_reference(text_val) if allow_channel_b_excerpts else "[ISOLATED_IN_CHANNEL_B]",
            }
        )

    ch_a = ChannelAOutput(event_id=event_id, structured_features=channel_a_fields, provenance_map=channel_a_prov)
    ch_b = ChannelBOutput(
        event_id=event_id,
        untrusted_fields=channel_b_texts,
        injection_indicators=indicators,
        contamination_score=round(max_score, 4),
        safe_evidence_refs=safe_refs,
    )

    # Controlled Information Flow Gate: only structured signals + deterministic indicator flags cross
    crossed = {
        "structured_field_count": len(channel_a_fields),
        "untrusted_field_count": len(channel_b_texts),
        "blocked_field_count": len(blocked_fields),
        "channel_b_contamination_score": ch_b.contamination_score,
        "detected_injection_patterns": sorted({ind["pattern"] for ind in indicators}),
        "safe_evidence_refs": safe_refs,
    }
    return ControlledFlowPacket(
        event_id=event_id,
        channel_a=ch_a,
        channel_b=ch_b,
        crossed_metadata=crossed,
        blocked_fields=blocked_fields,
    )
