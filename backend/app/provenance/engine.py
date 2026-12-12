from dataclasses import dataclass, field
from typing import Any

PROVENANCE_CATEGORIES = (
    "collector_generated",
    "system_generated",
    "application_generated",
    "externally_controlled",
    "derived",
    "unknown",
)

# Fields that remain externally controlled EVEN when syntactically structured (e.g. JSON)
EXTERNALLY_CONTROLLED_FIELDS = {
    "user_agent",
    "http_user_agent",
    "url",
    "uri",
    "path",
    "query",
    "query_params",
    "referer",
    "http_referer",
    "headers",
    "http_headers",
    "username",
    "user",
    "payload",
    "raw_payload",
    "request_body",
    "comment",
    "input",
    "error_message",
    "event_message",
    "message",
    "msg",
}

COLLECTOR_GENERATED_FIELDS = {
    "timestamp",
    "time",
    "@timestamp",
    "datetime",
    "source_id",
    "collector_id",
    "sensor_id",
    "dataset_id",
    "integrity_hash",
}

SYSTEM_GENERATED_FIELDS = {
    "source_ip",
    "src_ip",
    "destination_ip",
    "dst_ip",
    "source_port",
    "src_port",
    "destination_port",
    "dst_port",
    "protocol",
    "proto",
    "bytes_sent",
    "bytes_received",
    "total_fwd_packets",
    "total_backward_packets",
    "flow_duration",
    "pid",
    "host",
    "process",
}

APPLICATION_GENERATED_FIELDS = {
    "status",
    "status_code",
    "method",
    "http_version",
    "event_type",
    "eventid",
    "severity",
    "level",
    "action",
    "label",
}

DERIVED_FIELDS = {
    "drain_cluster_id",
    "drain_template",
    "anomaly_score",
    "risk_level",
}


@dataclass
class FieldProvenanceDecision:
    field_name: str
    provenance_category: str
    source_attribution: str
    trust_level: str  # trusted_structured | semi_trusted | untrusted | redacted
    channel_assignment: str  # channel_a | channel_b | redacted
    validation_status: str
    confidence: float
    transformation_history: list[dict[str, Any]] = field(default_factory=list)


DEFAULT_POLICY_RULES: dict[str, Any] = {
    "redact_fields": ["password", "secret", "token", "authorization", "cookie", "api_key"],
    "channel_a_categories": ["collector_generated", "system_generated", "application_generated", "derived"],
    "channel_b_categories": ["externally_controlled", "unknown"],
    "allow_raw_channel_b_in_llm": False,
}


def classify_field_provenance(
    field_name: str,
    value: Any,
    parser_name: str = "generic",
    policy_rules: dict[str, Any] | None = None,
) -> FieldProvenanceDecision:
    rules = policy_rules or DEFAULT_POLICY_RULES
    norm_name = field_name.strip().lower().replace(" ", "_")

    # Redaction check first
    if any(r in norm_name for r in rules.get("redact_fields", [])):
        return FieldProvenanceDecision(
            field_name=field_name,
            provenance_category="externally_controlled",
            source_attribution=f"parser:{parser_name}:sensitive",
            trust_level="redacted",
            channel_assignment="redacted",
            validation_status="redacted_by_policy",
            confidence=1.0,
            transformation_history=[{"step": "policy_redaction", "reason": "sensitive_field_match"}],
        )

    if norm_name in EXTERNALLY_CONTROLLED_FIELDS:
        category = "externally_controlled"
        attribution = f"external_input:{parser_name}"
        trust = "untrusted"
        channel = "channel_b"
        conf = 0.98
    elif norm_name in COLLECTOR_GENERATED_FIELDS:
        category = "collector_generated"
        attribution = f"collector:{parser_name}"
        trust = "semi_trusted"  # Collector metadata can still be skewed upstream
        channel = "channel_a"
        conf = 0.92
    elif norm_name in SYSTEM_GENERATED_FIELDS:
        category = "system_generated"
        attribution = f"network_or_os:{parser_name}"
        trust = "trusted_structured"
        channel = "channel_a"
        conf = 0.95
    elif norm_name in APPLICATION_GENERATED_FIELDS:
        category = "application_generated"
        attribution = f"application:{parser_name}"
        trust = "semi_trusted"
        channel = "channel_a"
        conf = 0.88
    elif norm_name in DERIVED_FIELDS:
        category = "derived"
        attribution = "sentinelx:pipeline"
        trust = "semi_trusted"
        channel = "channel_a"
        conf = 0.90
    else:
        # Unknown fields default conservatively to Channel B (untrusted)
        category = "unknown"
        attribution = f"unclassified:{parser_name}"
        trust = "untrusted"
        channel = "channel_b"
        conf = 0.60

    val_status = "validated" if value is not None and str(value) != "" else "empty"
    return FieldProvenanceDecision(
        field_name=field_name,
        provenance_category=category,
        source_attribution=attribution,
        trust_level=trust,
        channel_assignment=channel,
        validation_status=val_status,
        confidence=conf,
        transformation_history=[
            {"step": "ingest_normalize", "parser": parser_name},
            {"step": "provenance_classify", "category": category, "channel": channel},
        ],
    )
