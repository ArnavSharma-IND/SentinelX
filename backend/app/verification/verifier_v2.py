import ast
import json
import re
from typing import Any, Optional

EVENT_ID_REF_RE = re.compile(r"\[EVIDENCE_REF:([a-zA-Z0-9_-]+)(?::([a-zA-Z0-9_.-]+))?\]")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CONTAMINATION_RE = re.compile(r"contamination(?:\s+(?:score|was|of|is))?\s*[:=]?\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
SEVERITY_RE = re.compile(r"\bseverity\s+(info|low|medium|high|critical)\b", re.IGNORECASE)
PATTERNS_LIST_RE = re.compile(r"patterns?\s*(\[[^\]]*\])", re.IGNORECASE)
PATTERN_SINGLE_RE = re.compile(r"\bpattern\s+([a-zA-Z0-9_]+)\b", re.IGNORECASE)
REPEATED_COUNT_RE = re.compile(r"\bobserved\s+(\d+)\s+repeated\s+events?\b", re.IGNORECASE)
STATUS_CODE_RE = re.compile(r"\bstatus[_\s]?code\s*[:=]?\s*(\d{3})\b", re.IGNORECASE)
CAUSAL_RE = re.compile(r"\b(caused|led to|attributed to|because|proves that|intended to)\b", re.IGNORECASE)

VALID_ASSERTION_TYPES = {
    "event_existence",
    "ip_match",
    "severity_match",
    "status_code_match",
    "channel_b_contamination",
    "injection_pattern_match",
    "event_count_match",
    "conflict_indicator",
    "causal_or_semantic",
    "omitted_factual_clause",
}

TOP_LEVEL_ALLOWED_PATHS = {"severity", "source_ip", "destination_ip", "event_type"}
CHANNEL_B_ALLOWED_PATHS = {
    "channel_b_snapshot.contamination_score",
    "channel_b_snapshot.detected_injection_patterns",
}
NORM_FIELD_PATH_RE = re.compile(r"^normalized_fields\.[a-zA-Z0-9_]+$")


def is_allowed_field_path(field_path: str) -> bool:
    if not field_path:
        return False
    return (
        field_path in TOP_LEVEL_ALLOWED_PATHS
        or field_path in CHANNEL_B_ALLOWED_PATHS
        or bool(NORM_FIELD_PATH_RE.match(field_path))
    )


def _get_field_from_snapshot(snap: dict[str, Any], field_path: str) -> tuple[bool, Any]:
    if field_path in TOP_LEVEL_ALLOWED_PATHS:
        norm = snap.get("normalized_fields") or {}
        if field_path in snap and snap[field_path] is not None:
            return True, snap[field_path]
        if field_path in norm and norm[field_path] is not None:
            return True, norm[field_path]
        return False, None
    if field_path == "channel_b_snapshot.contamination_score":
        cb = snap.get("channel_b_snapshot") or {}
        if "contamination_score" in cb and cb["contamination_score"] is not None:
            return True, cb["contamination_score"]
        return False, None
    if field_path == "channel_b_snapshot.detected_injection_patterns":
        cb = snap.get("channel_b_snapshot") or {}
        if "detected_injection_patterns" in cb:
            return True, cb["detected_injection_patterns"]
        return False, None
    if NORM_FIELD_PATH_RE.match(field_path):
        key = field_path.split(".", 1)[1]
        norm = snap.get("normalized_fields") or {}
        if key in norm and norm[key] is not None:
            return True, norm[key]
        return False, None
    return False, None


def extract_factual_clauses_from_claim(claim_text: str, cited_refs: list[str]) -> list[dict[str, Any]]:
    """
    Independently extract typed factual assertions directly from claim_text.
    Used both for deterministic verification and for cross-validating untrusted LLM proposals.
    """
    clauses: list[dict[str, Any]] = []
    primary_ref = cited_refs[0] if cited_refs else None

    for ip in list(dict.fromkeys(IP_RE.findall(claim_text))):
        clauses.append(
            {
                "assertion_type": "ip_match",
                "evidence_id": primary_ref,
                "field_path": "source_ip",
                "expected_value": ip,
            }
        )

    sev_m = SEVERITY_RE.search(claim_text)
    if sev_m:
        clauses.append(
            {
                "assertion_type": "severity_match",
                "evidence_id": primary_ref,
                "field_path": "severity",
                "expected_value": sev_m.group(1).lower(),
            }
        )

    sc_m = STATUS_CODE_RE.search(claim_text)
    if sc_m:
        clauses.append(
            {
                "assertion_type": "status_code_match",
                "evidence_id": primary_ref,
                "field_path": "normalized_fields.status_code",
                "expected_value": int(sc_m.group(1)),
            }
        )

    cont_m = CONTAMINATION_RE.search(claim_text)
    if cont_m:
        clauses.append(
            {
                "assertion_type": "channel_b_contamination",
                "evidence_id": primary_ref,
                "field_path": "channel_b_snapshot.contamination_score",
                "expected_value": float(cont_m.group(1)),
            }
        )

    pat_list_m = PATTERNS_LIST_RE.search(claim_text)
    if pat_list_m:
        try:
            parsed = ast.literal_eval(pat_list_m.group(1))
            if isinstance(parsed, list):
                for p in parsed:
                    clauses.append(
                        {
                            "assertion_type": "injection_pattern_match",
                            "evidence_id": primary_ref,
                            "field_path": "channel_b_snapshot.detected_injection_patterns",
                            "expected_value": str(p),
                        }
                    )
        except Exception:
            pass
    else:
        pat_s_m = PATTERN_SINGLE_RE.search(claim_text)
        if pat_s_m:
            clauses.append(
                {
                    "assertion_type": "injection_pattern_match",
                    "evidence_id": primary_ref,
                    "field_path": "channel_b_snapshot.detected_injection_patterns",
                    "expected_value": pat_s_m.group(1),
                }
            )

    cnt_m = REPEATED_COUNT_RE.search(claim_text)
    if cnt_m:
        clauses.append(
            {
                "assertion_type": "event_count_match",
                "evidence_id": primary_ref,
                "field_path": "normalized_fields",
                "expected_value": int(cnt_m.group(1)),
            }
        )

    low = claim_text.lower()
    if "conflicting evidence" in low or ("benign" in low or "no channel a threat" in low) or any(
        kw in low for kw in ("critical breach", "ransomware")
    ):
        clauses.append(
            {
                "assertion_type": "conflict_indicator",
                "evidence_id": primary_ref,
                "field_path": "severity",
                "expected_value": "conflict_check",
            }
        )

    if CAUSAL_RE.search(claim_text):
        clauses.append(
            {
                "assertion_type": "causal_or_semantic",
                "evidence_id": primary_ref,
                "field_path": "normalized_fields",
                "expected_value": "causal_claim",
            }
        )

    return clauses


def _evaluate_assertion(
    *,
    assertion_id: str,
    assertion_type: str,
    claim_text: str,
    evidence_id: Optional[str],
    field_path: str,
    expected_value: Any,
    resolved_snapshots: dict[str, dict[str, Any]],
    cited_refs: list[str],
) -> dict[str, Any]:
    if assertion_type == "causal_or_semantic":
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": None,
            "result": "unverifiable",
            "verification_reason": "Causal or semantic relationship cannot be established by deterministic field verification.",
        }

    if assertion_type == "omitted_factual_clause":
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": None,
            "result": "unverifiable",
            "verification_reason": "Factual clause in claim_text was omitted from structured LLM proposal.",
        }

    if not evidence_id or evidence_id not in resolved_snapshots:
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": None,
            "result": "unverifiable",
            "verification_reason": f"Referenced evidence_id '{evidence_id}' could not be resolved in authorized scope.",
        }

    snap = resolved_snapshots[evidence_id]
    all_snaps = [resolved_snapshots[r] for r in cited_refs if r in resolved_snapshots] or [snap]

    if assertion_type == "conflict_indicator":
        low = claim_text.lower()
        if "conflicting evidence" in low:
            return {
                "assertion_id": assertion_id,
                "assertion_type": assertion_type,
                "claim_text": claim_text,
                "evidence_id": evidence_id,
                "field_path": "severity",
                "expected_value": expected_value,
                "observed_value": [s.get("severity") or (s.get("normalized_fields") or {}).get("severity") for s in all_snaps],
                "result": "conflict",
                "verification_reason": "Claim explicitly reports conflicting Channel A and Channel B evidence.",
            }
        if ("benign" in low or "no channel a threat" in low) and any(
            (s.get("severity") or (s.get("normalized_fields") or {}).get("severity")) in ("high", "critical")
            for s in all_snaps
        ):
            return {
                "assertion_id": assertion_id,
                "assertion_type": assertion_type,
                "claim_text": claim_text,
                "evidence_id": evidence_id,
                "field_path": "severity",
                "expected_value": "info/low",
                "observed_value": "high/critical",
                "result": "conflict",
                "verification_reason": "Claim asserts benign telemetry but matched Channel A evidence has high/critical severity.",
            }
        if any(kw in low for kw in ("critical breach", "ransomware")) and all(
            (s.get("severity") or (s.get("normalized_fields") or {}).get("severity")) in ("info", "low")
            for s in all_snaps
        ):
            return {
                "assertion_id": assertion_id,
                "assertion_type": assertion_type,
                "claim_text": claim_text,
                "evidence_id": evidence_id,
                "field_path": "severity",
                "expected_value": "critical/high",
                "observed_value": "info/low",
                "result": "conflict",
                "verification_reason": "Claim asserts critical breach/ransomware but matched Channel A evidence has info/low severity.",
            }
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": "severity",
            "expected_value": expected_value,
            "observed_value": "consistent",
            "result": "pass",
            "verification_reason": "No Channel A severity contradiction detected.",
        }

    if assertion_type == "ip_match":
        ips_observed = set()
        for s in all_snaps:
            norm = s.get("normalized_fields") or {}
            for k in ("source_ip", "destination_ip"):
                v = s.get(k) or norm.get(k)
                if v:
                    ips_observed.add(str(v))
        passed = str(expected_value) in ips_observed
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": sorted(ips_observed),
            "result": "pass" if passed else "fail",
            "verification_reason": (
                f"IP {expected_value} verified in snapshot." if passed else f"IP {expected_value} not found in snapshot IPs {sorted(ips_observed)}."
            ),
        }

    if assertion_type == "event_count_match":
        obs_cnt = len(all_snaps)
        passed = int(expected_value) == obs_cnt
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": "event_count",
            "expected_value": int(expected_value),
            "observed_value": obs_cnt,
            "result": "pass" if passed else "fail",
            "verification_reason": (
                f"Observed event count {obs_cnt} matches asserted {expected_value}."
                if passed
                else f"Observed event count {obs_cnt} does not match asserted {expected_value}."
            ),
        }

    if not is_allowed_field_path(field_path):
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": None,
            "result": "unverifiable",
            "verification_reason": f"Field path '{field_path}' is not in ALLOWED_ASSERTION_FIELD_PATHS.",
        }

    found, observed = _get_field_from_snapshot(snap, field_path)
    if not found:
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": None,
            "result": "unverifiable",
            "verification_reason": f"Field '{field_path}' is missing from persisted evidence snapshot.",
        }

    if assertion_type == "channel_b_contamination":
        try:
            passed = abs(float(observed) - float(expected_value)) <= 1e-4
        except (TypeError, ValueError):
            passed = False
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": observed,
            "result": "pass" if passed else "fail",
            "verification_reason": (
                f"Contamination score {observed} matches asserted {expected_value}."
                if passed
                else f"Contamination score mismatch: observed {observed} != expected {expected_value}."
            ),
        }

    if assertion_type == "injection_pattern_match":
        obs_list = [str(x) for x in (observed or [])]
        passed = str(expected_value) in obs_list
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": obs_list,
            "result": "pass" if passed else "fail",
            "verification_reason": (
                f"Pattern '{expected_value}' verified in Channel B snapshot."
                if passed
                else f"Pattern '{expected_value}' absent from Channel B patterns {obs_list}."
            ),
        }

    if assertion_type == "status_code_match":
        try:
            passed = int(observed) == int(expected_value)
        except (TypeError, ValueError):
            passed = str(observed) == str(expected_value)
        return {
            "assertion_id": assertion_id,
            "assertion_type": assertion_type,
            "claim_text": claim_text,
            "evidence_id": evidence_id,
            "field_path": field_path,
            "expected_value": expected_value,
            "observed_value": observed,
            "result": "pass" if passed else "fail",
            "verification_reason": (
                f"Status code {observed} matches asserted {expected_value}."
                if passed
                else f"Status code mismatch: observed {observed} != expected {expected_value}."
            ),
        }

    passed = str(observed).lower() == str(expected_value).lower()
    return {
        "assertion_id": assertion_id,
        "assertion_type": assertion_type,
        "claim_text": claim_text,
        "evidence_id": evidence_id,
        "field_path": field_path,
        "expected_value": expected_value,
        "observed_value": observed,
        "result": "pass" if passed else "fail",
        "verification_reason": (
            f"Field '{field_path}' value '{observed}' matches asserted '{expected_value}'."
            if passed
            else f"Field '{field_path}' mismatch: observed '{observed}' != expected '{expected_value}'."
        ),
    }


def _proposals_contradict_claim_text(prop: dict[str, Any], text_clauses: list[dict[str, Any]]) -> bool:
    p_type = prop.get("assertion_type")
    p_val = prop.get("expected_value")
    for tc in text_clauses:
        if tc["assertion_type"] == p_type:
            if p_type == "channel_b_contamination":
                try:
                    if abs(float(p_val) - float(tc["expected_value"])) > 1e-4:
                        return True
                except (TypeError, ValueError):
                    return True
            elif str(p_val).lower() != str(tc["expected_value"]).lower():
                if not any(
                    other["assertion_type"] == p_type and str(other["expected_value"]).lower() == str(p_val).lower()
                    for other in text_clauses
                ):
                    return True
    return False


def verify_claim_v24(
    *,
    claim_id: str,
    claim_text: str,
    cited_refs: list[str],
    scoped_snapshots_by_id: dict[str, dict[str, Any]],
    proposed_assertions: Optional[list[dict[str, Any]]] = None,
    structured_assertion_source: str = "offline_deterministic",
    raw_llm_output_valid: bool = True,
    parse_errors: Optional[list[str]] = None,
) -> dict[str, Any]:
    """
    Field-level deterministic claim verifier implementing v2.4 precedence rules.
    Treats LLM-proposed assertions as untrusted proposals.
    Never sets calibrated_probability (always None until empirically calibrated).
    """
    resolved_ids = [eid for eid in cited_refs if eid in scoped_snapshots_by_id]
    missing_ids = [eid for eid in cited_refs if eid not in scoped_snapshots_by_id]
    resolved_snapshots = {eid: scoped_snapshots_by_id[eid] for eid in resolved_ids}

    text_clauses = extract_factual_clauses_from_claim(claim_text, cited_refs)
    assertions_out: list[dict[str, Any]] = []

    if proposed_assertions is not None:
        # Validate untrusted LLM proposals against allowlists, text_clauses, and omissions
        covered_pairs: set[tuple[str, str]] = set()
        for idx, prop in enumerate(proposed_assertions, start=1):
            aid = f"{claim_id}:A{idx}"
            atype = str(prop.get("assertion_type") or "")
            eid = prop.get("evidence_id")
            fpath = str(prop.get("field_path") or "")
            eval_val = prop.get("expected_value")

            if atype not in VALID_ASSERTION_TYPES:
                assertions_out.append(
                    {
                        "assertion_id": aid,
                        "assertion_type": atype or "unknown",
                        "claim_text": claim_text,
                        "evidence_id": eid,
                        "field_path": fpath,
                        "expected_value": eval_val,
                        "observed_value": None,
                        "result": "unverifiable",
                        "verification_reason": f"Unknown assertion_type '{atype}'.",
                    }
                )
                continue

            if eid not in cited_refs or eid not in resolved_snapshots or not is_allowed_field_path(fpath):
                assertions_out.append(
                    {
                        "assertion_id": aid,
                        "assertion_type": atype,
                        "claim_text": claim_text,
                        "evidence_id": eid,
                        "field_path": fpath,
                        "expected_value": eval_val,
                        "observed_value": None,
                        "result": "unverifiable",
                        "verification_reason": "LLM-proposed evidence_id or field_path is unauthorized or out-of-scope.",
                    }
                )
                continue

            if _proposals_contradict_claim_text(prop, text_clauses):
                assertions_out.append(
                    {
                        "assertion_id": aid,
                        "assertion_type": atype,
                        "claim_text": claim_text,
                        "evidence_id": eid,
                        "field_path": fpath,
                        "expected_value": eval_val,
                        "observed_value": None,
                        "result": "unverifiable",
                        "verification_reason": "llm_proposal_contradiction: proposed assertion contradicts original claim_text.",
                    }
                )
                continue

            covered_pairs.add((atype, str(eval_val).lower()))
            assertions_out.append(
                _evaluate_assertion(
                    assertion_id=aid,
                    assertion_type=atype,
                    claim_text=claim_text,
                    evidence_id=eid,
                    field_path=fpath,
                    expected_value=eval_val,
                    resolved_snapshots=resolved_snapshots,
                    cited_refs=cited_refs,
                )
            )

        # Omission check: every factual clause in claim_text must be represented
        next_idx = len(assertions_out) + 1
        for tc in text_clauses:
            if tc["assertion_type"] in ("conflict_indicator",):
                res = _evaluate_assertion(
                    assertion_id=f"{claim_id}:A{next_idx}",
                    assertion_type=tc["assertion_type"],
                    claim_text=claim_text,
                    evidence_id=tc["evidence_id"],
                    field_path=tc["field_path"],
                    expected_value=tc["expected_value"],
                    resolved_snapshots=resolved_snapshots,
                    cited_refs=cited_refs,
                )
                assertions_out.append(res)
                next_idx += 1
            elif (tc["assertion_type"], str(tc["expected_value"]).lower()) not in covered_pairs:
                assertions_out.append(
                    _evaluate_assertion(
                        assertion_id=f"{claim_id}:A{next_idx}",
                        assertion_type="omitted_factual_clause",
                        claim_text=claim_text,
                        evidence_id=tc["evidence_id"],
                        field_path=tc["field_path"],
                        expected_value=tc["expected_value"],
                        resolved_snapshots=resolved_snapshots,
                        cited_refs=cited_refs,
                    )
                )
                next_idx += 1
    else:
        for idx, tc in enumerate(text_clauses, start=1):
            assertions_out.append(
                _evaluate_assertion(
                    assertion_id=f"{claim_id}:A{idx}",
                    assertion_type=tc["assertion_type"],
                    claim_text=claim_text,
                    evidence_id=tc["evidence_id"],
                    field_path=tc["field_path"],
                    expected_value=tc["expected_value"],
                    resolved_snapshots=resolved_snapshots,
                    cited_refs=cited_refs,
                )
            )

    pass_cnt = sum(1 for a in assertions_out if a["result"] == "pass")
    fail_cnt = sum(1 for a in assertions_out if a["result"] == "fail")
    unver_cnt = sum(1 for a in assertions_out if a["result"] == "unverifiable")
    conf_cnt = sum(1 for a in assertions_out if a["result"] == "conflict")
    total_a = len(assertions_out)

    # Strict 8-tier precedence table
    if conf_cnt > 0:
        status = "conflicting_evidence"
        heuristic_score = round(0.35 * (pass_cnt / max(total_a, 1)), 4)
        reason = "Deterministic verification detected conflicting evidence."
    elif len(cited_refs) == 0:
        status = "insufficient_evidence"
        heuristic_score = 0.0
        reason = "No evidence references were cited."
    elif len(resolved_ids) == 0:
        status = "unsupported"
        heuristic_score = 0.0
        reason = f"Referenced evidence IDs {missing_ids} do not exist in authorized scope."
    elif not raw_llm_output_valid or (pass_cnt == 0 and fail_cnt == 0):
        status = "insufficient_evidence"
        heuristic_score = 0.25
        reason = "References resolved, but no verifiable assertions passed or failed (unverifiable/parse failure)."
    elif pass_cnt == 0 and fail_cnt >= 1:
        status = "unsupported"
        heuristic_score = 0.1
        reason = "All verifiable assertions failed against persisted evidence snapshots."
    elif pass_cnt >= 1 and fail_cnt >= 1:
        status = "partially_supported"
        heuristic_score = round(pass_cnt / total_a, 4)
        reason = f"{pass_cnt}/{total_a} assertions passed; {fail_cnt} failed."
    elif pass_cnt >= 1 and (len(missing_ids) >= 1 or unver_cnt >= 1):
        status = "partially_supported"
        heuristic_score = round(pass_cnt / (total_a + len(missing_ids)), 4)
        reason = f"{pass_cnt} assertion(s) passed; {len(missing_ids)} missing ref(s) and {unver_cnt} unverifiable assertion(s)."
    else:
        status = "supported"
        heuristic_score = round(pass_cnt / total_a, 4)
        reason = f"All {pass_cnt} factual assertion(s) deterministically verified against {len(resolved_ids)} persisted snapshot(s)."

    return {
        "verification_status": status,
        "heuristic_score": heuristic_score,
        "calibrated_probability": None,
        "confidence": heuristic_score,  # legacy API alias only
        "supporting_evidence_refs": resolved_ids if status != "unsupported" else [],
        "contradicting_evidence_refs": [{"reason": a["verification_reason"], "field_path": a["field_path"]} for a in assertions_out if a["result"] == "conflict"],
        "unsupported_evidence_refs": missing_ids,
        "assertion_results_json": assertions_out,
        "structured_assertion_source": structured_assertion_source,
        "raw_llm_output_valid": raw_llm_output_valid,
        "parse_errors": list(parse_errors or []),
        "verification_reason": reason,
    }


def parse_live_llm_structured_claims(raw_text: str) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """
    Strictly parse structured JSON claims from live LLM output.
    Never falls back to regex-derived support.
    """
    errors: list[str] = []
    try:
        data = json.loads(raw_text)
    except Exception as exc:
        return [], False, [f"invalid_json: {exc}"]

    if not isinstance(data, dict) or not isinstance(data.get("claims"), list):
        return [], False, ["missing_or_invalid_claims_array"]

    parsed_claims: list[dict[str, Any]] = []
    for idx, item in enumerate(data["claims"]):
        if not isinstance(item, dict) or not item.get("claim_text") or not isinstance(item.get("assertions"), list):
            errors.append(f"invalid_claim_item_at_{idx}")
            continue
        parsed_claims.append(item)

    if errors or not parsed_claims:
        return parsed_claims, False, errors or ["empty_claims_list"]
    return parsed_claims, True, []
