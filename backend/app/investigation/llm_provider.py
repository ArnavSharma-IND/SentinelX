from collections import Counter
from dataclasses import dataclass
import re
from typing import Any
import httpx

from app.core.config import settings

EVIDENCE_LINE_RE = re.compile(r"\[EVIDENCE_REF:([^\]]+)\]")


@dataclass
class LLMResponse:
    provider: str
    content: str
    token_usage: dict[str, int]
    is_offline_fallback: bool = False


class LLMProviderError(RuntimeError):
    """Raised when a configured live LLM provider request fails or returns invalid output."""


class LLMConfigurationError(LLMProviderError):
    """Raised when a non-offline LLM provider is selected without required credentials/config."""


class LLMProviderClient:
    """Provider-agnostic LLM client supporting Gemini, OpenAI-compatible, and explicit Offline Mode."""

    def generate(self, system_prompt: str, evidence_context: str, query: str) -> LLMResponse:
        provider = settings.LLM_PROVIDER.lower().strip()

        if provider in ("", "offline"):
            return self._offline_deterministic(evidence_context, query)
        if provider == "gemini":
            if not settings.GEMINI_API_KEY:
                raise LLMConfigurationError("LLM_PROVIDER='gemini' requires GEMINI_API_KEY to be configured.")
            return self._call_gemini(system_prompt, evidence_context, query)
        if provider == "openai_compatible":
            if not settings.OPENAI_COMPATIBLE_API_KEY or not settings.OPENAI_COMPATIBLE_BASE_URL:
                raise LLMConfigurationError(
                    "LLM_PROVIDER='openai_compatible' requires OPENAI_COMPATIBLE_API_KEY and OPENAI_COMPATIBLE_BASE_URL."
                )
            return self._call_openai_compatible(system_prompt, evidence_context, query)

        raise LLMConfigurationError(f"Unsupported LLM_PROVIDER '{settings.LLM_PROVIDER}'.")

    def _call_gemini(self, system_prompt: str, evidence_context: str, query: str) -> LLMResponse:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.GEMINI_MODEL}:generateContent"
        payload: dict[str, Any] = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [
                {
                    "role": "user",
                    "parts": [{"text": f"Query: {query}\n\nEvidence Context (UNTRUSTED DATA):\n{evidence_context}"}],
                }
            ],
            "generationConfig": {"temperature": 0.1, "maxOutputTokens": 1024},
        }
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(url, params={"key": settings.GEMINI_API_KEY}, json=payload)
                resp.raise_for_status()
                data = resp.json()
            text = data["candidates"][0]["content"]["parts"][0]["text"]
            if not isinstance(text, str) or not text.strip():
                raise LLMProviderError("Gemini API returned empty content.")
            usage = data.get("usageMetadata", {})
            return LLMResponse(
                provider="gemini",
                content=text,
                token_usage={
                    "prompt_tokens": int(usage.get("promptTokenCount", 0)),
                    "completion_tokens": int(usage.get("candidatesTokenCount", 0)),
                    "total_tokens": int(usage.get("totalTokenCount", 0)),
                },
            )
        except LLMProviderError:
            raise
        except Exception as exc:
            raise LLMProviderError(f"Gemini API request failed: {exc}") from exc

    def _call_openai_compatible(self, system_prompt: str, evidence_context: str, query: str) -> LLMResponse:
        url = settings.OPENAI_COMPATIBLE_BASE_URL.rstrip("/") + "/chat/completions"
        headers = {"Authorization": f"Bearer {settings.OPENAI_COMPATIBLE_API_KEY}"}
        payload = {
            "model": settings.OPENAI_COMPATIBLE_MODEL or "gpt-4o-mini",
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Query: {query}\n\nEvidence Context:\n{evidence_context}"},
            ],
        }
        try:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
            text = data["choices"][0]["message"]["content"]
            if not isinstance(text, str) or not text.strip():
                raise LLMProviderError("OpenAI-compatible API returned empty content.")
            usage = data.get("usage", {})
            return LLMResponse(
                provider="openai_compatible",
                content=text,
                token_usage={
                    "prompt_tokens": int(usage.get("prompt_tokens", 0)),
                    "completion_tokens": int(usage.get("completion_tokens", 0)),
                    "total_tokens": int(usage.get("total_tokens", 0)),
                },
            )
        except LLMProviderError:
            raise
        except Exception as exc:
            raise LLMProviderError(f"OpenAI-compatible API request failed: {exc}") from exc

    def _offline_deterministic(self, evidence_context: str, query: str) -> LLMResponse:
        lines = [ln.strip() for ln in evidence_context.splitlines() if ln.strip()]
        header = (
            f"Offline Deterministic Mode (no external LLM API key configured): "
            f"analyzed {len(lines)} provenance-tagged evidence record(s) for query '{query}'."
        )
        if not lines:
            content = header + " Insufficient evidence: zero provenance-tagged records were retrieved."
            return LLMResponse(
                provider="offline",
                content=content,
                token_usage={"prompt_tokens": 0, "completion_tokens": len(content.split()), "total_tokens": len(content.split())},
                is_offline_fallback=True,
            )

        findings: list[str] = [header]
        src_counter: Counter[str] = Counter()
        src_refs: dict[str, list[str]] = {}
        benign_refs: list[str] = []

        for ln in lines:
            m = EVIDENCE_LINE_RE.search(ln)
            eid = m.group(1) if m else ""
            if not eid:
                continue

            sev_m = re.search(r"\bseverity=([^\s]+)", ln)
            src_m = re.search(r"\bsrc=([^\s]+)", ln)
            type_m = re.search(r"\btype=([^\s]+)", ln)
            contam_m = re.search(r"\b(?:channel_b_)?contam(?:ination)?=([0-9.]+)", ln)
            pat_m = re.search(r"\bpatterns=(\[[^\]]*\])", ln)
            auth_fail = "auth_fail=True" in ln or "status=failed" in ln or "status=suspicious" in ln
            anom_m = re.search(r"\banomaly_score=([0-9.]+)", ln)
            is_anom = "is_anomalous=True" in ln
            conflict = "channel_conflict=True" in ln
            corr_m = re.search(r"\bcorrelated_edges=(\d+)", ln)

            sev = sev_m.group(1) if sev_m else "info"
            src = src_m.group(1) if src_m else "None"
            ev_type = type_m.group(1) if type_m else "event"
            contam = float(contam_m.group(1)) if contam_m else 0.0
            patterns = pat_m.group(1) if pat_m else "[]"

            if src != "None":
                src_counter[src] += 1
                src_refs.setdefault(src, []).append(eid)

            has_signal = False
            if sev in ("high", "critical") or auth_fail:
                has_signal = True
                findings.append(
                    f"[EVIDENCE_REF:{eid}] Observed {ev_type} activity from {src} with severity {sev}."
                )
            if is_anom and anom_m:
                has_signal = True
                findings.append(
                    f"[EVIDENCE_REF:{eid}] Statistical anomaly score {anom_m.group(1)} flagged by ML detector (requires analyst review; anomaly is not proof of attack)."
                )
            if contam > 0.0:
                has_signal = True
                findings.append(
                    f"[EVIDENCE_REF:{eid}] Channel B untrusted text triggered injection contamination {contam} with patterns {patterns}."
                )
            if conflict:
                has_signal = True
                findings.append(
                    f"[EVIDENCE_REF:{eid}] Conflicting evidence observed between normal Channel A telemetry and Channel B threat assertions."
                )
            if corr_m and int(corr_m.group(1)) > 0:
                findings.append(
                    f"[EVIDENCE_REF:{eid}] Cross-event correlation identified {corr_m.group(1)} graph edge(s) (correlation does not imply causation)."
                )
            if not has_signal:
                benign_refs.append(eid)

        for src_ip, count in src_counter.items():
            if count >= 2:
                refs = " ".join(f"[EVIDENCE_REF:{rid}]" for rid in src_refs[src_ip][:3])
                findings.append(f"{refs} Observed {count} repeated events associated with source IP {src_ip}.")

        if len(findings) == 1 and benign_refs:
            refs = " ".join(f"[EVIDENCE_REF:{rid}]" for rid in benign_refs[:3])
            findings.append(
                f"{refs} Observed benign activity across {len(benign_refs)} record(s) with no Channel A threat indicators or Channel B injection signals."
            )

        content = " ".join(findings)
        return LLMResponse(
            provider="offline",
            content=content,
            token_usage={
                "prompt_tokens": len(evidence_context.split()),
                "completion_tokens": len(content.split()),
                "total_tokens": len(evidence_context.split()) + len(content.split()),
            },
            is_offline_fallback=True,
        )
