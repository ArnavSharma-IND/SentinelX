from dataclasses import dataclass
from typing import Any
import httpx

from app.core.config import settings


@dataclass
class LLMResponse:
    provider: str
    content: str
    token_usage: dict[str, int]
    is_offline_fallback: bool = False


class LLMProviderClient:
    """Provider-agnostic LLM client supporting Gemini, OpenAI-compatible, and documented Offline Mode."""

    def generate(self, system_prompt: str, evidence_context: str, query: str) -> LLMResponse:
        provider = settings.LLM_PROVIDER.lower().strip()

        if provider == "gemini" and settings.GEMINI_API_KEY:
            return self._call_gemini(system_prompt, evidence_context, query)
        if provider == "openai_compatible" and settings.OPENAI_COMPATIBLE_API_KEY and settings.OPENAI_COMPATIBLE_BASE_URL:
            return self._call_openai_compatible(system_prompt, evidence_context, query)

        return self._offline_deterministic(evidence_context, query)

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
        except Exception as exc:
            resp = self._offline_deterministic(evidence_context, query)
            resp.content = f"[Gemini API unavailable: {exc}; using documented offline mode]\n" + resp.content
            return resp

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
        except Exception as exc:
            resp = self._offline_deterministic(evidence_context, query)
            resp.content = f"[OpenAI-compatible API unavailable: {exc}; using documented offline mode]\n" + resp.content
            return resp

    def _offline_deterministic(self, evidence_context: str, query: str) -> LLMResponse:
        lines = [ln.strip() for ln in evidence_context.splitlines() if ln.strip()]
        summary = (
            f"Offline Deterministic Assessment for query '{query}': "
            f"Inspected {len(lines)} provenance-tagged evidence records. "
            "No external LLM API key is configured; assessment is derived strictly from Channel A telemetry "
            "and Channel B contamination signals."
        )
        return LLMResponse(
            provider="offline",
            content=summary,
            token_usage={"prompt_tokens": len(evidence_context.split()), "completion_tokens": len(summary.split()), "total_tokens": len(evidence_context.split()) + len(summary.split())},
            is_offline_fallback=True,
        )
