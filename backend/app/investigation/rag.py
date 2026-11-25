import hashlib
from dataclasses import dataclass
from typing import Any
import faiss
import numpy as np


def _deterministic_text_embedding(text: str, dim: int = 128) -> np.ndarray:
    """
    Deterministic, zero-network character-ngrams + token hashing embedding for FAISS.
    Produces unit-normalized float32 vectors suitable for inner-product similarity search
    without requiring external model downloads at runtime.
    """
    vec = np.zeros(dim, dtype=np.float32)
    tokens = text.lower().split()
    for tok in tokens:
        h = int(hashlib.sha256(tok.encode("utf-8", errors="replace")).hexdigest(), 16)
        vec[h % dim] += 1.0
        for i in range(max(0, len(tok) - 2)):
            tri = tok[i : i + 3]
            ht = int(hashlib.sha256(tri.encode("utf-8", errors="replace")).hexdigest(), 16)
            vec[ht % dim] += 0.5
    norm = float(np.linalg.norm(vec))
    if norm > 0:
        vec /= norm
    return vec


@dataclass
class RetrievedEvidence:
    event_id: str
    dataset_id: str
    timestamp: str | None
    channel: str
    provenance_label: str
    score: float
    excerpt: str
    metadata: dict[str, Any]


class ProvenanceConstrainedRAG:
    def __init__(self, dim: int = 128):
        self.dim = dim
        self.index = faiss.IndexFlatIP(dim)
        self.items: list[dict[str, Any]] = []

    def add_events(self, records: list[dict[str, Any]]) -> None:
        if not records:
            return
        vecs = []
        for rec in records:
            text = rec.get("searchable_text", "")
            vecs.append(_deterministic_text_embedding(text, self.dim))
            self.items.append(rec)
        mat = np.vstack(vecs).astype(np.float32)
        self.index.add(mat)

    def search(
        self,
        query: str,
        top_k: int = 8,
        allowed_channels: set[str] | None = None,
    ) -> list[RetrievedEvidence]:
        if self.index.ntotal == 0:
            return []
        q_vec = _deterministic_text_embedding(query, self.dim).reshape(1, -1)
        k = min(top_k * 3, self.index.ntotal)
        scores, indices = self.index.search(q_vec, k)

        results: list[RetrievedEvidence] = []
        for score, idx in zip(scores[0], indices[0]):
            if idx < 0 or idx >= len(self.items):
                continue
            item = self.items[idx]
            channel = item.get("channel", "channel_a")
            if allowed_channels and channel not in allowed_channels:
                continue
            results.append(
                RetrievedEvidence(
                    event_id=str(item["event_id"]),
                    dataset_id=str(item.get("dataset_id", "")),
                    timestamp=item.get("timestamp"),
                    channel=channel,
                    provenance_label=item.get("provenance_label", "unknown"),
                    score=round(float(score), 4),
                    excerpt=item.get("excerpt", ""),
                    metadata=item.get("metadata", {}),
                )
            )
            if len(results) >= top_k:
                break
        return results
