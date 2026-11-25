import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from app.core.config import settings
from app.dual_channel.processor import process_dual_channel

FEATURE_SCHEMA_VERSION = "v1.0"
FEATURE_NAMES = [
    "source_port",
    "destination_port",
    "bytes_sent",
    "bytes_received",
    "status_code",
    "flow_duration",
    "total_fwd_packets",
    "is_privileged_dst_port",
    "severity_num",
    "protocol_num",
    "hour_of_day",
]

SEVERITY_MAP = {"info": 0.0, "low": 1.0, "warning": 2.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
PROTOCOL_MAP = {"tcp": 1.0, "udp": 2.0, "icmp": 3.0, "http": 4.0, "https": 5.0, "ssh": 6.0, "dns": 7.0}


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        if val is None or val == "" or val == "-":
            return default
        return float(val)
    except (ValueError, TypeError):
        return default


def extract_channel_a_features(
    event_id: str,
    normalized_fields: dict[str, Any],
    timestamp_hour: float = 0.0,
    severity: str = "info",
    protocol: Optional[str] = None,
    source_port: Optional[int] = None,
    destination_port: Optional[int] = None,
    parser_name: str = "generic",
) -> tuple[np.ndarray, dict[str, float]]:
    """Extract numeric feature vector strictly from Channel A (provenance-validated structured fields)."""
    packet = process_dual_channel(event_id, normalized_fields, parser_name=parser_name)
    sf = packet.channel_a.structured_features

    sp = _to_float(sf.get("source_port", source_port), 0.0)
    dp = _to_float(sf.get("destination_port", destination_port), 0.0)
    bs = _to_float(sf.get("bytes_sent", sf.get("total_length_of_fwd_packets")), 0.0)
    br = _to_float(sf.get("bytes_received", sf.get("total_length_of_bwd_packets")), 0.0)
    sc = _to_float(sf.get("status_code"), 200.0)
    fd = _to_float(sf.get("flow_duration", sf.get("duration")), 0.0)
    pk = _to_float(sf.get("total_fwd_packets", sf.get("packets")), 1.0)
    priv_port = 1.0 if 0 < dp < 1024 else 0.0
    sev_num = SEVERITY_MAP.get(str(sf.get("severity", severity)).lower(), 0.0)
    proto_key = str(sf.get("protocol", protocol or "")).lower()
    proto_num = PROTOCOL_MAP.get(proto_key, 0.0)

    vec = np.array([sp, dp, bs, br, sc, fd, pk, priv_port, sev_num, proto_num, timestamp_hour], dtype=np.float64)
    named = dict(zip(FEATURE_NAMES, [float(x) for x in vec]))
    return vec, named


@dataclass
class DetectionOutput:
    anomaly_score: float
    is_anomalous: bool
    risk_level: str
    feature_contributions: dict[str, float]


class SentinelMLPipeline:
    def __init__(self, model_type: str = "isolation_forest", random_seed: int = 42):
        self.model_type = model_type
        self.random_seed = random_seed
        self.scaler = StandardScaler()
        self.model: Any = None
        self.feature_means: Optional[np.ndarray] = None
        self.feature_stds: Optional[np.ndarray] = None

    def fit(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> dict[str, Any]:
        if X.shape[0] < 2:
            raise ValueError("At least 2 samples are required to fit an ML model")
        X_scaled = self.scaler.fit_transform(X)
        self.feature_means = np.mean(X_scaled, axis=0)
        self.feature_stds = np.std(X_scaled, axis=0) + 1e-6

        if self.model_type == "random_forest" and y is not None and len(np.unique(y)) > 1:
            self.model = RandomForestClassifier(n_estimators=100, random_state=self.random_seed)
            self.model.fit(X_scaled, y)
        elif self.model_type == "one_class_svm":
            self.model = OneClassSVM(nu=0.1, kernel="rbf")
            self.model.fit(X_scaled)
        else:
            self.model_type = "isolation_forest"
            self.model = IsolationForest(n_estimators=100, contamination=0.1, random_state=self.random_seed)
            self.model.fit(X_scaled)

        return {
            "model_type": self.model_type,
            "samples": int(X.shape[0]),
            "features": int(X.shape[1]),
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "random_seed": self.random_seed,
        }

    def predict_one(self, vec: np.ndarray, named_features: dict[str, float]) -> DetectionOutput:
        if self.model is None:
            # Statistical fallback only when no fitted artifact is loaded: deterministic z-score heuristic
            raise RuntimeError("Model is not fitted or loaded")

        X_scaled = self.scaler.transform(vec.reshape(1, -1))
        if isinstance(self.model, RandomForestClassifier):
            probs = self.model.predict_proba(X_scaled)[0]
            score = float(probs[1]) if len(probs) > 1 else float(probs[0])
            is_anom = score >= 0.5
        else:
            raw_dec = float(self.model.decision_function(X_scaled)[0])
            # Convert decision_function (negative = outlier) to [0, 1] anomaly score
            score = float(1.0 / (1.0 + np.exp(raw_dec * 3.0)))
            is_anom = bool(self.model.predict(X_scaled)[0] == -1)

        z_scores = np.abs(X_scaled[0])
        contributions = {k: round(float(z), 4) for k, z in zip(FEATURE_NAMES, z_scores)}
        risk = "critical" if score >= 0.85 else ("high" if score >= 0.65 else ("medium" if score >= 0.4 else "low"))
        return DetectionOutput(
            anomaly_score=round(score, 4),
            is_anomalous=is_anom,
            risk_level=risk,
            feature_contributions=contributions,
        )

    def save(self, filename: str) -> str:
        path = Path(settings.MODEL_DIR) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model_type": self.model_type,
                "random_seed": self.random_seed,
                "scaler": self.scaler,
                "model": self.model,
                "feature_schema_version": FEATURE_SCHEMA_VERSION,
            },
            path,
        )
        return str(path)

    @classmethod
    def load(cls, path: str) -> "SentinelMLPipeline":
        data = joblib.load(path)
        if data.get("feature_schema_version") != FEATURE_SCHEMA_VERSION:
            raise ValueError("Feature schema version mismatch")
        pipe = cls(model_type=data["model_type"], random_seed=data["random_seed"])
        pipe.scaler = data["scaler"]
        pipe.model = data["model"]
        return pipe


def statistical_deviation_scores(X: np.ndarray) -> list[float]:
    """Pure statistical z-score baseline on Channel A features."""
    if X.shape[0] == 0:
        return []
    mean = np.mean(X, axis=0)
    std = np.std(X, axis=0) + 1e-6
    z = np.abs((X - mean) / std)
    max_z = np.max(z, axis=1)
    return [round(float(1.0 - np.exp(-0.35 * mz)), 4) for mz in max_z]
