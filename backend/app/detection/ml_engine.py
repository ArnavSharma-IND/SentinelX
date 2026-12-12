from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

from app.core.config import settings
from app.dual_channel.processor import process_dual_channel

FEATURE_SCHEMA_VERSION = "v1.1"
SUPPORTED_MODEL_TYPES = {"isolation_forest", "one_class_svm", "random_forest"}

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
    "event_type_code",
    "auth_failure_flag",
    "hour_of_day",
    "minute_of_hour",
    "src_ip_event_count",
    "inter_event_seconds",
]

SEVERITY_MAP = {"info": 0.0, "low": 1.0, "warning": 2.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
PROTOCOL_MAP = {"tcp": 1.0, "udp": 2.0, "icmp": 3.0, "http": 4.0, "https": 5.0, "ssh": 6.0, "dns": 7.0}
EVENT_TYPE_MAP = {
    "login": 1.0,
    "auth": 1.0,
    "network": 2.0,
    "http_access": 3.0,
    "application": 4.0,
    "file_access": 5.0,
    "syslog": 6.0,
}
STATUS_TO_CODE = {
    "success": 200.0,
    "ok": 200.0,
    "info": 200.0,
    "failed": 401.0,
    "failure": 401.0,
    "denied": 403.0,
    "blocked": 403.0,
    "suspicious": 499.0,
    "error": 500.0,
}
FAILURE_STATUSES = {"failed", "failure", "denied", "blocked", "suspicious", "error"}

MODEL_SCORING_SPEC: dict[str, dict[str, str]] = {
    "isolation_forest": {
        "raw_output": "decision_function(X_scaled): higher = more normal; < 0 = outlier",
        "normalization": "1 / (1 + exp(raw_dec * 3.0)) in [0, 1]; raw_dec=0 maps to 0.5",
        "decision_threshold": "sklearn predict(X_scaled) == -1 (raw_dec < 0)",
        "risk_mapping": "critical>=0.85, high>=0.65, medium>=0.40, low<0.40",
    },
    "one_class_svm": {
        "raw_output": "decision_function(X_scaled): > 0 = inlier frontier; <= 0 = boundary/outlier",
        "normalization": "1 / (1 + exp(raw_dec * 3.0)) in [0, 1]; raw_dec=0 maps to 0.5",
        "decision_threshold": "sklearn predict(X_scaled) == -1 (raw_dec <= 0)",
        "risk_mapping": "critical>=0.85, high>=0.65, medium>=0.40, low<0.40",
    },
    "random_forest": {
        "raw_output": "predict_proba(X_scaled)[:, 1]: calibrated tree-vote probability of class 1",
        "normalization": "Direct probability in [0, 1] (no sigmoid transform)",
        "decision_threshold": "score >= 0.5",
        "risk_mapping": "critical>=0.85, high>=0.65, medium>=0.40, low<0.40",
    },
}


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
    timestamp_minute: float = 0.0,
    severity: str = "info",
    protocol: Optional[str] = None,
    source_port: Optional[int] = None,
    destination_port: Optional[int] = None,
    event_type: Optional[str] = None,
    src_ip_event_count: float = 1.0,
    inter_event_seconds: float = 0.0,
    parser_name: str = "generic",
) -> tuple[np.ndarray, dict[str, float]]:
    """
    Extract numeric feature vector strictly from Channel A (provenance-validated structured fields).
    Never promotes Channel B untrusted text (message, user_agent, url, username) into features.
    """
    packet = process_dual_channel(event_id, normalized_fields, parser_name=parser_name)
    sf = packet.channel_a.structured_features

    sp = _to_float(sf.get("source_port", source_port), 0.0)
    dp = _to_float(sf.get("destination_port", destination_port), 0.0)
    bs = _to_float(sf.get("bytes_sent", sf.get("total_length_of_fwd_packets")), 0.0)
    br = _to_float(sf.get("bytes_received", sf.get("total_length_of_bwd_packets")), 0.0)

    raw_status = str(sf.get("status", "")).strip().lower()
    sc = _to_float(sf.get("status_code"), STATUS_TO_CODE.get(raw_status, 0.0))

    fd = _to_float(sf.get("flow_duration", sf.get("duration")), 0.0)
    pk = _to_float(sf.get("total_fwd_packets", sf.get("packets")), 0.0)
    priv_port = 1.0 if 0 < dp < 1024 else 0.0
    sev_num = SEVERITY_MAP.get(str(sf.get("severity", severity)).lower(), 0.0)
    proto_key = str(sf.get("protocol", protocol or "")).lower()
    proto_num = PROTOCOL_MAP.get(proto_key, 0.0)

    ev_type_key = str(sf.get("event_type", event_type or "unknown")).strip().lower()
    ev_type_code = EVENT_TYPE_MAP.get(ev_type_key, float((sum(ord(c) for c in ev_type_key) % 50) + 10))
    auth_fail = 1.0 if (raw_status in FAILURE_STATUSES or sc >= 400.0) else 0.0

    vec = np.array(
        [
            sp,
            dp,
            bs,
            br,
            sc,
            fd,
            pk,
            priv_port,
            sev_num,
            proto_num,
            ev_type_code,
            auth_fail,
            timestamp_hour,
            timestamp_minute,
            float(src_ip_event_count),
            float(inter_event_seconds),
        ],
        dtype=np.float64,
    )
    named = dict(zip(FEATURE_NAMES, [float(x) for x in vec]))
    return vec, named


def extract_dataset_feature_matrix(
    events: list[Any],
    parser_name: str = "generic",
) -> tuple[np.ndarray, list[dict[str, float]], dict[str, Any]]:
    """
    Build the Channel A feature matrix for a batch of events, computing dataset-context
    source IP frequencies and temporal inter-event intervals plus variance diagnostics.
    """
    ip_counts = Counter(getattr(ev, "source_ip", None) for ev in events if getattr(ev, "source_ip", None))

    # Compute inter-event delta in seconds using timestamp ordering
    prev_ts: Optional[datetime] = None
    X_list: list[np.ndarray] = []
    named_list: list[dict[str, float]] = []

    for ev in events:
        ts: Optional[datetime] = getattr(ev, "timestamp", None)
        hour = float(ts.hour) if ts else 0.0
        minute = float(ts.minute) if ts else 0.0
        delta_sec = 0.0
        if ts and prev_ts:
            delta_sec = max(0.0, (ts - prev_ts).total_seconds())
        if ts:
            prev_ts = ts

        src_ip = getattr(ev, "source_ip", None)
        ip_freq = float(ip_counts.get(src_ip, 1)) if src_ip else 0.0

        vec, named = extract_channel_a_features(
            str(ev.id),
            getattr(ev, "normalized_fields", None) or {},
            timestamp_hour=hour,
            timestamp_minute=minute,
            severity=getattr(ev, "severity", "info"),
            protocol=getattr(ev, "protocol", None),
            source_port=getattr(ev, "source_port", None),
            destination_port=getattr(ev, "destination_port", None),
            event_type=getattr(ev, "event_type", None),
            src_ip_event_count=ip_freq,
            inter_event_seconds=delta_sec,
            parser_name=parser_name,
        )
        X_list.append(vec)
        named_list.append(named)

    X = np.vstack(X_list) if X_list else np.zeros((0, len(FEATURE_NAMES)), dtype=np.float64)
    diagnostics = compute_feature_diagnostics(X)
    return X, named_list, diagnostics


def compute_feature_diagnostics(X: np.ndarray) -> dict[str, Any]:
    """Detect identical feature vectors and zero-variance columns for transparency."""
    if X.shape[0] == 0:
        return {
            "sample_count": 0,
            "zero_variance_columns": list(FEATURE_NAMES),
            "active_columns": [],
            "identical_feature_vectors": False,
            "unique_vector_count": 0,
        }
    stds = np.std(X, axis=0)
    zero_var = [name for name, s in zip(FEATURE_NAMES, stds) if float(s) < 1e-12]
    active = [name for name, s in zip(FEATURE_NAMES, stds) if float(s) >= 1e-12]
    unique_rows = int(np.unique(X, axis=0).shape[0])
    return {
        "sample_count": int(X.shape[0]),
        "zero_variance_columns": zero_var,
        "active_columns": active,
        "identical_feature_vectors": unique_rows <= 1 and X.shape[0] > 1,
        "unique_vector_count": unique_rows,
        "missing_field_defaults_note": "Absent numeric telemetry defaults to 0.0; check zero_variance_columns before interpreting scores.",
    }


@dataclass
class DetectionOutput:
    anomaly_score: float
    raw_decision_score: float
    is_anomalous: bool
    risk_level: str
    scoring_method: str
    feature_contributions: dict[str, float]


class SentinelMLPipeline:
    def __init__(self, model_type: str = "isolation_forest", random_seed: int = 42):
        if model_type not in SUPPORTED_MODEL_TYPES:
            raise ValueError(f"Unsupported model_type '{model_type}'. Choose from {sorted(SUPPORTED_MODEL_TYPES)}")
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

        if self.model_type == "random_forest":
            if y is None or len(np.unique(y)) < 2:
                unique_count = int(len(np.unique(y))) if y is not None else 0
                raise ValueError(
                    f"Random Forest requires labeled training data with at least 2 distinct classes (found {unique_count})."
                )
            self.model = RandomForestClassifier(n_estimators=100, random_state=self.random_seed)
            self.model.fit(X_scaled, y)
        elif self.model_type == "one_class_svm":
            self.model = OneClassSVM(nu=0.1, kernel="rbf")
            self.model.fit(X_scaled)
        else:
            self.model = IsolationForest(n_estimators=100, contamination=0.1, random_state=self.random_seed)
            self.model.fit(X_scaled)

        return {
            "model_type": self.model_type,
            "samples": int(X.shape[0]),
            "features": int(X.shape[1]),
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "random_seed": self.random_seed,
            "scoring_spec": MODEL_SCORING_SPEC[self.model_type],
            "feature_diagnostics": compute_feature_diagnostics(X),
        }

    def predict_one(self, vec: np.ndarray, named_features: dict[str, float]) -> DetectionOutput:
        if self.model is None:
            raise RuntimeError("Model is not fitted or loaded")

        X_scaled = self.scaler.transform(vec.reshape(1, -1))
        if isinstance(self.model, RandomForestClassifier):
            probs = self.model.predict_proba(X_scaled)[0]
            classes = list(self.model.classes_)
            pos_idx = classes.index(1) if 1 in classes else (len(classes) - 1)
            raw_score = float(probs[pos_idx])
            score = raw_score
            is_anom = score >= 0.5
            scoring_method = "random_forest_predict_proba"
        else:
            raw_score = float(self.model.decision_function(X_scaled)[0])
            score = float(1.0 / (1.0 + np.exp(raw_score * 3.0)))
            is_anom = bool(self.model.predict(X_scaled)[0] == -1)
            scoring_method = f"{self.model_type}_sigmoid_decision_function"

        z_scores = np.abs(X_scaled[0])
        contributions = {k: round(float(z), 4) for k, z in zip(FEATURE_NAMES, z_scores)}
        risk = "critical" if score >= 0.85 else ("high" if score >= 0.65 else ("medium" if score >= 0.4 else "low"))
        return DetectionOutput(
            anomaly_score=round(score, 4),
            raw_decision_score=round(raw_score, 6),
            is_anomalous=is_anom,
            risk_level=risk,
            scoring_method=scoring_method,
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
