"""
SentinelX Stage 5.7-B — UNSW-NB15 Feature Adapter (v1.2-unsw)

Implements a strict, leakage-free feature adapter and preprocessing pipeline
for the official UNSW-NB15 training (175,341) and testing (82,332) partitions,
without modifying SentinelX's original v1.1 16-feature schema.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.preprocessing import StandardScaler

UNSW_FEATURE_SCHEMA_VERSION = "v1.2-unsw"
UNSW_LABEL_MAPPING_VERSION = "v1.0-unsw-labels"

UNSW_FEATURE_NAMES = [
    "bytes_sent",
    "bytes_received",
    "flow_duration",
    "total_fwd_packets",
    "protocol_num",
    "event_type_code",
]

UNAVAILABLE_V11_FEATURES = [
    "source_port",
    "destination_port",
    "status_code",
    "is_privileged_dst_port",
    "severity_num",
    "auth_failure_flag",
    "hour_of_day",
    "minute_of_hour",
    "src_ip_event_count",
    "inter_event_seconds",
]

BASE_PROTOCOL_MAP: dict[str, float] = {
    "tcp": 1.0,
    "udp": 2.0,
    "icmp": 3.0,
    "http": 4.0,
    "https": 5.0,
    "ssh": 6.0,
    "dns": 7.0,
}

SERVICE_TO_EVENT_TYPE: dict[str, float] = {
    "-": 0.0,
    "ftp": 1.0,
    "ftp-data": 1.0,
    "ssh": 1.0,
    "dns": 2.0,
    "dhcp": 2.0,
    "snmp": 2.0,
    "radius": 2.0,
    "http": 3.0,
    "ssl": 3.0,
    "smtp": 4.0,
    "pop3": 4.0,
    "irc": 4.0,
}

LABEL_COLUMNS = ("label", "attack_cat")


@dataclass
class UNSWPreparedDataset:
    schema_version: str
    feature_names: list[str]
    X_train_raw: np.ndarray
    X_val_raw: np.ndarray
    X_test_raw: np.ndarray
    X_train_scaled: np.ndarray
    X_val_scaled: np.ndarray
    X_test_scaled: np.ndarray
    y_train: np.ndarray
    y_val: np.ndarray
    y_test: np.ndarray
    attack_cat_train: list[str]
    attack_cat_val: list[str]
    attack_cat_test: list[str]
    quarantine_count: int
    protocol_vocab: dict[str, float]
    scaler: StandardScaler
    split_metadata: dict[str, Any]
    duplicate_report: dict[str, Any]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def map_labels_and_quarantine(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Validate and separate binary `label` and `attack_cat` from feature columns.
    Records with missing, non-binary, or contradictory labels are quarantined.
    """
    if "label" not in df.columns or "attack_cat" not in df.columns:
        raise ValueError("Missing required label columns ('label', 'attack_cat')")

    lbl_num = pd.to_numeric(df["label"], errors="coerce")
    cat_str = df["attack_cat"].astype(str).str.strip()

    valid_binary = lbl_num.isin([0, 1])
    consistent_normal = ((lbl_num == 0) & (cat_str == "Normal")) | ((lbl_num == 1) & (cat_str != "Normal") & (cat_str != "") & (cat_str != "nan"))
    valid_mask = valid_binary & consistent_normal

    valid_df = df.loc[valid_mask].copy()
    quarantine_df = df.loc[~valid_mask].copy()
    if not quarantine_df.empty:
        quarantine_df["mapped_label"] = "unknown_or_ambiguous"
    valid_df["mapped_label"] = np.where(lbl_num.loc[valid_mask].astype(int) == 0, "benign", "malicious")
    return valid_df, quarantine_df


def fit_protocol_vocab(train_protos: pd.Series) -> dict[str, float]:
    """Fit protocol vocabulary strictly on training data."""
    vocab = dict(BASE_PROTOCOL_MAP)
    next_code = max(vocab.values()) + 1.0
    for proto in sorted(set(train_protos.astype(str).str.strip().str.lower())):
        if proto and proto not in vocab:
            vocab[proto] = next_code
            next_code += 1.0
    return vocab


def transform_features(df: pd.DataFrame, protocol_vocab: dict[str, float]) -> np.ndarray:
    """
    Transform validated UNSW-NB15 dataframe into the 6-feature v1.2-unsw matrix.
    Strictly excludes `label`, `attack_cat`, `mapped_label`, and `id`.
    """
    for col in LABEL_COLUMNS:
        # Ensure labels are never read into feature matrix
        _ = col

    bytes_sent = pd.to_numeric(df["sbytes"], errors="coerce").to_numpy(dtype=np.float64)
    bytes_received = pd.to_numeric(df["dbytes"], errors="coerce").to_numpy(dtype=np.float64)
    flow_duration = pd.to_numeric(df["dur"], errors="coerce").to_numpy(dtype=np.float64)
    total_fwd_packets = pd.to_numeric(df["spkts"], errors="coerce").to_numpy(dtype=np.float64)

    proto_series = df["proto"].astype(str).str.strip().str.lower()
    protocol_num = proto_series.map(lambda p: protocol_vocab.get(p, -1.0)).to_numpy(dtype=np.float64)

    svc_series = df["service"].astype(str).str.strip().str.lower()
    event_type_code = svc_series.map(lambda s: SERVICE_TO_EVENT_TYPE.get(s, -1.0)).to_numpy(dtype=np.float64)

    X = np.column_stack([
        bytes_sent,
        bytes_received,
        flow_duration,
        total_fwd_packets,
        protocol_num,
        event_type_code,
    ])
    if np.isnan(X).any() or np.isinf(X).any():
        raise ValueError("Feature matrix contains NaN or Inf after numeric conversion")
    return X


def _row_hashes(df: pd.DataFrame, cols: list[str]) -> list[str]:
    hashes = []
    for row in df[cols].itertuples(index=False, name=None):
        s = "|".join(str(v) for v in row)
        hashes.append(hashlib.sha256(s.encode("utf-8")).hexdigest())
    return hashes


def compute_duplicate_report(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    X_train: np.ndarray,
    X_test: np.ndarray,
) -> dict[str, Any]:
    feature_and_label_cols = [c for c in train_df.columns if c not in ("id", "mapped_label")]
    tr_hashes = _row_hashes(train_df, feature_and_label_cols)
    te_hashes = _row_hashes(test_df, feature_and_label_cols)

    tr_set = set(tr_hashes)
    te_set = set(te_hashes)
    cross_overlap_unique = len(tr_set & te_set)
    te_in_tr_rows = sum(1 for h in te_hashes if h in tr_set)

    # 6-feature vector duplicates
    tr_vec_set = set(map(tuple, X_train))
    te_vec_set = set(map(tuple, X_test))
    vec_overlap_unique = len(tr_vec_set & te_vec_set)
    te_vec_in_tr_rows = sum(1 for v in map(tuple, X_test) if v in tr_vec_set)

    return {
        "raw_excluding_id": {
            "train_total_rows": len(tr_hashes),
            "train_unique_rows": len(tr_set),
            "train_duplicate_rows": len(tr_hashes) - len(tr_set),
            "test_total_rows": len(te_hashes),
            "test_unique_rows": len(te_set),
            "test_duplicate_rows": len(te_hashes) - len(te_set),
            "cross_partition_unique_overlap": cross_overlap_unique,
            "test_rows_matching_train_raw": te_in_tr_rows,
        },
        "v12_unsw_6feature_vectors": {
            "train_unique_vectors": len(tr_vec_set),
            "test_unique_vectors": len(te_vec_set),
            "cross_partition_unique_vector_overlap": vec_overlap_unique,
            "test_rows_matching_train_6features": te_vec_in_tr_rows,
        },
        "treatment": "Legitimate repeated network flows are preserved in the official benchmark; duplicate overlap is reported transparently for sensitivity analysis.",
    }


def prepare_unsw_nb15(
    train_csv: Path,
    test_csv: Path,
    *,
    random_seed: int = 42,
    val_ratio: float = 0.15,
) -> UNSWPreparedDataset:
    raw_train = pd.read_csv(train_csv)
    raw_test = pd.read_csv(test_csv)

    valid_train, q_train = map_labels_and_quarantine(raw_train)
    valid_test, q_test = map_labels_and_quarantine(raw_test)

    strat_key = valid_train["label"].astype(str) + "_" + valid_train["attack_cat"].astype(str)
    splitter = StratifiedShuffleSplit(n_splits=1, test_size=val_ratio, random_state=random_seed)
    tr_idx, val_idx = next(splitter.split(valid_train, strat_key))

    df_tr = valid_train.iloc[tr_idx].reset_index(drop=True)
    df_val = valid_train.iloc[val_idx].reset_index(drop=True)
    df_te = valid_test.reset_index(drop=True)

    protocol_vocab = fit_protocol_vocab(df_tr["proto"])

    X_tr_raw = transform_features(df_tr, protocol_vocab)
    X_val_raw = transform_features(df_val, protocol_vocab)
    X_te_raw = transform_features(df_te, protocol_vocab)

    scaler = StandardScaler()
    X_tr_scaled = scaler.fit_transform(X_tr_raw)
    X_val_scaled = scaler.transform(X_val_raw)
    X_te_scaled = scaler.transform(X_te_raw)

    y_tr = df_tr["label"].to_numpy(dtype=np.int64)
    y_val = df_val["label"].to_numpy(dtype=np.int64)
    y_te = df_te["label"].to_numpy(dtype=np.int64)

    dup_report = compute_duplicate_report(valid_train, valid_test, np.vstack([X_tr_raw, X_val_raw]), X_te_raw)

    split_meta = {
        "official_train_count": int(len(raw_train)),
        "official_test_count": int(len(raw_test)),
        "train_subset_count": int(len(df_tr)),
        "validation_subset_count": int(len(df_val)),
        "held_out_test_count": int(len(df_te)),
        "quarantined_train": int(len(q_train)),
        "quarantined_test": int(len(q_test)),
        "val_ratio": val_ratio,
        "random_seed": random_seed,
        "stratified_by": "label+attack_cat",
    }

    return UNSWPreparedDataset(
        schema_version=UNSW_FEATURE_SCHEMA_VERSION,
        feature_names=list(UNSW_FEATURE_NAMES),
        X_train_raw=X_tr_raw,
        X_val_raw=X_val_raw,
        X_test_raw=X_te_raw,
        X_train_scaled=X_tr_scaled,
        X_val_scaled=X_val_scaled,
        X_test_scaled=X_te_scaled,
        y_train=y_tr,
        y_val=y_val,
        y_test=y_te,
        attack_cat_train=df_tr["attack_cat"].astype(str).tolist(),
        attack_cat_val=df_val["attack_cat"].astype(str).tolist(),
        attack_cat_test=df_te["attack_cat"].astype(str).tolist(),
        quarantine_count=int(len(q_train) + len(q_test)),
        protocol_vocab=protocol_vocab,
        scaler=scaler,
        split_metadata=split_meta,
        duplicate_report=dup_report,
    )
