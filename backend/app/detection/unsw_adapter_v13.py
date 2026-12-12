"""
SentinelX Stage 5.7-B.2 — UNSW-NB15 Feature Adapter (v1.3-unsw)

Corrects Stage 5.7-B.1 semantic and encoding issues without modifying v1.1 or v1.2-unsw:
- Replaces invalid `service -> event_type_code` mapping with UNSW-specific `service_code_*` OHE.
- Replaces ordinal integer `proto` encoding with training-fitted `protocol_*` OHE + unknown bucket.
- Scales numerical features (`bytes_sent`, `bytes_received`, `flow_duration`, `total_fwd_packets`)
  exclusively on the training partition.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.preprocessing import StandardScaler

from app.detection.unsw_adapter import map_labels_and_quarantine

UNSW_V13_FEATURE_SCHEMA_VERSION = "v1.3-unsw"
UNSW_V13_ENCODING_VERSION = "ohe-v1.0"
UNSW_V13_PREPROCESSING_VERSION = "standard-num-plus-ohe-v1.0"

NUMERIC_FEATURE_NAMES = [
    "bytes_sent",
    "bytes_received",
    "flow_duration",
    "total_fwd_packets",
]


@dataclass
class UNSWV13PreparedDataset:
    schema_version: str
    encoding_version: str
    preprocessing_version: str
    feature_names: list[str]
    proto_categories: list[str]
    service_categories: list[str]
    X_train: np.ndarray
    X_val: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_val: np.ndarray
    y_test: np.ndarray
    scaler: StandardScaler
    unknown_counts: dict[str, dict[str, int]]
    split_metadata: dict[str, Any]


def fit_v13_vocabularies(train_df: pd.DataFrame) -> tuple[list[str], list[str]]:
    proto_cats = sorted(set(train_df["proto"].astype(str).str.strip().str.lower()))
    service_cats = sorted(set(train_df["service"].astype(str).str.strip().str.lower()))
    return proto_cats, service_cats


def build_v13_feature_names(proto_cats: list[str], service_cats: list[str]) -> list[str]:
    names = list(NUMERIC_FEATURE_NAMES)
    names.extend([f"protocol_{c}" for c in proto_cats])
    names.append("protocol___unknown__")
    names.extend([f"service_code_{c}" for c in service_cats])
    names.append("service_code___unknown__")
    return names


def transform_v13_raw_blocks(
    df: pd.DataFrame,
    proto_cats: list[str],
    service_cats: list[str],
) -> tuple[np.ndarray, np.ndarray, dict[str, int]]:
    """
    Extract numeric block (N, 4) and deterministic OHE categorical block (N, C)
    with explicit `__unknown__` buckets. Never reads `label` or `attack_cat`.
    """
    X_num = np.column_stack([
        pd.to_numeric(df["sbytes"], errors="coerce").to_numpy(dtype=np.float64),
        pd.to_numeric(df["dbytes"], errors="coerce").to_numpy(dtype=np.float64),
        pd.to_numeric(df["dur"], errors="coerce").to_numpy(dtype=np.float64),
        pd.to_numeric(df["spkts"], errors="coerce").to_numpy(dtype=np.float64),
    ])
    if np.isnan(X_num).any() or np.isinf(X_num).any():
        raise ValueError("Numeric features contain NaN or Inf")

    proto_idx = {c: i for i, c in enumerate(proto_cats)}
    svc_idx = {c: i for i, c in enumerate(service_cats)}

    n = len(df)
    p_cols = len(proto_cats) + 1
    s_cols = len(service_cats) + 1
    X_cat = np.zeros((n, p_cols + s_cols), dtype=np.float64)

    unk_proto = 0
    for r, val in enumerate(df["proto"].astype(str).str.strip().str.lower()):
        j = proto_idx.get(val)
        if j is None:
            X_cat[r, len(proto_cats)] = 1.0
            unk_proto += 1
        else:
            X_cat[r, j] = 1.0

    unk_svc = 0
    offset = p_cols
    for r, val in enumerate(df["service"].astype(str).str.strip().str.lower()):
        j = svc_idx.get(val)
        if j is None:
            X_cat[r, offset + len(service_cats)] = 1.0
            unk_svc += 1
        else:
            X_cat[r, offset + j] = 1.0

    return X_num, X_cat, {"unknown_proto": unk_proto, "unknown_service": unk_svc}


def prepare_unsw_v13(
    train_csv: Path,
    test_csv: Path,
    *,
    random_seed: int = 42,
    val_ratio: float = 0.15,
) -> UNSWV13PreparedDataset:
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

    proto_cats, service_cats = fit_v13_vocabularies(df_tr)
    feature_names = build_v13_feature_names(proto_cats, service_cats)

    X_tr_num, X_tr_cat, unk_tr = transform_v13_raw_blocks(df_tr, proto_cats, service_cats)
    X_val_num, X_val_cat, unk_val = transform_v13_raw_blocks(df_val, proto_cats, service_cats)
    X_te_num, X_te_cat, unk_te = transform_v13_raw_blocks(df_te, proto_cats, service_cats)

    scaler = StandardScaler()
    X_tr_num_s = scaler.fit_transform(X_tr_num)
    X_val_num_s = scaler.transform(X_val_num)
    X_te_num_s = scaler.transform(X_te_num)

    X_tr = np.hstack([X_tr_num_s, X_tr_cat])
    X_val = np.hstack([X_val_num_s, X_val_cat])
    X_test = np.hstack([X_te_num_s, X_te_cat])

    return UNSWV13PreparedDataset(
        schema_version=UNSW_V13_FEATURE_SCHEMA_VERSION,
        encoding_version=UNSW_V13_ENCODING_VERSION,
        preprocessing_version=UNSW_V13_PREPROCESSING_VERSION,
        feature_names=feature_names,
        proto_categories=proto_cats,
        service_categories=service_cats,
        X_train=X_tr,
        X_val=X_val,
        X_test=X_test,
        y_train=df_tr["label"].to_numpy(dtype=np.int64),
        y_val=df_val["label"].to_numpy(dtype=np.int64),
        y_test=df_te["label"].to_numpy(dtype=np.int64),
        scaler=scaler,
        unknown_counts={"train": unk_tr, "val": unk_val, "test": unk_te},
        split_metadata={
            "official_train_count": int(len(raw_train)),
            "official_test_count": int(len(raw_test)),
            "train_subset_count": int(len(df_tr)),
            "validation_subset_count": int(len(df_val)),
            "held_out_test_count": int(len(df_te)),
            "quarantined_train": int(len(q_train)),
            "quarantined_test": int(len(q_test)),
            "val_ratio": val_ratio,
            "random_seed": random_seed,
        },
    )
