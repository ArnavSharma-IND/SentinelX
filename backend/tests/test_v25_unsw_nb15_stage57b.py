import json
from pathlib import Path
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.svm import OneClassSVM
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.base import Base
from app.detection.ml_engine import FEATURE_NAMES as V11_FEATURES, FEATURE_SCHEMA_VERSION as V11_VERSION
from app.detection.unsw_adapter import (
    UNAVAILABLE_V11_FEATURES,
    UNSW_FEATURE_NAMES,
    UNSW_FEATURE_SCHEMA_VERSION,
    UNSW_LABEL_MAPPING_VERSION,
    fit_protocol_vocab,
    map_labels_and_quarantine,
    prepare_unsw_nb15,
    sha256_file,
    transform_features,
)
from app.models.ingestion import Dataset, DatasetVersion, SourceFile

REPO = Path(__file__).resolve().parents[2]
RAW_DIR = REPO / "backend" / "data" / "research" / "unsw_nb15" / "raw"
MAN_DIR = REPO / "backend" / "data" / "research" / "unsw_nb15" / "manifests"
TRAIN_CSV = RAW_DIR / "UNSW_NB15_training-set.csv"
TEST_CSV = RAW_DIR / "UNSW_NB15_testing-set.csv"


def _sample_df():
    return pd.DataFrame([
        {"id": 1, "sbytes": 100, "dbytes": 200, "dur": 0.5, "spkts": 2, "proto": "tcp", "service": "http", "attack_cat": "Normal", "label": 0},
        {"id": 2, "sbytes": 500, "dbytes": 0, "dur": 1.2, "spkts": 5, "proto": "udp", "service": "dns", "attack_cat": "Exploits", "label": 1},
        {"id": 3, "sbytes": 500, "dbytes": 0, "dur": 1.2, "spkts": 5, "proto": "udp", "service": "dns", "attack_cat": "Exploits", "label": 1},
        {"id": 4, "sbytes": 50, "dbytes": 0, "dur": 0.1, "spkts": 1, "proto": "tcp", "service": "-", "attack_cat": "Normal", "label": 1},  # inconsistent
        {"id": 5, "sbytes": 50, "dbytes": 0, "dur": 0.1, "spkts": 1, "proto": "tcp", "service": "-", "attack_cat": "Exploits", "label": None},  # missing
    ])


def test_01_02_03_raw_hashes_counts_and_schema():
    assert TRAIN_CSV.exists() and TEST_CSV.exists()
    assert sha256_file(TRAIN_CSV) == "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"
    assert sha256_file(TEST_CSV) == "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"
    tr = pd.read_csv(TRAIN_CSV, nrows=5)
    te = pd.read_csv(TEST_CSV, nrows=5)
    assert len(tr.columns) == 45 and len(te.columns) == 45
    assert "label" in tr.columns and "attack_cat" in tr.columns


def test_04_05_feature_transformations_and_versioning():
    assert V11_VERSION == "v1.1" and len(V11_FEATURES) == 16
    assert UNSW_FEATURE_SCHEMA_VERSION == "v1.2-unsw"
    assert len(UNSW_FEATURE_NAMES) == 6
    assert len(UNAVAILABLE_V11_FEATURES) == 10
    df = _sample_df().iloc[:3].copy()
    vocab = fit_protocol_vocab(df["proto"])
    X = transform_features(df, vocab)
    assert X.shape == (3, 6)
    assert X[0, 0] == 100.0 and X[0, 4] == 1.0 and X[0, 5] == 3.0


def test_06_07_08_label_exclusion_unknown_and_missing_values():
    df = _sample_df()
    valid, quar = map_labels_and_quarantine(df)
    assert len(valid) == 3 and len(quar) == 2
    assert set(quar["mapped_label"]) == {"unknown_or_ambiguous"}
    vocab = fit_protocol_vocab(valid["proto"])
    X = transform_features(valid, vocab)
    assert X.shape == (3, 6)
    # Missing numeric values must raise rather than silently zero-fill
    bad_df = valid.copy()
    bad_df.loc[bad_df.index[0], "sbytes"] = np.nan
    with pytest.raises(ValueError):
        transform_features(bad_df, vocab)


def test_09_10_11_12_duplicates_isolation_and_leakage_boundaries():
    split_man = json.loads((MAN_DIR / "split_manifest.json").read_text(encoding="utf-8"))
    preproc_man = json.loads((MAN_DIR / "preprocessing_manifest.json").read_text(encoding="utf-8"))
    dup_man = json.loads((MAN_DIR / "duplicate_analysis.json").read_text(encoding="utf-8"))

    assert split_man["split_metadata"]["official_train_count"] == 175341
    assert split_man["split_metadata"]["official_test_count"] == 82332
    assert split_man["split_metadata"]["train_subset_count"] + split_man["split_metadata"]["validation_subset_count"] == 175341
    assert preproc_man["scaler_fit_partition"].startswith("train_subset_only")
    assert dup_man["raw_excluding_id"]["train_total_rows"] == 175341
    assert dup_man["raw_excluding_id"]["test_total_rows"] == 82332


def test_13_14_15_16_isolated_db_registration_and_model_compatibility(tmp_path):
    db_path = tmp_path / "test_unsw_reg.db"
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        # Preserve synthetic dataset compatibility
        synth = Dataset(id="164fcc96-1d19-4d31-9474-1b88b7fed2a5", name="Synthetic", source_format="jsonl", is_synthetic=True)
        unsw = Dataset(name="UNSW-NB15 Official Benchmark", source_format="csv", is_synthetic=False)
        db.add_all([synth, unsw])
        db.flush()
        db.add(DatasetVersion(
            dataset_id=unsw.id,
            version_tag=UNSW_FEATURE_SCHEMA_VERSION,
            record_count=257673,
            sha256_digest="abc",
            metadata_json={"feature_schema_version": UNSW_FEATURE_SCHEMA_VERSION, "label_mapping_version": UNSW_LABEL_MAPPING_VERSION},
        ))
        db.commit()
        assert db.query(Dataset).count() == 2

    # Model compatibility on 6-feature matrix
    rng = np.random.default_rng(42)
    X_syn = rng.normal(size=(100, 6))
    y_syn = rng.integers(0, 2, size=100)
    for model in [IsolationForest(random_state=42), OneClassSVM(), RandomForestClassifier(n_estimators=10, random_state=42)]:
        if isinstance(model, RandomForestClassifier):
            model.fit(X_syn, y_syn)
            assert model.predict_proba(X_syn[:5]).shape == (5, 2)
        else:
            model.fit(X_syn)
            assert model.predict(X_syn[:5]).shape == (5,)
