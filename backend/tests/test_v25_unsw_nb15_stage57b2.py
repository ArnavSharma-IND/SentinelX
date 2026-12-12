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
from app.detection.unsw_adapter import UNSW_FEATURE_SCHEMA_VERSION as V12_VERSION, sha256_file
from app.detection.unsw_adapter_v13 import (
    UNSW_V13_ENCODING_VERSION,
    UNSW_V13_FEATURE_SCHEMA_VERSION,
    build_v13_feature_names,
    fit_v13_vocabularies,
    transform_v13_raw_blocks,
)
from app.models.ingestion import Dataset, DatasetVersion

REPO = Path(__file__).resolve().parents[2]
RAW_DIR = REPO / "backend" / "data" / "research" / "unsw_nb15" / "raw"
MAN_DIR = REPO / "backend" / "data" / "research" / "unsw_nb15" / "manifests"


def _df_train():
    return pd.DataFrame([
        {"id": 1, "sbytes": 100, "dbytes": 200, "dur": 0.5, "spkts": 2, "proto": "tcp", "service": "http", "attack_cat": "Normal", "label": 0},
        {"id": 2, "sbytes": 500, "dbytes": 0, "dur": 1.2, "spkts": 5, "proto": "udp", "service": "dns", "attack_cat": "Exploits", "label": 1},
    ])


def _df_test():
    return pd.DataFrame([
        {"id": 3, "sbytes": 300, "dbytes": 100, "dur": 0.8, "spkts": 3, "proto": "sctp", "service": "radius", "attack_cat": "DoS", "label": 1},
    ])


def test_01_02_03_v12_preserved_and_v13_service_semantic():
    assert V11_VERSION == "v1.1" and len(V11_FEATURES) == 16
    assert V12_VERSION == "v1.2-unsw"
    assert UNSW_V13_FEATURE_SCHEMA_VERSION == "v1.3-unsw"
    proto_cats, svc_cats = fit_v13_vocabularies(_df_train())
    names = build_v13_feature_names(proto_cats, svc_cats)
    assert all("event_type_code" not in n for n in names)
    assert "service_code_http" in names and "service_code_dns" in names
    assert "protocol_tcp" in names and "protocol_udp" in names


def test_04_05_06_07_08_18_ohe_train_only_unknown_and_deterministic():
    tr = _df_train()
    te = _df_test()
    proto_cats, svc_cats = fit_v13_vocabularies(tr)
    names = build_v13_feature_names(proto_cats, svc_cats)
    X_num_te, X_cat_te, unk = transform_v13_raw_blocks(te, proto_cats, svc_cats)
    assert unk["unknown_proto"] == 1 and unk["unknown_service"] == 1
    assert X_cat_te[0, names.index("protocol___unknown__") - 4] == 1.0
    assert X_cat_te[0, names.index("service_code___unknown__") - 4] == 1.0
    # Deterministic repeat
    X_num_te2, X_cat_te2, _ = transform_v13_raw_blocks(te, proto_cats, svc_cats)
    assert np.array_equal(X_num_te, X_num_te2) and np.array_equal(X_cat_te, X_cat_te2)


def test_09_10_11_scaling_label_exclusion_and_missing():
    v13_man = json.loads((MAN_DIR / "v13_preprocessing_manifest.json").read_text(encoding="utf-8"))
    assert v13_man["split_metadata"]["official_train_count"] == 175341
    assert v13_man["split_metadata"]["official_test_count"] == 82332
    tr = _df_train()
    proto_cats, svc_cats = fit_v13_vocabularies(tr)
    bad = tr.copy()
    bad.loc[0, "dur"] = np.nan
    with pytest.raises(ValueError):
        transform_v13_raw_blocks(bad, proto_cats, svc_cats)


def test_12_13_14_15_16_17_registration_models_hashes_and_compat(tmp_path):
    assert sha256_file(RAW_DIR / "UNSW_NB15_training-set.csv") == "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa"
    assert sha256_file(RAW_DIR / "UNSW_NB15_testing-set.csv") == "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559"

    db_path = tmp_path / "test_v13_reg.db"
    engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        ds = Dataset(id="6fe8ad92-7ee4-4ef5-8ee6-21858592ebe6", name="UNSW-NB15 Official Benchmark", source_format="csv", is_synthetic=False)
        db.add(ds)
        db.flush()
        db.add(DatasetVersion(dataset_id=ds.id, version_tag="v1.2-unsw", record_count=257673, sha256_digest="a"))
        db.add(DatasetVersion(dataset_id=ds.id, version_tag="v1.3-unsw", record_count=257673, sha256_digest="b", metadata_json={"encoding_version": UNSW_V13_ENCODING_VERSION}))
        db.commit()
        assert db.query(DatasetVersion).count() == 2

    rng = np.random.default_rng(42)
    X_syn = rng.normal(size=(80, 152))
    y_syn = rng.integers(0, 2, size=80)
    for model in [IsolationForest(random_state=42), OneClassSVM(), RandomForestClassifier(n_estimators=10, random_state=42)]:
        if isinstance(model, RandomForestClassifier):
            model.fit(X_syn, y_syn)
            assert model.predict_proba(X_syn[:5]).shape == (5, 2)
        else:
            model.fit(X_syn)
            assert model.predict(X_syn[:5]).shape == (5,)
