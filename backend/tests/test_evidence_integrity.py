import io
import json
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEST_DB = Path("./test_integrity.db")
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["DATABASE_URL"] = "sqlite:///./test_integrity.db"
os.environ["LLM_PROVIDER"] = "offline"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.database.base import Base  # noqa: E402
from app.database.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models.ingestion import SecurityEvent  # noqa: E402


@pytest.fixture(scope="module")
def client_and_headers():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with TestClient(app) as c:
        c.post(
            "/api/v1/auth/register",
            json={"email": "inttest@sentinelx.org", "username": "int_admin", "password": "StrongPassword123!"},
        )
        r_login = c.post(
            "/api/v1/auth/login",
            json={"username_or_email": "int_admin", "password": "StrongPassword123!"},
        )
        headers = {"Authorization": f"Bearer {r_login.json()['access_token']}"}
        yield c, headers
    engine.dispose()
    if TEST_DB.exists():
        TEST_DB.unlink()


def test_evidence_integrity_tamper_deletion_and_restoration(client_and_headers):
    client, headers = client_and_headers

    rows = [
        {"timestamp": "2026-11-26T10:00:00Z", "source_ip": "10.0.0.1", "event_type": "login", "message": "ok"},
        {"timestamp": "2026-11-26T10:01:00Z", "source_ip": "10.0.0.2", "event_type": "login", "message": "ok2"},
    ]
    payload = "\n".join(json.dumps(r) for r in rows).encode("utf-8")
    r_up = client.post(
        "/api/v1/datasets/upload",
        data={"name": "integrity_test_ds", "is_synthetic": "true"},
        files={"file": ("integrity.jsonl", io.BytesIO(payload), "application/json")},
        headers=headers,
    )
    ds_id = r_up.json()["dataset_id"]
    client.post("/api/v1/ingestion/start", json={"dataset_id": ds_id}, headers=headers)

    # 1. Unmodified evidence verification
    r1 = client.get(f"/api/v1/events/integrity/verify?dataset_id={ds_id}", headers=headers).json()
    assert r1["summary"]["total_checked"] == 2
    assert r1["summary"]["verified"] == 2
    assert r1["summary"]["any_deletion_detected"] is False
    assert r1["source_file_checks"][0]["status"] == "verified"

    db = SessionLocal()
    try:
        evs = db.query(SecurityEvent).filter(SecurityEvent.dataset_id == ds_id).all()
        orig_raw = evs[0].raw_payload
        orig_hash = evs[0].integrity_hash

        # 2. Single-field tampering in raw_payload -> mismatch
        evs[0].raw_payload = orig_raw.replace("10.0.0.1", "10.0.0.99")
        db.commit()
        r2 = client.get(f"/api/v1/events/integrity/verify?dataset_id={ds_id}", headers=headers).json()
        assert r2["summary"]["mismatch"] == 1
        assert r2["summary"]["verified"] == 1

        # 3. Restore raw_payload -> re-verified
        evs[0].raw_payload = orig_raw
        db.commit()
        r3 = client.get(f"/api/v1/events/integrity/verify?dataset_id={ds_id}", headers=headers).json()
        assert r3["summary"]["verified"] == 2

        # 4. Hash corruption (malformed non-hex hash) & missing hash
        evs[0].integrity_hash = "corrupted_not_sha256"
        evs[1].integrity_hash = ""
        db.commit()
        r4 = client.get(f"/api/v1/events/integrity/verify?dataset_id={ds_id}", headers=headers).json()
        assert r4["summary"]["malformed_hash"] == 1
        assert r4["summary"]["missing_hash"] == 1

        # 5. Restore hashes, then delete one event -> deletion_detected=True
        evs[0].integrity_hash = orig_hash
        db.delete(evs[1])
        db.commit()
        r5 = client.get(f"/api/v1/events/integrity/verify?dataset_id={ds_id}", headers=headers).json()
        assert r5["summary"]["verified"] == 1
        assert r5["summary"]["any_deletion_detected"] is True
        assert r5["record_count_checks"][0]["deletion_detected"] is True
    finally:
        db.close()
