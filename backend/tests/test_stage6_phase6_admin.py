"""Phase 6 System Administration, Audit Logs & Settings tests on isolated tmp_path DB."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ["LLM_PROVIDER"] = "offline"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.database.base import Base  # noqa: E402
from app.database.session import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.auth import AuditLog  # noqa: E402


def _create_isolated_client(tmp_path: Path):
    db_path = tmp_path / "phase6_admin.db"
    eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=eng)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app), SessionLocal


def test_phase6_audit_filtering_chain_verify_rbac_and_system_info(tmp_path: Path):
    client, SessionLocal = _create_isolated_client(tmp_path)
    try:
        # 1. First registered user becomes admin; second becomes viewer
        r1 = client.post(
            "/api/v1/auth/register",
            json={"email": "admin@example.com", "username": "adminuser", "password": "Password123!", "role": "admin"},
        )
        assert r1.status_code == 201
        r2 = client.post(
            "/api/v1/auth/register",
            json={"email": "viewer@example.com", "username": "vieweruser", "password": "Password123!", "role": "viewer"},
        )
        assert r2.status_code == 201

        login_admin = client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "adminuser", "password": "Password123!"},
        )
        assert login_admin.status_code == 200
        admin_token = login_admin.json()["access_token"]

        login_viewer = client.post(
            "/api/v1/auth/login",
            json={"username_or_email": "vieweruser", "password": "Password123!"},
        )
        assert login_viewer.status_code == 200
        viewer_token = login_viewer.json()["access_token"]

        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

        # 2. Viewer is blocked from audit logs and users directory
        assert client.get("/api/v1/auth/audit-logs", headers=viewer_headers).status_code == 403
        assert client.get("/api/v1/auth/audit-logs/verify-chain", headers=viewer_headers).status_code == 403
        assert client.get("/api/v1/auth/users", headers=viewer_headers).status_code == 403

        # 3. Admin can list & filter audit logs
        logs_res = client.get("/api/v1/auth/audit-logs?action=user.login&search=adminuser", headers=admin_headers)
        assert logs_res.status_code == 200
        body = logs_res.json()
        assert body["unfiltered_total"] == 4  # 2 registers + 2 logins
        assert body["security_event_count"] == 4
        assert body["total"] == 1
        assert body["items"][0]["actor_username"] == "adminuser"

        # 4. Chain verification passes on valid chain
        verify_ok = client.get("/api/v1/auth/audit-logs/verify-chain", headers=admin_headers)
        assert verify_ok.status_code == 200
        vdata = verify_ok.json()
        assert vdata["checked_entries"] == 4
        assert vdata["valid"] is True
        assert vdata["broken_links"] == []
        assert vdata["hash_mismatches"] == []

        # 5. Tamper test (on isolated DB) is detected by verify-chain
        with SessionLocal() as db:
            first_row = db.query(AuditLog).order_by(AuditLog.created_at.asc()).first()
            assert first_row is not None
            first_row.action = "tampered.action"
            db.commit()

        verify_bad = client.get("/api/v1/auth/audit-logs/verify-chain", headers=admin_headers)
        assert verify_bad.status_code == 200
        assert verify_bad.json()["valid"] is False
        assert len(verify_bad.json()["hash_mismatches"]) == 1

        # 6. Admin user directory excludes password hashes
        users_res = client.get("/api/v1/auth/users", headers=admin_headers)
        assert users_res.status_code == 200
        users_json = users_res.json()
        assert len(users_json["users"]) == 2
        assert "hashed_password" not in str(users_json)

        # 7. System info excludes all secrets
        sys_res = client.get("/api/v1/health/system-info", headers=viewer_headers)
        assert sys_res.status_code == 200
        sys_json = sys_res.json()
        assert sys_json["llm_provider"]["offline_deterministic_mode"] is True
        assert sys_json["llm_provider"]["silent_fallback_disabled"] is True
        assert settings.SECRET_KEY not in str(sys_json)
        assert settings.SENTINELX_INTEGRITY_HMAC_KEY not in str(sys_json)
    finally:
        app.dependency_overrides.clear()
