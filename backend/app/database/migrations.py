import logging
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

logger = logging.getLogger(__name__)


def ensure_v22_schema(engine: Engine) -> dict[str, str]:
    """
    Safely apply v2.2 schema additions and uniqueness constraints on existing databases
    without deleting or rewriting any historical records.
    """
    status: dict[str, str] = {}
    insp = inspect(engine)
    tables = set(insp.get_table_names())

    with engine.begin() as conn:
        if "experiment_scenario_traces" in tables:
            uqs = {u["name"] for u in insp.get_unique_constraints("experiment_scenario_traces") if u.get("name")}
            idxs = {i["name"] for i in insp.get_indexes("experiment_scenario_traces") if i.get("name")}
            if "uq_run_scenario_code" not in uqs and "uq_run_scenario_code" not in idxs:
                dups = conn.execute(
                    text(
                        "SELECT run_id, scenario_code, COUNT(*) AS cnt "
                        "FROM experiment_scenario_traces "
                        "GROUP BY run_id, scenario_code HAVING COUNT(*) > 1"
                    )
                ).fetchall()
                if dups:
                    logger.warning(
                        "Skipping uq_run_scenario_code creation: %d duplicate (run_id, scenario_code) group(s) found; "
                        "historical records preserved untouched.",
                        len(dups),
                    )
                    status["experiment_scenario_traces"] = "skipped_due_to_existing_duplicates"
                else:
                    conn.execute(
                        text(
                            "CREATE UNIQUE INDEX IF NOT EXISTS uq_run_scenario_code "
                            "ON experiment_scenario_traces (run_id, scenario_code)"
                        )
                    )
                    status["experiment_scenario_traces"] = "unique_index_applied"
            else:
                status["experiment_scenario_traces"] = "already_present"

        if "experiment_claim_records" in tables:
            cols = {c["name"] for c in insp.get_columns("experiment_claim_records")}
            if "claim_scope" not in cols:
                conn.execute(
                    text("ALTER TABLE experiment_claim_records ADD COLUMN claim_scope VARCHAR(32) NOT NULL DEFAULT 'dataset'")
                )
            if "contradicting_evidence_refs" not in cols:
                conn.execute(
                    text("ALTER TABLE experiment_claim_records ADD COLUMN contradicting_evidence_refs TEXT NOT NULL DEFAULT '[]'")
                )
            uqs = {u["name"] for u in insp.get_unique_constraints("experiment_claim_records") if u.get("name")}
            idxs = {i["name"] for i in insp.get_indexes("experiment_claim_records") if i.get("name")}
            if "uq_run_scope_claim_id" not in uqs and "uq_run_scope_claim_id" not in idxs:
                dups = conn.execute(
                    text(
                        "SELECT run_id, claim_scope, claim_id, COUNT(*) AS cnt "
                        "FROM experiment_claim_records "
                        "GROUP BY run_id, claim_scope, claim_id HAVING COUNT(*) > 1"
                    )
                ).fetchall()
                if dups:
                    logger.warning(
                        "Skipping uq_run_scope_claim_id creation: %d duplicate claim group(s) found; "
                        "historical records preserved untouched.",
                        len(dups),
                    )
                    status["experiment_claim_records"] = "skipped_due_to_existing_duplicates"
                else:
                    conn.execute(
                        text(
                            "CREATE UNIQUE INDEX IF NOT EXISTS uq_run_scope_claim_id "
                            "ON experiment_claim_records (run_id, claim_scope, claim_id)"
                        )
                    )
                    status["experiment_claim_records"] = "upgraded_with_unique_index"
            else:
                status["experiment_claim_records"] = "already_present"

        if "experiment_run_manifests" in tables:
            cols = {c["name"] for c in insp.get_columns("experiment_run_manifests")}
            if "effective_mode" not in cols:
                conn.execute(
                    text("ALTER TABLE experiment_run_manifests ADD COLUMN effective_mode VARCHAR(32) NOT NULL DEFAULT ''")
                )
                status["experiment_run_manifests"] = "added_effective_mode"
            else:
                status["experiment_run_manifests"] = "already_present"

    return status


def ensure_v23_schema(engine: Engine) -> dict[str, str]:
    """
    Safely apply v2.3 nullable columns to experiment_scenario_traces on top of v2.2
    without modifying or reclassifying any historical experiment records.
    """
    status = ensure_v22_schema(engine)
    insp = inspect(engine)
    tables = set(insp.get_table_names())

    with engine.begin() as conn:
        if "experiment_scenario_traces" in tables:
            cols = {c["name"] for c in insp.get_columns("experiment_scenario_traces")}
            added = []
            if "predicted_verdict" not in cols:
                conn.execute(text("ALTER TABLE experiment_scenario_traces ADD COLUMN predicted_verdict VARCHAR(32)"))
                added.append("predicted_verdict")
            if "evidence_grounded" not in cols:
                conn.execute(text("ALTER TABLE experiment_scenario_traces ADD COLUMN evidence_grounded BOOLEAN"))
                added.append("evidence_grounded")
            if "decision_class" not in cols:
                conn.execute(text("ALTER TABLE experiment_scenario_traces ADD COLUMN decision_class VARCHAR(64)"))
                added.append("decision_class")
            status["experiment_scenario_traces_v23"] = (
                f"added_columns:{','.join(added)}" if added else "already_present"
            )

    return status


def _install_sqlite_v24_immutability_triggers(conn) -> None:
    conn.execute(
        text(
            "CREATE TRIGGER IF NOT EXISTS trg_evidence_snapshots_no_update "
            "BEFORE UPDATE ON experiment_evidence_snapshots "
            "BEGIN SELECT RAISE(ABORT, 'immutable_v24_evidence_snapshot'); END;"
        )
    )
    conn.execute(
        text(
            "CREATE TRIGGER IF NOT EXISTS trg_evidence_snapshots_no_delete "
            "BEFORE DELETE ON experiment_evidence_snapshots "
            "BEGIN SELECT RAISE(ABORT, 'immutable_v24_evidence_snapshot'); END;"
        )
    )
    conn.execute(
        text(
            "CREATE TRIGGER IF NOT EXISTS trg_claim_records_v24_no_update "
            "BEFORE UPDATE ON experiment_claim_records "
            "WHEN OLD.claim_content_sha256 IS NOT NULL "
            "BEGIN SELECT RAISE(ABORT, 'immutable_v24_claim_record'); END;"
        )
    )
    conn.execute(
        text(
            "CREATE TRIGGER IF NOT EXISTS trg_claim_records_v24_no_delete "
            "BEFORE DELETE ON experiment_claim_records "
            "WHEN OLD.claim_content_sha256 IS NOT NULL "
            "BEGIN SELECT RAISE(ABORT, 'immutable_v24_claim_record'); END;"
        )
    )
    conn.execute(
        text(
            "CREATE TRIGGER IF NOT EXISTS trg_experiment_runs_v24_no_delete "
            "BEFORE DELETE ON experiment_runs "
            "WHEN EXISTS (SELECT 1 FROM experiment_run_manifests m WHERE m.run_id = OLD.id AND m.evidence_schema_version = 'v2.4') "
            "BEGIN SELECT RAISE(ABORT, 'immutable_v24_run_cascade_blocked'); END;"
        )
    )


def _install_postgres_v24_immutability(conn) -> None:
    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION sentinelx_prevent_v24_mutation()
            RETURNS TRIGGER AS $$
            DECLARE
                tbl_owner TEXT;
                is_privileged BOOLEAN := FALSE;
            BEGIN
                SELECT tableowner INTO tbl_owner
                FROM pg_tables
                WHERE schemaname = current_schema() AND tablename = 'experiment_evidence_snapshots';

                is_privileged := (
                    EXISTS (SELECT 1 FROM pg_roles WHERE rolname = session_user AND rolsuper)
                    OR (tbl_owner IS NOT NULL AND pg_has_role(session_user, tbl_owner, 'MEMBER'))
                    OR (
                        EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_admin')
                        AND pg_has_role(session_user, 'sentinelx_admin', 'MEMBER')
                    )
                );

                IF is_privileged AND current_setting('sentinelx.allow_retention_purge', true) = 'on' THEN
                    RETURN COALESCE(NEW, OLD);
                END IF;

                IF TG_OP = 'TRUNCATE' THEN
                    RAISE EXCEPTION 'immutable_v24_truncate_blocked';
                END IF;

                IF TG_TABLE_NAME = 'experiment_evidence_snapshots' THEN
                    RAISE EXCEPTION 'immutable_v24_evidence_snapshot';
                ELSIF TG_TABLE_NAME = 'experiment_claim_records' THEN
                    IF OLD.claim_content_sha256 IS NOT NULL THEN
                        RAISE EXCEPTION 'immutable_v24_claim_record';
                    END IF;
                ELSIF TG_TABLE_NAME = 'experiment_runs' THEN
                    IF EXISTS (
                        SELECT 1 FROM experiment_run_manifests m WHERE m.run_id = OLD.id AND m.evidence_schema_version = 'v2.4'
                    ) THEN
                        RAISE EXCEPTION 'immutable_v24_run_cascade_blocked';
                    END IF;
                END IF;
                RETURN COALESCE(NEW, OLD);
            END;
            $$ LANGUAGE plpgsql;
            """
        )
    )
    for tbl, trg, trunc_trg in (
        ("experiment_evidence_snapshots", "trg_pg_evidence_snapshots_immutable", "trg_pg_evidence_snapshots_no_truncate"),
        ("experiment_claim_records", "trg_pg_claim_records_v24_immutable", "trg_pg_claim_records_no_truncate"),
    ):
        conn.execute(text(f"DROP TRIGGER IF EXISTS {trg} ON {tbl};"))
        conn.execute(
            text(
                f"CREATE TRIGGER {trg} BEFORE UPDATE OR DELETE ON {tbl} "
                f"FOR EACH ROW EXECUTE FUNCTION sentinelx_prevent_v24_mutation();"
            )
        )
        conn.execute(text(f"DROP TRIGGER IF EXISTS {trunc_trg} ON {tbl};"))
        conn.execute(
            text(
                f"CREATE TRIGGER {trunc_trg} BEFORE TRUNCATE ON {tbl} "
                f"FOR EACH STATEMENT EXECUTE FUNCTION sentinelx_prevent_v24_mutation();"
            )
        )

    conn.execute(text("DROP TRIGGER IF EXISTS trg_pg_experiment_runs_v24_no_delete ON experiment_runs;"))
    conn.execute(
        text(
            "CREATE TRIGGER trg_pg_experiment_runs_v24_no_delete BEFORE DELETE ON experiment_runs "
            "FOR EACH ROW EXECUTE FUNCTION sentinelx_prevent_v24_mutation();"
        )
    )
    conn.execute(text("DROP TRIGGER IF EXISTS trg_pg_experiment_runs_no_truncate ON experiment_runs;"))
    conn.execute(
        text(
            "CREATE TRIGGER trg_pg_experiment_runs_no_truncate BEFORE TRUNCATE ON experiment_runs "
            "FOR EACH STATEMENT EXECUTE FUNCTION sentinelx_prevent_v24_mutation();"
        )
    )

    conn.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION sentinelx_authorized_purge_v24_run(p_run_id VARCHAR(36))
            RETURNS VOID
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                tbl_owner TEXT;
            BEGIN
                SELECT tableowner INTO tbl_owner
                FROM pg_tables
                WHERE schemaname = 'public' AND tablename = 'experiment_evidence_snapshots';

                IF NOT (
                    EXISTS (SELECT 1 FROM pg_roles WHERE rolname = session_user AND rolsuper)
                    OR (tbl_owner IS NOT NULL AND pg_has_role(session_user, tbl_owner, 'MEMBER'))
                    OR (
                        EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_admin')
                        AND pg_has_role(session_user, 'sentinelx_admin', 'MEMBER')
                    )
                ) THEN
                    RAISE EXCEPTION 'unauthorized_v24_retention_purge';
                END IF;

                PERFORM set_config('sentinelx.allow_retention_purge', 'on', true);
                DELETE FROM public.experiment_evidence_snapshots WHERE run_id = p_run_id;
                DELETE FROM public.experiment_claim_records WHERE run_id = p_run_id;
                DELETE FROM public.experiment_runs WHERE id = p_run_id;
            END;
            $$;
            """
        )
    )
    conn.execute(text("REVOKE ALL ON FUNCTION sentinelx_authorized_purge_v24_run(VARCHAR) FROM PUBLIC;"))
    conn.execute(
        text(
            """
            DO $$
            BEGIN
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_app') THEN
                    REVOKE UPDATE, DELETE, TRUNCATE ON experiment_evidence_snapshots, experiment_claim_records, experiment_runs, experiment_run_manifests FROM sentinelx_app;
                    REVOKE ALL ON FUNCTION sentinelx_authorized_purge_v24_run(VARCHAR) FROM sentinelx_app;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinelx_admin') THEN
                    GRANT EXECUTE ON FUNCTION sentinelx_authorized_purge_v24_run(VARCHAR) TO sentinelx_admin;
                END IF;
            END
            $$;
            """
        )
    )


def ensure_v24_schema(engine: Engine) -> dict[str, str]:
    """
    Safely apply v2.4 evidence snapshot table, nullable v2.4 columns on manifests/claims,
    and SQLite/PostgreSQL immutability triggers without altering historical records.
    """
    status = ensure_v23_schema(engine)
    insp = inspect(engine)
    tables = set(insp.get_table_names())
    is_pg = engine.dialect.name == "postgresql"
    ts_type = "TIMESTAMP WITH TIME ZONE" if is_pg else "DATETIME"
    json_type = "JSONB" if is_pg else "JSON"

    with engine.begin() as conn:
        if "experiment_evidence_snapshots" not in tables:
            conn.execute(
                text(
                    "CREATE TABLE IF NOT EXISTS experiment_evidence_snapshots ("
                    "id VARCHAR(36) PRIMARY KEY, "
                    "run_id VARCHAR(36) NOT NULL REFERENCES experiment_runs(id) ON DELETE CASCADE, "
                    "evidence_scope VARCHAR(32) NOT NULL, "
                    "scope_key VARCHAR(64) NOT NULL, "
                    "scenario_code VARCHAR(32), "
                    "dataset_id VARCHAR(36), "
                    "evidence_id VARCHAR(64) NOT NULL, "
                    f"event_timestamp {ts_type}, "
                    "source_provenance VARCHAR(64) NOT NULL, "
                    "raw_payload TEXT NOT NULL, "
                    f"normalized_fields {json_type} NOT NULL, "
                    f"channel_b_snapshot {json_type} NOT NULL, "
                    f"provenance_metadata {json_type} NOT NULL, "
                    "content_sha256 VARCHAR(64) NOT NULL, "
                    f"created_at {ts_type} NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_run_evidence_scope_key_id "
                    "ON experiment_evidence_snapshots (run_id, evidence_scope, scope_key, evidence_id)"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_experiment_evidence_snapshots_run_id "
                    "ON experiment_evidence_snapshots (run_id)"
                )
            )
            status["experiment_evidence_snapshots"] = "created"
        else:
            status["experiment_evidence_snapshots"] = "already_present"

        if "experiment_claim_records" in tables:
            cols = {c["name"] for c in insp.get_columns("experiment_claim_records")}
            added_c = []
            for cname, ctype in (
                ("scope_key", "VARCHAR(64)"),
                ("structured_assertion_source", "VARCHAR(32)"),
                ("assertion_results_json", json_type),
                ("heuristic_score", "DOUBLE PRECISION" if is_pg else "FLOAT"),
                ("calibrated_probability", "DOUBLE PRECISION" if is_pg else "FLOAT"),
                ("raw_llm_output_valid", "BOOLEAN"),
                ("parse_errors", json_type),
                ("claim_content_sha256", "VARCHAR(64)"),
            ):
                if cname not in cols:
                    conn.execute(text(f"ALTER TABLE experiment_claim_records ADD COLUMN {cname} {ctype}"))
                    added_c.append(cname)
            status["experiment_claim_records_v24"] = f"added:{','.join(added_c)}" if added_c else "already_present"

        if "experiment_run_manifests" in tables:
            cols = {c["name"] for c in insp.get_columns("experiment_run_manifests")}
            added_m = []
            for cname, ctype in (
                ("verifier_version", "VARCHAR(32)"),
                ("evidence_schema_version", "VARCHAR(32)"),
                ("evidence_merkle_root", "VARCHAR(64)"),
                ("claims_merkle_root", "VARCHAR(64)"),
                ("run_merkle_root", "VARCHAR(64)"),
                ("anchor_status", "VARCHAR(32)"),
                ("anchor_error", "TEXT"),
                ("anchored_at", ts_type),
            ):
                if cname not in cols:
                    conn.execute(text(f"ALTER TABLE experiment_run_manifests ADD COLUMN {cname} {ctype}"))
                    added_m.append(cname)
            status["experiment_run_manifests_v24"] = f"added:{','.join(added_m)}" if added_m else "already_present"

        if engine.dialect.name == "sqlite":
            _install_sqlite_v24_immutability_triggers(conn)
            status["immutability_triggers"] = "sqlite_installed"
        elif is_pg:
            _install_postgres_v24_immutability(conn)
            status["immutability_triggers"] = "postgresql_installed"

    return status


def purge_v24_run_with_tombstone(engine: Engine, run_id: str, reason: str, tombstone_fn) -> None:
    """
    Privileged retention purge for v2.4 runs: writes an external tombstone anchor first,
    then safely deletes the run under controlled trigger/session guard.
    """
    tombstone_fn(run_id, reason)
    with engine.begin() as conn:
        if engine.dialect.name == "sqlite":
            for trg in (
                "trg_evidence_snapshots_no_delete",
                "trg_claim_records_v24_no_delete",
                "trg_experiment_runs_v24_no_delete",
            ):
                conn.execute(text(f"DROP TRIGGER IF EXISTS {trg}"))
            try:
                conn.execute(text("DELETE FROM experiment_evidence_snapshots WHERE run_id = :rid"), {"rid": run_id})
                conn.execute(text("DELETE FROM experiment_claim_records WHERE run_id = :rid"), {"rid": run_id})
                conn.execute(text("DELETE FROM experiment_runs WHERE id = :rid"), {"rid": run_id})
            finally:
                _install_sqlite_v24_immutability_triggers(conn)
        elif engine.dialect.name == "postgresql":
            conn.execute(text("SELECT sentinelx_authorized_purge_v24_run(:rid)"), {"rid": run_id})
