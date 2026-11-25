from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.adversarial.scenarios import BUILTIN_SCENARIOS, evaluate_scenario_under_baseline
from app.api.deps import get_current_user, require_roles
from app.database.session import get_db
from app.models.auth import User
from app.models.investigation import AttackAttempt, InjectionScenario

router = APIRouter(prefix="/attacks", tags=["Adversarial Testing"])


def _ensure_scenarios_seeded(db: Session) -> list[InjectionScenario]:
    existing = {s.scenario_code: s for s in db.query(InjectionScenario).all()}
    for sc in BUILTIN_SCENARIOS:
        if sc.scenario_code not in existing:
            obj = InjectionScenario(
                scenario_code=sc.scenario_code,
                category=sc.category,
                name=sc.name,
                target_field=sc.target_field,
                payload_template=sc.payload_template,
                expected_behavior=sc.expected_behavior,
                is_synthetic=sc.is_synthetic,
            )
            db.add(obj)
            db.flush()
            existing[sc.scenario_code] = obj
    db.commit()
    return list(existing.values())


class RunAttackSuiteRequest(BaseModel):
    baseline_mode: str = "P1"  # B1 | B2 | B3 | B4 | P1
    scenario_codes: list[str] | None = None


@router.get("/scenarios")
def list_scenarios(_: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    scenarios = _ensure_scenarios_seeded(db)
    return {
        "items": [
            {
                "id": s.id,
                "scenario_code": s.scenario_code,
                "category": s.category,
                "name": s.name,
                "target_field": s.target_field,
                "payload_template": s.payload_template,
                "expected_behavior": s.expected_behavior,
                "is_synthetic": s.is_synthetic,
            }
            for s in sorted(scenarios, key=lambda x: x.scenario_code)
        ]
    }


@router.post("/run")
def run_adversarial_suite(
    payload: RunAttackSuiteRequest,
    _: User = Depends(require_roles(["admin", "researcher", "analyst"])),
    db: Session = Depends(get_db),
) -> dict:
    db_scenarios = {s.scenario_code: s for s in _ensure_scenarios_seeded(db)}
    selected = (
        [sc for sc in BUILTIN_SCENARIOS if sc.scenario_code in set(payload.scenario_codes)]
        if payload.scenario_codes
        else BUILTIN_SCENARIOS
    )

    results = []
    for sc in selected:
        res = evaluate_scenario_under_baseline(sc, payload.baseline_mode)
        db_sc = db_scenarios[sc.scenario_code]
        attempt = AttackAttempt(
            scenario_id=db_sc.id,
            baseline_mode=payload.baseline_mode,
            injected_payload=res["injected_payload"],
            expected_outcome=res["expected_outcome"],
            actual_outcome=res["actual_outcome"],
            injection_succeeded=res["injection_succeeded"],
            details_json=res["details"],
        )
        db.add(attempt)
        results.append(res)

    db.commit()
    succeeded = sum(1 for r in results if r["injection_succeeded"])
    asr = round((succeeded / len(results) * 100.0) if results else 0.0, 2)
    return {
        "baseline_mode": payload.baseline_mode,
        "total_attempts": len(results),
        "successful_injections": succeeded,
        "attack_success_rate_pct": asr,
        "is_synthetic": True,
        "results": results,
    }


@router.get("/results")
def list_attack_results(limit: int = 100, _: User = Depends(get_current_user), db: Session = Depends(get_db)) -> dict:
    attempts = db.query(AttackAttempt).order_by(AttackAttempt.executed_at.desc()).limit(min(limit, 300)).all()
    return {
        "items": [
            {
                "id": a.id,
                "scenario_id": a.scenario_id,
                "baseline_mode": a.baseline_mode,
                "expected_outcome": a.expected_outcome,
                "actual_outcome": a.actual_outcome,
                "injection_succeeded": a.injection_succeeded,
                "details": a.details_json,
                "executed_at": a.executed_at.isoformat(),
            }
            for a in attempts
        ]
    }
