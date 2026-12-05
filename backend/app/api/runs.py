from fastapi import APIRouter, HTTPException

from backend.app.config import get_settings
from backend.app.dependencies import database
from backend.app.schemas import CreateRunRequest, RunReport
from backend.app.services.workflow import (
    create_run,
    get_attempts,
    get_run,
    transition_run,
)
from backend.app.services.detonation import detonate
from backend.app.services.bisect import bisect
from backend.app.services.benchmark import benchmark_candidate
from backend.app.services.approval import create_approval
from backend.app.schemas import RunState

router = APIRouter(prefix="/api/v1/runs", tags=["runs"])


@router.post("", status_code=201)
def start_run(request: CreateRunRequest):
    run = create_run(
        request.package_name,
        request.failing_version,
        request.original_version,
        request.project_snapshot,
    )
    run_id = run["run_id"]
    try:
        transition_run(run_id, RunState.TRIAGING)
        transition_run(run_id, RunState.TRIAGED)
        transition_run(run_id, RunState.DETONATING)
        detonation = detonate(request.package_name, request.failing_version)
        if detonation["suspicious"] is True:
            transition_run(run_id, RunState.QUARANTINED, {
                "detonation": detonation,
            })
        elif detonation["status"] == "SANDBOX_UNAVAILABLE":
            transition_run(run_id, RunState.FAILED, {
                "reason": "SANDBOX_UNAVAILABLE",
                "detonation": detonation,
            })
        else:
            transition_run(run_id, RunState.DETONATION_PASSED)
            transition_run(run_id, RunState.BISECTING)
            bisect_result = bisect(run_id, request.package_name, request.failing_version)
            run = get_run(run_id)
            if run["state"] == RunState.ESCALATED.value:
                return {
                    **run,
                    "detonation": detonation,
                    "bisect": bisect_result,
                }
            transition_run(run_id, RunState.BENCHMARKING)
            benchmark = benchmark_candidate(bisect_result["winner"] or request.failing_version)
            database.execute(
                "UPDATE runs SET updated_at=datetime('now') WHERE run_id=?",
                (run_id,),
            )
            if bisect_result["winner"]:
                create_approval(
                    run_id,
                    "pin",
                    f"Pin {request.package_name} to {bisect_result['winner']}",
                    {"winner": bisect_result["winner"], "benchmarks": [benchmark]},
                    "medium",
                )
                run = get_run(run_id)
                run["detonation"] = detonation
                run["bisect"] = bisect_result
                run["benchmark"] = benchmark
                return run
            transition_run(run_id, RunState.ESCALATED, {
                "stop_reason": "no_verified_winner",
            })
            run = get_run(run_id)
            run["detonation"] = detonation
            run["bisect"] = bisect_result
            return run
        run = get_run(run_id)
        run["detonation"] = detonation
        return run
    except (ValueError, KeyError) as error:
        raise HTTPException(status_code=409, detail=str(error))


@router.get("/{run_id}")
def read_run(run_id: str):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return run


@router.get("/{run_id}/events")
def read_events(run_id: str):
    if not get_run(run_id):
        raise HTTPException(status_code=404, detail="Run not found")
    rows = database.fetch_all(
        "SELECT * FROM events WHERE run_id=? ORDER BY id",
        (run_id,),
    )
    for row in rows:
        row["payload"] = database.loads(row["payload"])
    return rows


@router.get("/{run_id}/report")
def read_report(run_id: str):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    attempts = get_attempts(run_id)
    winner = next(
        (attempt["candidate_version"] for attempt in attempts if attempt["status"] == "PASS"),
        None,
    )
    next_action = {
        "AWAITING_APPROVAL": "human approval required",
        "ESCALATED": "human intervention required",
        "QUARANTINED": "do not execute package",
        "COMPLETED": "no further action",
    }.get(run["state"], "inspect run evidence")
    return RunReport(
        run_id=run_id,
        state=RunState(run["state"]),
        error_class="dependency compatibility" if attempts else None,
        attempts=attempts,
        winner=winner,
        benchmark_rows=[],
        next_action=next_action,
    )


@router.get("/{run_id}/handoff")
def read_handoff(run_id: str):
    run = get_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    if run["state"] not in {"ESCALATED", "QUARANTINED"}:
        raise HTTPException(status_code=409, detail="Run has not reached handoff")
    attempts = get_attempts(run_id)
    return {
        "run_id": run_id,
        "what_was_attempted": [
            f"{attempt['candidate_version']} -> {attempt['status']}"
            for attempt in attempts
        ],
        "key_log_lines": [
            line
            for attempt in attempts
            for line in attempt["log_lines"]
        ],
        "exact_question": (
            "Which dependency version or code change should be applied after Package Patrol stopped?"
        ),
        "stop_reason": "attempt_budget_or_repeated_error",
        "attempts": attempts,
    }
