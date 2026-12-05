"""End-to-end integration orchestrator for Package Patrol.

Connects Persistent Memory, Triage, Detonation, Bisect, and Benchmark into one
contract-valid pipeline entry point for Backend and Frontend.
"""

from __future__ import annotations

from typing import Any

from agents.benchmark_agent import run_benchmark_analysis
from agents.bisect_agent import run_bisect_analysis
from agents.detonation_agent import run_detonation_analysis
from agents.memory import PatrolMemory
from agents.model_config import ModelRouter
from agents.triage_agent import run_triage


def _extract_target_package(
    changed_packages: list[dict[str, Any]] | None,
    detonation_telemetry: dict[str, Any] | None,
) -> tuple[str | None, str | None]:
    """Identify target (package_name, package_version) from supplied run inputs."""
    if isinstance(detonation_telemetry, dict):
        name = detonation_telemetry.get("package_name")
        version = detonation_telemetry.get("package_version")
        if name and version:
            return str(name), str(version)

    if changed_packages:
        first = changed_packages[0]
        name = first.get("name")
        version = first.get("to") or first.get("version")
        if name and version:
            return str(name), str(version)

    return None, None


def _build_handoff_report(
    run_id: str,
    stage: str,
    stop_reason: str,
    summary: str,
    next_human_steps: list[str],
    package_name: str | None = None,
    error_signature: str | None = None,
) -> dict[str, Any]:
    """Build a structured handoff report matching contracts/handoff_report.json."""
    return {
        "run_id": run_id,
        "stopped_at_stage": stage,
        "stop_reason": stop_reason,
        "package_name": package_name,
        "error_signature": error_signature,
        "summary": summary,
        "next_human_steps": next_human_steps,
    }


def _build_run_report(
    run_id: str,
    status: str,
    error_class: str,
    package_name: str | None,
    winner_candidate: str | None,
    stop_reason: str | None,
    blocked_by_memory: bool = False,
) -> dict[str, Any]:
    """Build a compact run summary matching contracts/run_report.json."""
    return {
        "run_id": run_id,
        "status": status,
        "error_class": error_class,
        "package_name": package_name,
        "winner_candidate": winner_candidate,
        "stop_reason": stop_reason,
        "blocked_by_memory": blocked_by_memory,
    }


def run_patrol_pipeline(
    run_id: str,
    raw_log: str | None,
    changed_packages: list[dict[str, Any]] | None = None,
    detonation_telemetry: dict[str, Any] | None = None,
    bisect_input: dict[str, Any] | None = None,
    benchmark_candidates: list[dict[str, Any]] | None = None,
    router: Any = None,
    memory: PatrolMemory | None = None,
) -> dict[str, Any]:
    """Run the full Package Patrol multi-agent pipeline and return all stage outputs."""
    active_router = router or ModelRouter()
    active_memory = memory or PatrolMemory()

    target_pkg, target_ver = _extract_target_package(changed_packages, detonation_telemetry)

    # Stage 0: Fast memory quarantine block (prevents re-processing known threats)
    if target_pkg and target_ver:
        prior_quarantine = active_memory.is_quarantined(target_pkg, target_ver)
        if prior_quarantine is not None:
            summary = (
                f"Blocked immediately from persistent memory: {target_pkg}=={target_ver} "
                f"was previously quarantined ({prior_quarantine['reason']})."
            )
            handoff = _build_handoff_report(
                run_id=run_id,
                stage="memory_precheck",
                stop_reason="previously_quarantined",
                summary=summary,
                next_human_steps=[
                    f"Do not install {target_pkg}=={target_ver}.",
                    "Review prior quarantine evidence and select a trusted alternative.",
                ],
                package_name=target_pkg,
            )
            run_report = _build_run_report(
                run_id=run_id,
                status="quarantined",
                error_class="security_block",
                package_name=target_pkg,
                winner_candidate=None,
                stop_reason="previously_quarantined",
                blocked_by_memory=True,
            )
            active_memory.record_run(
                run_id=run_id,
                status="quarantined",
                error_class="security_block",
                stop_reason="previously_quarantined",
            )
            return {
                "run_id": run_id,
                "status": "quarantined",
                "triage_result": None,
                "detonation_result": None,
                "bisect_result": None,
                "benchmark_result": None,
                "known_fix_hint": None,
                "approval_request": None,
                "handoff_report": handoff,
                "run_report": run_report,
            }

    # Stage 1: Triage Agent
    triage_result = run_triage(
        run_id=run_id,
        raw_log=raw_log,
        changed_packages=changed_packages,
        router=active_router,
    )
    pkg_name = triage_result.get("affected_package") or target_pkg
    error_sig = triage_result["error_signature"]
    error_class = triage_result["error_class"]

    known_fix_hint = (
        active_memory.lookup_fix(pkg_name, error_sig) if pkg_name else None
    )

    if triage_result["needs_human_review"]:
        handoff = _build_handoff_report(
            run_id=run_id,
            stage="triage",
            stop_reason="low_confidence_or_unknown_error",
            summary=triage_result["reasoning"],
            next_human_steps=[
                "Inspect the full raw build log saved by the compactor.",
                "Confirm the root cause before running automated recovery.",
            ],
            package_name=pkg_name,
            error_signature=error_sig,
        )
        run_report = _build_run_report(
            run_id=run_id,
            status="paused_for_human",
            error_class=error_class,
            package_name=pkg_name,
            winner_candidate=None,
            stop_reason="low_confidence_or_unknown_error",
        )
        active_memory.record_run(
            run_id=run_id,
            status="paused_for_human",
            error_class=error_class,
            stop_reason="low_confidence_or_unknown_error",
        )
        return {
            "run_id": run_id,
            "status": "paused_for_human",
            "triage_result": triage_result,
            "detonation_result": None,
            "bisect_result": None,
            "benchmark_result": None,
            "known_fix_hint": known_fix_hint,
            "approval_request": None,
            "handoff_report": handoff,
            "run_report": run_report,
        }

    # Stage 2: Detonation Agent
    detonation_result = run_detonation_analysis(
        run_id=run_id,
        telemetry=detonation_telemetry,
        router=active_router,
    )

    if detonation_result["verdict"] == "quarantine":
        active_memory.record_quarantine(
            package_name=detonation_result["package_name"],
            package_version=detonation_result["package_version"],
            reason=detonation_result["evidence_summary"],
            evidence=(
                detonation_result["suspicious_files"]
                + detonation_result["suspicious_network"]
            ),
        )
        handoff = _build_handoff_report(
            run_id=run_id,
            stage="detonation",
            stop_reason="security_quarantine",
            summary=detonation_result["evidence_summary"],
            next_human_steps=[
                f"Quarantine {detonation_result['package_name']}=={detonation_result['package_version']} immediately.",
                "Audit suspicious file/network evidence before installing any replacement.",
            ],
            package_name=detonation_result["package_name"],
            error_signature=error_sig,
        )
        run_report = _build_run_report(
            run_id=run_id,
            status="quarantined",
            error_class=error_class,
            package_name=detonation_result["package_name"],
            winner_candidate=None,
            stop_reason="security_quarantine",
        )
        active_memory.record_run(
            run_id=run_id,
            status="quarantined",
            error_class=error_class,
            stop_reason="security_quarantine",
        )
        return {
            "run_id": run_id,
            "status": "quarantined",
            "triage_result": triage_result,
            "detonation_result": detonation_result,
            "bisect_result": None,
            "benchmark_result": None,
            "known_fix_hint": known_fix_hint,
            "approval_request": None,
            "handoff_report": handoff,
            "run_report": run_report,
        }

    if detonation_result["verdict"] != "safe":
        handoff = _build_handoff_report(
            run_id=run_id,
            stage="detonation",
            stop_reason="detonation_needs_human_review",
            summary=detonation_result["evidence_summary"],
            next_human_steps=[
                "Verify sandbox execution telemetry for this package.",
                "Approve security clearance manually before continuing to bisect.",
            ],
            package_name=detonation_result["package_name"],
            error_signature=error_sig,
        )
        run_report = _build_run_report(
            run_id=run_id,
            status="paused_for_human",
            error_class=error_class,
            package_name=detonation_result["package_name"],
            winner_candidate=None,
            stop_reason="detonation_needs_human_review",
        )
        active_memory.record_run(
            run_id=run_id,
            status="paused_for_human",
            error_class=error_class,
            stop_reason="detonation_needs_human_review",
        )
        return {
            "run_id": run_id,
            "status": "paused_for_human",
            "triage_result": triage_result,
            "detonation_result": detonation_result,
            "bisect_result": None,
            "benchmark_result": None,
            "known_fix_hint": known_fix_hint,
            "approval_request": None,
            "handoff_report": handoff,
            "run_report": run_report,
        }

    # Stage 3: Bisect Agent
    effective_bisect_input = dict(bisect_input or {})
    effective_bisect_input.setdefault("package_name", pkg_name or "unknown")
    effective_bisect_input.setdefault("error_class", error_class)
    effective_bisect_input.setdefault("current_error_signature", error_sig)
    if known_fix_hint is not None:
        effective_bisect_input["known_fix_hint"] = known_fix_hint

    bisect_result = run_bisect_analysis(
        run_id=run_id,
        bisect_input=effective_bisect_input,
        router=active_router,
    )

    if bisect_result["recommended_strategy"] == "escalate":
        stop_reason = bisect_result.get("stop_reason") or "bisect_escalated"
        handoff = _build_handoff_report(
            run_id=run_id,
            stage="bisect",
            stop_reason=stop_reason,
            summary=bisect_result["reasoning"],
            next_human_steps=[
                "Review attempted versions and failing test logs.",
                "Apply a manual dependency pin or code fix.",
            ],
            package_name=bisect_result["package_name"],
            error_signature=error_sig,
        )
        run_report = _build_run_report(
            run_id=run_id,
            status="paused_for_human",
            error_class=error_class,
            package_name=bisect_result["package_name"],
            winner_candidate=None,
            stop_reason=stop_reason,
        )
        active_memory.record_run(
            run_id=run_id,
            status="paused_for_human",
            error_class=error_class,
            stop_reason=stop_reason,
        )
        return {
            "run_id": run_id,
            "status": "paused_for_human",
            "triage_result": triage_result,
            "detonation_result": detonation_result,
            "bisect_result": bisect_result,
            "benchmark_result": None,
            "known_fix_hint": known_fix_hint,
            "approval_request": None,
            "handoff_report": handoff,
            "run_report": run_report,
        }

    # Stage 4: Benchmark Agent
    benchmark_result = run_benchmark_analysis(
        run_id=run_id,
        candidates=benchmark_candidates,
        router=active_router,
    )

    approval_request = {
        "run_id": run_id,
        "status": "pending_human_approval",
        "requires_human_approval": True,
        "package_name": bisect_result["package_name"],
        "error_class": error_class,
        "error_signature": error_sig,
        "recommended_strategy": bisect_result["recommended_strategy"],
        "target_version": bisect_result["last_known_good_version"],
        "winner_candidate": benchmark_result["winner"],
        "sufficient_benchmark_evidence": benchmark_result["sufficient_evidence"],
        "memory_hint_used": known_fix_hint is not None,
        "summary": (
            benchmark_result["reasoning"]
            if benchmark_result["sufficient_evidence"]
            else bisect_result["reasoning"]
        ),
    }

    run_report = _build_run_report(
        run_id=run_id,
        status="awaiting_approval",
        error_class=error_class,
        package_name=bisect_result["package_name"],
        winner_candidate=benchmark_result["winner"],
        stop_reason=None,
    )
    active_memory.record_run(
        run_id=run_id,
        status="awaiting_approval",
        error_class=error_class,
        winner=benchmark_result["winner"],
    )

    return {
        "run_id": run_id,
        "status": "awaiting_approval",
        "triage_result": triage_result,
        "detonation_result": detonation_result,
        "bisect_result": bisect_result,
        "benchmark_result": benchmark_result,
        "known_fix_hint": known_fix_hint,
        "approval_request": approval_request,
        "handoff_report": None,
        "run_report": run_report,
    }


def apply_human_decision(
    pipeline_output: dict[str, Any],
    approved: bool,
    memory: PatrolMemory | None = None,
    reviewer_note: str = "",
) -> dict[str, Any]:
    """Record a human approve/reject decision and persist verified fixes on approval."""
    approval = pipeline_output.get("approval_request")
    if not isinstance(approval, dict):
        return {
            "run_id": pipeline_output.get("run_id"),
            "status": "no_pending_approval",
            "saved_to_memory": False,
            "reviewer_note": reviewer_note,
        }

    active_memory = memory or PatrolMemory()

    if not approved:
        active_memory.record_run(
            run_id=str(approval["run_id"]),
            status="rejected_by_human",
            error_class=str(approval["error_class"]),
            stop_reason="human_rejected",
        )
        return {
            "run_id": approval["run_id"],
            "status": "rejected_by_human",
            "saved_to_memory": False,
            "reviewer_note": reviewer_note,
        }

    saved_fix = active_memory.record_fix(
        package_name=str(approval["package_name"]),
        error_signature=str(approval["error_signature"]),
        strategy=str(approval["recommended_strategy"]),
        target_version=approval.get("target_version"),
        notes=reviewer_note or str(approval.get("summary", "")),
    )
    active_memory.record_run(
        run_id=str(approval["run_id"]),
        status="approved_and_completed",
        error_class=str(approval["error_class"]),
        winner=approval.get("winner_candidate"),
    )
    return {
        "run_id": approval["run_id"],
        "status": "approved_and_completed",
        "saved_to_memory": True,
        "saved_fix": saved_fix,
        "reviewer_note": reviewer_note,
    }