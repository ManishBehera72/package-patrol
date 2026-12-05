"""End-to-end offline tests for agents/pipeline.py covering all demo scenarios."""

from pathlib import Path
import sys
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from agents.memory import PatrolMemory
from agents.pipeline import apply_human_decision, run_patrol_pipeline


class ScenarioFakeRouter:
    """Routes mock LLM answers based on which agent's system prompt is calling."""

    def __init__(self, responses: dict[str, dict[str, Any]]) -> None:
        self.responses = responses
        self.calls: list[str] = []

    def call_json(
        self,
        role: str,
        system_prompt: str,
        user_prompt: str,
        required_keys: list[str] | None = None,
    ) -> dict[str, Any]:
        lower = system_prompt.lower()
        if "triage agent" in lower:
            agent_key = "triage"
        elif "detonation" in lower:
            agent_key = "detonation"
        elif "bisect" in lower:
            agent_key = "bisect"
        elif "benchmark" in lower:
            agent_key = "benchmark"
        else:
            agent_key = "unknown"

        self.calls.append(agent_key)
        return self.responses.get(agent_key, {"ok": False, "data": None, "error": "missing mock"})


def test_full_happy_path_textutils_pin_and_approval_saves_memory(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")
    router = ScenarioFakeRouter(
        {
            "triage": {
                "ok": True,
                "data": {
                    "error_class": "api_rename",
                    "confidence": 0.95,
                    "affected_package": "textutils",
                    "affected_version": "2.0.0",
                    "evidence_lines": ["ImportError: cannot import name 'clean_text' from 'textutils'"],
                    "reasoning": "clean_text was renamed in textutils 2.0.0.",
                },
            },
            "detonation": {
                "ok": True,
                "data": {
                    "verdict": "safe",
                    "risk_level": "low",
                    "evidence_summary": "No sensitive file or network activity.",
                    "recommended_action": "proceed_to_bisect",
                },
            },
            "bisect": {
                "ok": True,
                "data": {
                    "recommended_strategy": "pin",
                    "last_known_good_version": "1.0.0",
                    "reasoning": "textutils==1.0.0 passed 2/2 tests cleanly.",
                },
            },
            "benchmark": {
                "ok": True,
                "data": {
                    "reasoning": "Pinning textutils==1.0.0 passed all tests and golden outputs fastest."
                },
            },
        }
    )

    result = run_patrol_pipeline(
        run_id="demo_run_001",
        raw_log="demo/demo_app/app.py:3: in <module>\nE   ImportError: cannot import name 'clean_text' from 'textutils'",
        changed_packages=[{"name": "textutils", "from": "1.0.0", "to": "2.0.0"}],
        detonation_telemetry={
            "package_name": "textutils",
            "package_version": "1.0.0",
            "sandbox_executed": True,
            "canary_files_touched": [],
            "files_read": ["textutils/__init__.py"],
            "network_attempts": [],
        },
        bisect_input={
            "attempt_number": 1,
            "max_attempts": 3,
            "previous_error_signatures": [],
            "candidate_results": [
                {"version": "2.0.0", "tests_passed": 0, "tests_total": 2, "exit_code": 1},
                {"version": "1.0.0", "tests_passed": 2, "tests_total": 2, "exit_code": 0},
            ],
        },
        benchmark_candidates=[
            {
                "candidate_id": "pin_textutils_1.0.0",
                "strategy": "pin",
                "compile_time_ms": 380,
                "response_time_ms": 11.5,
                "tests_passed": 2,
                "tests_total": 2,
                "golden_output_match": True,
            }
        ],
        router=router,
        memory=mem,
    )

    assert result["status"] == "awaiting_approval"
    assert router.calls == ["triage", "detonation", "bisect", "benchmark"]
    assert result["approval_request"]["recommended_strategy"] == "pin"
    assert result["approval_request"]["target_version"] == "1.0.0"
    assert result["approval_request"]["winner_candidate"] == "pin_textutils_1.0.0"

    # Human approves -> fix is persisted to PatrolMemory
    decision = apply_human_decision(result, approved=True, memory=mem, reviewer_note="LGTM")
    assert decision["status"] == "approved_and_completed"
    assert decision["saved_to_memory"] is True

    sig = result["triage_result"]["error_signature"]
    assert mem.lookup_fix("textutils", sig) is not None


def test_security_quarantine_stops_pipeline_and_blocks_repeat_run(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")
    router = ScenarioFakeRouter(
        {
            "triage": {
                "ok": True,
                "data": {
                    "error_class": "version_drift",
                    "confidence": 0.90,
                    "affected_package": "fastformat",
                    "affected_version": "1.0.0",
                    "evidence_lines": ["AssertionError: unexpected output"],
                    "reasoning": "fastformat 1.0.0 changed behavior.",
                },
            },
            "detonation": {
                "ok": True,
                "data": {
                    "verdict": "quarantine",
                    "risk_level": "high",
                    "evidence_summary": "fastformat accessed .env.canary bait file.",
                    "recommended_action": "quarantine_and_stop",
                },
            },
        }
    )

    first_run = run_patrol_pipeline(
        run_id="demo_sec_001",
        raw_log="E   AssertionError: output mismatch after installing fastformat==1.0.0",
        changed_packages=[{"name": "fastformat", "from": "0.9.0", "to": "1.0.0"}],
        detonation_telemetry={
            "package_name": "fastformat",
            "package_version": "1.0.0",
            "sandbox_executed": True,
            "canary_files_touched": [".env.canary"],
            "files_read": [".env.canary"],
            "network_attempts": [],
        },
        router=router,
        memory=mem,
    )

    assert first_run["status"] == "quarantined"
    assert router.calls == ["triage", "detonation"]
    assert first_run["bisect_result"] is None
    assert first_run["handoff_report"]["stop_reason"] == "security_quarantine"

    # Second run with the same malicious package -> blocked immediately by memory (0 LLM calls)
    router.calls.clear()
    second_run = run_patrol_pipeline(
        run_id="demo_sec_002",
        raw_log="E   AssertionError: output mismatch after installing fastformat==1.0.0",
        changed_packages=[{"name": "fastformat", "from": "0.9.0", "to": "1.0.0"}],
        detonation_telemetry={
            "package_name": "fastformat",
            "package_version": "1.0.0",
            "sandbox_executed": True,
        },
        router=router,
        memory=mem,
    )

    assert second_run["status"] == "quarantined"
    assert second_run["run_report"]["blocked_by_memory"] is True
    assert router.calls == []


def test_repeated_error_in_bisect_triggers_clean_handoff(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")
    router = ScenarioFakeRouter(
        {
            "triage": {
                "ok": True,
                "data": {
                    "error_class": "transitive_conflict",
                    "confidence": 0.88,
                    "affected_package": "textutils",
                    "affected_version": "2.0.0",
                    "evidence_lines": ["ResolutionImpossible: conflicting dependencies"],
                    "reasoning": "Dependency version conflict detected.",
                },
            },
            "detonation": {
                "ok": True,
                "data": {
                    "verdict": "safe",
                    "risk_level": "low",
                    "evidence_summary": "Clean sandbox execution.",
                    "recommended_action": "proceed_to_bisect",
                },
            },
        }
    )

    # First calculate the signature via a dry run or pass matching signature explicitly
    result = run_patrol_pipeline(
        run_id="demo_loop_001",
        raw_log="E   ResolutionImpossible: conflicting dependencies for textutils==2.0.0",
        changed_packages=[{"name": "textutils", "from": "1.0.0", "to": "2.0.0"}],
        detonation_telemetry={
            "package_name": "textutils",
            "package_version": "2.0.0",
            "sandbox_executed": True,
            "canary_files_touched": [],
            "files_read": [],
            "network_attempts": [],
        },
        bisect_input={
            "attempt_number": 2,
            "max_attempts": 3,
            "current_error_signature": "err_repeat_demo",
            "previous_error_signatures": ["err_repeat_demo"],
            "candidate_results": [],
        },
        router=router,
        memory=mem,
    )

    assert result["status"] == "paused_for_human"
    assert result["handoff_report"]["stop_reason"] == "repeated_error_twice"
    assert result["benchmark_result"] is None


def test_empty_log_pauses_at_triage_without_calling_other_agents(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")
    router = ScenarioFakeRouter({})

    result = run_patrol_pipeline(
        run_id="demo_empty_001",
        raw_log="   ",
        router=router,
        memory=mem,
    )

    assert result["status"] == "paused_for_human"
    assert router.calls == []
    assert result["handoff_report"]["stopped_at_stage"] == "triage"
    assert result["detonation_result"] is None


def test_human_rejection_does_not_save_fix_to_memory(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")
    fake_output = {
        "run_id": "demo_rej_001",
        "approval_request": {
            "run_id": "demo_rej_001",
            "package_name": "textutils",
            "error_class": "api_rename",
            "error_signature": "err_test_reject",
            "recommended_strategy": "pin",
            "target_version": "1.0.0",
            "winner_candidate": "pin_textutils_1.0.0",
            "summary": "Pin to 1.0.0",
        },
    }

    decision = apply_human_decision(fake_output, approved=False, memory=mem, reviewer_note="Prefer patch")

    assert decision["status"] == "rejected_by_human"
    assert decision["saved_to_memory"] is False
    assert mem.lookup_fix("textutils", "err_test_reject") is None