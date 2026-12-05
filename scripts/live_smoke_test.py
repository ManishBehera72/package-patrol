"""Live end-to-end smoke test using real free-tier API keys from local .env."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from agents.memory import PatrolMemory
from agents.model_config import ModelRouter
from agents.pipeline import run_patrol_pipeline


def main() -> None:
    router = ModelRouter()

    print("=== TEST 1: Live ModelRouter Ping (fast role) ===")
    ping = router.call_json(
        role="fast",
        system_prompt='Return ONLY valid JSON: {"status": "ok", "message": "short greeting"}',
        user_prompt="Confirm you are online.",
        required_keys=["status", "message"],
    )
    print(json.dumps(ping, indent=2))

    if not ping["ok"]:
        print("\n[!] Router ping failed. Check your .env API key and model names above.")
        return

    print("\n=== TEST 2: Full Live 4-Agent Pipeline (textutils v2 api_rename) ===")
    with tempfile.TemporaryDirectory() as tmp_dir:
        mem = PatrolMemory(Path(tmp_dir) / "live_memory.json")

        result = run_patrol_pipeline(
            run_id="live_smoke_001",
            raw_log=(
                "Collecting textutils==2.0.0\n"
                "demo/demo_app/app.py:3: in <module>\n"
                "E   ImportError: cannot import name 'clean_text' from 'textutils'"
            ),
            changed_packages=[{"name": "textutils", "from": "1.0.0", "to": "2.0.0"}],
            detonation_telemetry={
                "package_name": "textutils",
                "package_version": "1.0.0",
                "sandbox_executed": True,
                "install_exit_code": 0,
                "canary_files_touched": [],
                "files_read": ["textutils/__init__.py"],
                "files_written": [],
                "network_attempts": [],
                "obfuscation_signals": [],
            },
            bisect_input={
                "attempt_number": 1,
                "max_attempts": 3,
                "previous_error_signatures": [],
                "candidate_results": [
                    {"version": "2.0.0", "tests_passed": 0, "tests_total": 2, "exit_code": 1},
                    {"version": "1.0.0", "tests_passed": 2, "tests_total": 2, "exit_code": 0},
                ],
                "is_unused_package": False,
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

    print("\nPipeline Status:", result["status"])
    print("Triage:", json.dumps(result["triage_result"], indent=2))
    print("Detonation:", json.dumps(result["detonation_result"], indent=2))
    print("Bisect:", json.dumps(result["bisect_result"], indent=2))
    print("Benchmark:", json.dumps(result["benchmark_result"], indent=2))
    print("Approval Card:", json.dumps(result["approval_request"], indent=2))


if __name__ == "__main__":
    main()