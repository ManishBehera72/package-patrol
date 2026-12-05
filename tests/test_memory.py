"""Offline unit tests for agents/memory.py."""

from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from agents.memory import PatrolMemory


def test_record_and_lookup_known_fix(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")

    mem.record_fix(
        package_name="textutils",
        error_signature="err_7f3a91c04b21",
        strategy="pin",
        target_version="1.0.0",
        notes="Pinned to 1.0.0 after clean_text rename in 2.0.0",
    )

    found = mem.lookup_fix("textutils", "err_7f3a91c04b21")
    assert found is not None
    assert found["strategy"] == "pin"
    assert found["target_version"] == "1.0.0"
    assert found["success_count"] == 1
    assert mem.lookup_fix("textutils", "err_unknown") is None


def test_updating_existing_fix_increments_success_count(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")

    mem.record_fix("textutils", "err_7f3a91c04b21", "pin", "1.0.0")
    updated = mem.record_fix("textutils", "err_7f3a91c04b21", "pin", "1.0.0")

    assert updated["success_count"] == 2


def test_record_and_check_quarantined_package(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")

    mem.record_quarantine(
        package_name="fastformat",
        package_version="1.0.0",
        reason="Accessed .env.canary during import",
        evidence=[".env.canary"],
    )

    flagged = mem.is_quarantined("fastformat", "1.0.0")
    assert flagged is not None
    assert ".env.canary" in flagged["evidence"]
    assert mem.is_quarantined("textutils", "1.0.0") is None


def test_record_and_list_recent_runs(tmp_path):
    mem = PatrolMemory(tmp_path / "memory.json")

    mem.record_run("run_001", "completed", "api_rename", winner="pin_textutils_1.0.0")
    mem.record_run("run_002", "paused_for_human", "transitive_conflict", stop_reason="repeated_error_twice")

    recent = mem.get_recent_runs(limit=5)
    assert len(recent) == 2
    assert recent[0]["run_id"] == "run_002"
    assert recent[1]["run_id"] == "run_001"


def test_handles_missing_or_corrupted_memory_file(tmp_path):
    bad_file = tmp_path / "corrupt.json"
    bad_file.write_text("{not valid json!!!", encoding="utf-8")

    mem = PatrolMemory(bad_file)
    assert mem.is_quarantined("fastformat", "1.0.0") is None
    assert mem.get_recent_runs() == []

    # Writing a new record recovers cleanly
    mem.record_fix("textutils", "err_1234567890ab", "pin", "1.0.0")
    assert mem.lookup_fix("textutils", "err_1234567890ab") is not None