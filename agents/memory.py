"""Lightweight JSON-backed persistent memory for Package Patrol.

Stores three things across runs with zero external database dependencies:
1. quarantined_packages: Packages previously caught touching canary/secret files or network.
2. known_fixes: Verified (package_name, error_signature) -> winning strategy mappings.
3. run_history: Audit trail of recent runs and outcomes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


def _utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _empty_store() -> dict[str, Any]:
    """Return a clean default memory structure."""
    return {
        "schema_version": 1,
        "quarantined_packages": {},
        "known_fixes": {},
        "run_history": [],
    }


class PatrolMemory:
    """Simple, deterministic persistent memory backed by a local JSON file."""

    def __init__(self, store_path: str | Path = "data/memory_store.json") -> None:
        self.store_path = Path(store_path)

    def _load(self) -> dict[str, Any]:
        """Load memory from disk, returning an empty store if missing or corrupted."""
        if not self.store_path.exists():
            return _empty_store()
        try:
            raw = json.loads(self.store_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return _empty_store()
            store = _empty_store()
            store["quarantined_packages"] = (
                raw.get("quarantined_packages")
                if isinstance(raw.get("quarantined_packages"), dict)
                else {}
            )
            store["known_fixes"] = (
                raw.get("known_fixes")
                if isinstance(raw.get("known_fixes"), dict)
                else {}
            )
            store["run_history"] = (
                raw.get("run_history")
                if isinstance(raw.get("run_history"), list)
                else []
            )
            return store
        except (OSError, json.JSONDecodeError):
            return _empty_store()

    def _save(self, store: dict[str, Any]) -> None:
        """Persist memory dictionary to disk."""
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self.store_path.write_text(
            json.dumps(store, indent=2, sort_keys=True),
            encoding="utf-8",
        )

    # --- 1. Quarantined Packages ---

    def record_quarantine(
        self,
        package_name: str,
        package_version: str,
        reason: str,
        evidence: list[str] | None = None,
    ) -> dict[str, Any]:
        """Remember a dangerous package version so future runs block it immediately."""
        store = self._load()
        key = f"{package_name.strip().lower()}=={package_version.strip()}"
        entry = {
            "package_name": package_name.strip().lower(),
            "package_version": package_version.strip(),
            "reason": reason.strip(),
            "evidence": list(evidence or []),
            "recorded_at": _utc_now_iso(),
        }
        store["quarantined_packages"][key] = entry
        self._save(store)
        return entry

    def is_quarantined(
        self,
        package_name: str,
        package_version: str,
    ) -> dict[str, Any] | None:
        """Return quarantine record if this package version was flagged before, else None."""
        store = self._load()
        key = f"{package_name.strip().lower()}=={package_version.strip()}"
        record = store["quarantined_packages"].get(key)
        return record if isinstance(record, dict) else None

    # --- 2. Known Fixes ---

    def record_fix(
        self,
        package_name: str,
        error_signature: str,
        strategy: str,
        target_version: str | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        """Save or update a verified fix for a (package, error_signature) pair."""
        store = self._load()
        key = f"{package_name.strip().lower()}::{error_signature.strip()}"
        existing = store["known_fixes"].get(key)
        success_count = int(existing.get("success_count", 0)) + 1 if isinstance(existing, dict) else 1

        entry = {
            "package_name": package_name.strip().lower(),
            "error_signature": error_signature.strip(),
            "strategy": strategy.strip().lower(),
            "target_version": target_version,
            "notes": notes.strip(),
            "success_count": success_count,
            "last_verified_at": _utc_now_iso(),
        }
        store["known_fixes"][key] = entry
        self._save(store)
        return entry

    def lookup_fix(
        self,
        package_name: str,
        error_signature: str,
    ) -> dict[str, Any] | None:
        """Look up a previously verified fix for this package and error signature."""
        store = self._load()
        key = f"{package_name.strip().lower()}::{error_signature.strip()}"
        record = store["known_fixes"].get(key)
        return record if isinstance(record, dict) else None

    # --- 3. Run History ---

    def record_run(
        self,
        run_id: str,
        status: str,
        error_class: str,
        winner: str | None = None,
        stop_reason: str | None = None,
        max_history: int = 50,
    ) -> dict[str, Any]:
        """Append a compact run summary to persistent history."""
        store = self._load()
        entry = {
            "run_id": run_id,
            "status": status,
            "error_class": error_class,
            "winner": winner,
            "stop_reason": stop_reason,
            "recorded_at": _utc_now_iso(),
        }
        store["run_history"].append(entry)
        store["run_history"] = store["run_history"][-max_history:]
        self._save(store)
        return entry

    def get_recent_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        """Return the most recent run summaries (newest first)."""
        store = self._load()
        runs = store["run_history"][-limit:]
        return list(reversed(runs))