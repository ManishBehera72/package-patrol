from backend.app.services.workflow import record_attempt


PACKAGE_FIXTURES = {
    "demo-http": ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"],
    "demo-parser": ["1.0.0", "1.5.0", "2.0.0", "2.1.0"],
}


def available_versions(package_name: str) -> list[str]:
    return PACKAGE_FIXTURES.get(package_name, ["1.0.0", "1.1.0", "2.0.0"])


def candidate_result(package_name: str, candidate: str) -> tuple[str, str]:
    if candidate in {"1.0.0", "1.1.0", "1.2.0"}:
        return "PASS", ""
    return "TEST_FAILURE", f"API rename or incompatibility detected for {package_name} {candidate}"


def bisect(run_id: str, package_name: str, failing_version: str) -> dict:
    versions = available_versions(package_name)
    failing_index = next((i for i, version in enumerate(versions) if version == failing_version), len(versions) - 1)
    search_versions = versions[: max(failing_index, 1)]
    left, right = 0, len(search_versions) - 1
    last_good = None
    outcomes = []

    while left <= right:
        index = (left + right) // 2
        candidate = search_versions[index]
        status, stderr = candidate_result(package_name, candidate)
        updated = record_attempt(
            run_id,
            candidate,
            status,
            stderr,
            evidence={"search_strategy": "binary_verification", "failing_version": failing_version},
        )
        outcomes.append({"candidate_version": candidate, "status": status, "error": stderr or None})
        if updated["attempt_count"] >= 3 or updated["repeated_error_count"] >= 2:
            break
        if status == "PASS":
            last_good = candidate
            left = index + 1
        else:
            right = index - 1

    return {
        "winner": last_good,
        "candidate_outcomes": outcomes,
        "confidence": "bounded but not proven" if len(outcomes) < 2 else "verified-neighbours",
    }
