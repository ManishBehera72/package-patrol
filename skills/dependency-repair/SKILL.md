# Skill: Dependency Repair (`dependency-repair`)

## Purpose
Diagnose, security-check, recover from, and benchmark broken Python dependency upgrades using a deterministic, human-approved multi-agent workflow.

## Scope (Round 1)
- **Language:** Python only (`pip` / `pytest` / local synthetic packages).
- **Execution Boundary:** Backend owns all sandbox execution, package installation, AST checks, and test runs. Agents only analyze logs/telemetry and return contract-valid JSON.
- **Human Gate:** Every final code/dependency change requires explicit human approval (`contracts/approval_request.json`).

---

## Standard Workflow
1. **Compact & Fingerprint (`agents/compactor.py`)**
   - Strip noisy `pip`/`pytest` output, save the raw log for audit, and compute a deterministic `error_signature`.
2. **Memory Check (`agents/memory.py`)**
   - Check if the target package/version is already **quarantined** -> if yes, stop immediately.
   - Check if `(package_name, error_signature)` has a **known past fix** -> pass it as a hint to Bisect.
3. **Agent 1: Triage (`agents/triage_agent.py`)**
   - Classify the failure into `api_rename`, `version_drift`, `transitive_conflict`, `visibility_module_error`, or `unknown`.
   - Output matches `contracts/triage_result.json`.
   - If `confidence < 0.70` or `error_class == "unknown"`, set `needs_human_review: true` and pause.
4. **Agent 2: Detonation (`agents/detonation_agent.py`)**
   - Inspect Backend's isolated sandbox telemetry (`canary_files_touched`, `files_read`, `network_attempts`, `obfuscation_signals`).
   - Output matches `contracts/detonation_result.json`.
   - If `verdict == "quarantine"`, record the package in `memory.py` and **stop immediately**.
5. **Agent 3: Bisect (`agents/bisect_agent.py`)**
   - Evaluate Backend's version-test results in strict priority order:
     1. `pin` (newest version with `exit_code == 0` and `tests_passed == tests_total > 0`)
     2. `patch` (minimal call-site fix for API renames)
     3. `alternative` (safe replacement package)
     4. `remove` (only if Backend AST check confirms `is_unused_package: true` and tests stay green)
   - Output matches `contracts/bisect_result.json`.
6. **Agent 4: Benchmark (`agents/benchmark_agent.py`)**
   - Score working candidates on real Backend metrics: Output Accuracy (60 pts), Response Time (25 pts), and Compile/Install Time (15 pts).
   - Output matches `contracts/benchmark_result.json`.
7. **Approval & Memory Update**
   - Present `contracts/approval_request.json` to the human developer.
   - On completion, save the verified fix and run summary to `agents/memory.py` and emit `contracts/run_report.json`.

---

## Non-Negotiable Safety & Stop Rules
- **3-Attempt Limit:** Stop after 3 failed recovery attempts and emit `contracts/handoff_report.json`.
- **Repeated-Error Stop:** Stop immediately if the exact same `error_signature` occurs twice in one run.
- **Hard Security Override:** Any `.env.canary`, secret file, or unexpected network access forces `quarantine` regardless of LLM output.
- **No Fabricated Evidence:** Never mark a version verified without passing tests, and never pick a benchmark winner if metrics or golden-output checks are missing.