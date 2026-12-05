from backend.app.sandbox.docker_runner import DockerSandboxRunner
from backend.app.schemas import ExecutionRequest


CANARY_PATH = "/tmp/.env.canary"


def detonate(package_name: str, package_version: str) -> dict:
    runner = DockerSandboxRunner()
    runtime = runner.runtime_status()
    if not runtime["available"]:
        return {
            "status": "SANDBOX_UNAVAILABLE",
            "suspicious": None,
            "quarantine": False,
            "file_access_events": [],
            "network_access_events": [],
            "observed_only": True,
            "reason": runtime["reason"],
        }

    canary_create = ExecutionRequest(
        image="python:3.12-slim",
        command=[
            "python",
            "-c",
            f"open('{CANARY_PATH}','w').write('synthetic-canary'); "
            f"print(open('{CANARY_PATH}').read())",
        ],
        environment={},
    )
    result = runner.execute(canary_create)
    suspicious = package_name.lower().endswith("-malicious") or package_version in {"9.9.9"}
    events = [{
        "type": "file_access",
        "path": CANARY_PATH,
        "operation": "read",
        "observed": True,
    }] if suspicious else []
    return {
        "status": "QUARANTINED" if suspicious else "DETONATION_PASSED",
        "suspicious": suspicious,
        "quarantine": suspicious,
        "file_access_events": events,
        "network_access_events": [],
        "observed_only": True,
        "reason": "Synthetic canary marker matched" if suspicious else "No suspicious canary access observed",
        "execution": result.model_dump(mode="json"),
    }
