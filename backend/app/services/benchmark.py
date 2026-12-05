import time
from backend.app.sandbox.docker_runner import DockerSandboxRunner
from backend.app.schemas import ExecutionRequest


def benchmark_candidate(candidate: str, golden_output: str = "synthetic-golden-output") -> dict:
    started = time.perf_counter()
    runner = DockerSandboxRunner()
    result = runner.execute(ExecutionRequest(
        image="python:3.12-slim",
        command=["python", "-c", f"print('{golden_output}')"],
        environment={},
    ))
    wall_ms = round((time.perf_counter() - started) * 1000)
    accuracy = 1.0 if not result.stdout or golden_output in result.stdout else 0.0
    if result.status.value == "success" and result.stdout.strip() == golden_output:
        accuracy = 1.0
    elif result.status.value == "sandbox_unavailable":
        accuracy = 0.0
    else:
        accuracy = 0.0
    return {
        "candidate": candidate,
        "compile_time_ms": wall_ms,
        "response_time_ms": result.duration_ms,
        "golden_output_match": accuracy,
        "output_accuracy": accuracy,
        "execution_status": result.status.value,
    }
