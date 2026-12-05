from backend.app.sandbox.docker_runner import DockerSandboxRunner
from backend.app.schemas import ExecutionRequest


def test_unavailable_docker_never_falls_back_to_host():
    runner = DockerSandboxRunner()
    if runner.runtime_status()["available"]:
        return
    result = runner.execute(ExecutionRequest(
        command=["python", "-c", "print('test')"],
    ))
    assert result.status.value == "sandbox_unavailable"
    assert result.exit_code is None
    assert "SANDBOX_UNAVAILABLE" in result.stderr
