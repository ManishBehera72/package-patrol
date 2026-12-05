from fastapi import APIRouter, HTTPException

from backend.app.dependencies import database
from backend.app.services.bisect import PACKAGE_FIXTURES

router = APIRouter(prefix="/api/v1/mcp", tags=["mcp"])


def record_invocation(server: str, tool: str, arguments: dict, result: dict) -> None:
    from backend.app.services.workflow import utcnow
    database.execute(
        "INSERT INTO tool_invocations(server_name,tool_name,arguments,result,created_at) VALUES(?,?,?,?,?)",
        (server, tool, database.dumps(arguments), database.dumps(result), utcnow()),
    )


@router.get("/registry/tools")
def registry_tools():
    return {
        "mode": "SIMULATED",
        "tools": [
            "search_package",
            "get_package_metadata",
            "list_versions",
            "get_dependencies",
        ],
    }


@router.post("/registry/{tool_name}")
def call_registry(tool_name: str, arguments: dict):
    package = arguments.get("package_name", "")
    if tool_name == "search_package":
        result = {"mode": "SIMULATED", "packages": [name for name in PACKAGE_FIXTURES if name.startswith(package)]}
    elif tool_name == "get_package_metadata":
        result = {"mode": "SIMULATED", "package_name": package, "source": "synthetic fixture"}
    elif tool_name == "list_versions":
        result = {"mode": "SIMULATED", "package_name": package, "versions": PACKAGE_FIXTURES.get(package, [])}
    elif tool_name == "get_dependencies":
        result = {"mode": "SIMULATED", "package_name": package, "dependencies": {"demo-core": ">=1.0"}}
    else:
        raise HTTPException(status_code=404, detail="Unknown registry tool")
    record_invocation("package_registry", tool_name, arguments, result)
    return result


@router.get("/github/tools")
def github_tools():
    return {
        "mode": "SIMULATED",
        "tools": [
            "read_repository_metadata",
            "inspect_manifest",
            "prepare_change",
            "prepare_branch",
            "prepare_pull_request",
        ],
    }


@router.post("/github/{tool_name}")
def call_github(tool_name: str, arguments: dict):
    allowed = {
        "read_repository_metadata",
        "inspect_manifest",
        "prepare_change",
        "prepare_branch",
        "prepare_pull_request",
    }
    if tool_name not in allowed:
        raise HTTPException(status_code=404, detail="Unknown GitHub tool")
    result = {
        "mode": "SIMULATED",
        "tool": tool_name,
        "operations": [],
        "real_external_operation": False,
        "approved": False,
    }
    if tool_name == "prepare_pull_request":
        result["approval_required"] = True
    record_invocation("github", tool_name, arguments, result)
    return result
