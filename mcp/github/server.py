from mcp.server.fastmcp import FastMCP


mcp = FastMCP("Package Patrol Mock GitHub")


@mcp.tool()
def read_repository_metadata() -> dict:
    """Read supplied mock repository metadata."""
    return {"mode": "SIMULATED", "repository": "mock/package-patrol", "live": False}


@mcp.tool()
def prepare_change(run_id: str, proposed_action: str) -> dict:
    """Prepare, but do not apply, a repository change."""
    if proposed_action not in {"revert", "remove", "pin", "pr"}:
        raise ValueError("Unsupported proposed action")
    return {
        "mode": "SIMULATED",
        "run_id": run_id,
        "proposed_action": proposed_action,
        "applied": False,
        "approval_required": True,
    }


@mcp.tool()
def prepare_pull_request(run_id: str) -> dict:
    """Prepare a pull request without creating it externally."""
    return {
        "mode": "SIMULATED",
        "run_id": run_id,
        "created": False,
        "approval_required": True,
    }


if __name__ == "__main__":
    mcp.run()
