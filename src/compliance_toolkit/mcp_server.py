"""Read-only MCP server: compliance posture as agent-callable tools.

Lets an AI assistant (Claude Desktop, Claude Code, anything MCP-capable)
answer "what's failing?", "what's past SLA?", and "who still has access?"
against whichever platform $CTK_PROVIDER points at — without being handed
write credentials.

Run:
    uv sync --extra mcp
    uv run python -m compliance_toolkit.mcp_server
"""

from __future__ import annotations

from dataclasses import asdict

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover
    raise SystemExit("The MCP server needs the 'mcp' extra: uv sync --extra mcp") from None

from .providers import get_provider
from .reports import posture, sla

server = FastMCP(
    "compliance-toolkit",
    instructions="Read-only compliance posture for the configured platform.",
)


@server.tool()
def compliance_posture() -> dict:
    """Monitor pass/fail summary with the failing monitors listed worst-first."""
    return asdict(posture.build(get_provider().monitors()))


@server.tool()
def sla_breaches() -> dict:
    """Findings older than the remediation SLA policy allows, most overdue first."""
    return asdict(sla.build(get_provider().findings()))


@server.tool()
def people(include_inactive: bool = True) -> list[dict]:
    """Everyone the platform tracks; inactive people still present are flagged."""
    rows = get_provider().people()
    return [asdict(p) for p in rows if include_inactive or p.active]


if __name__ == "__main__":
    server.run()
