"""
MCP server wrapping the same real, read-only SQL tool belt (sql_tools.py)
the Investigator agent uses -- exposes list_tables/describe_table/query_table
over the Model Context Protocol so any MCP client (Claude Desktop, Claude
Code, or another agent framework) can investigate the same live ExCyTIn
incident databases directly, not just this project's own harness.

Deliberately isolated from the rest of the project: this is the only file
that imports the `mcp` package, run only from its own dedicated venv
(.venv-mcp/, not SecRL's shared venv and not graphgauntlet's own zero-cost
run.py path). Same additive-optional-dependency pattern sql_tools.py already
uses for mysql-connector-python -- the eval harness itself stays
stdlib-only; this is a separate, optional interoperability layer on top.

One tool belt connection per incident, opened lazily on first use and kept
open for the life of the server (same read-only guard as sql_tools.py --
this doesn't relax anything, it just gives the same tools a standard
interface).

Run:
    .venv-mcp/bin/python mcp_server.py
Or point an MCP client (e.g. Claude Desktop's config) at this command directly.
"""

from mcp.server.fastmcp import FastMCP

from real_fixtures import INCIDENT_REGISTRY
from sql_tools import SqlToolBelt

mcp = FastMCP(
    "graphgauntlet-sql",
    instructions=(
        "Read-only SQL access to real ExCyTIn-Bench incident databases "
        "(Microsoft Sentinel/Defender-style tables: SecurityAlert, AuditLogs, "
        "Device* endpoint telemetry, etc). Every tool takes an `incident` "
        f"number, one of: {sorted(INCIDENT_REGISTRY.keys())}. Start with "
        "list_tables, then describe_table on anything interesting, then "
        "query_table to pull real rows. Only SELECT/DESCRIBE/SHOW ever run "
        "against the database -- writes are blocked at the driver level."
    ),
)

_belts = {}


def _belt(incident):
    if incident not in INCIDENT_REGISTRY:
        raise ValueError(f"unknown incident {incident} -- valid incidents: {sorted(INCIDENT_REGISTRY.keys())}")
    if incident not in _belts:
        port = INCIDENT_REGISTRY[incident]["port"]
        _belts[incident] = SqlToolBelt(port=port)
    return _belts[incident]


@mcp.tool()
def list_tables(incident: int) -> list:
    """List every table in one incident's real database."""
    return _belt(incident).list_tables()


@mcp.tool()
def describe_table(incident: int, table: str) -> list:
    """Show a table's columns and types for one incident's real database."""
    return _belt(incident).describe_table(table)


@mcp.tool()
def query_table(incident: int, table: str, where: str = None, limit: int = 20) -> list:
    """SELECT rows from a table in one incident's real database, optionally
    filtered with a raw SQL WHERE clause fragment (no leading WHERE), e.g.
    "AlertName LIKE '%inbox%'". Read-only -- SELECT/DESCRIBE/SHOW only."""
    return _belt(incident).query_table(table, where=where, limit=limit)


if __name__ == "__main__":
    mcp.run()
