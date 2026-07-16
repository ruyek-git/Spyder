"""
Read-only tool belt over a REAL, already-running ExCyTIn-Bench MySQL
container (one per incident, already provisioned by prior SecRL work --
not something we stood up). Same role as tools.py's ToolBelt, but backed by
a live database instead of an in-memory fixture: Collector issues real SQL,
gets real rows back, exactly like the actual ExCyTIn baseline agents do.

Safety: only SELECT/DESCRIBE/SHOW are allowed, even though these containers
are throwaway/sandboxed with synthetic-tenant data -- no reason to skip a
cheap guard against a stray DROP/DELETE from a live model's query.
"""

import re

try:
    import mysql.connector
except ImportError:
    mysql = None  # only required when this module is actually used

_READ_ONLY_PATTERN = re.compile(r"^\s*(SELECT|DESCRIBE|DESC|SHOW|EXPLAIN)\b", re.IGNORECASE)

_QUOTED_STRING = re.compile(r"'(?:[^'\\]|\\.)*'")
_KEYWORD_BEFORE_WORD = re.compile(r"\b(AND|OR)(?=[A-Za-z_])", re.IGNORECASE)
_WORD_BEFORE_KEYWORD = re.compile(r"(?<=[A-Za-z0-9_])(AND|OR)\b", re.IGNORECASE)


def _normalize_where(where):
    """Small models occasionally drop the space around AND/OR when generating
    a WHERE clause (e.g. "...%' OREntities LIKE...") -- a real, observed
    tool-calling reliability slip, not a harness bug. Insert the missing
    space so the query still runs, without touching anything inside a
    quoted string literal (so a value like '%Originating%' is never
    mistaken for a glued-together OR)."""
    if not where:
        return where
    parts = _QUOTED_STRING.split(where)
    quoted = _QUOTED_STRING.findall(where)
    fixed_parts = [
        _WORD_BEFORE_KEYWORD.sub(r" \1", _KEYWORD_BEFORE_WORD.sub(r"\1 ", p))
        for p in parts
    ]
    out = fixed_parts[0]
    for q, p in zip(quoted, fixed_parts[1:]):
        if re.match(r"(AND|OR)\b", p, re.IGNORECASE):
            q += " "
        out += q + p
    return out


def _assert_read_only(sql):
    if not _READ_ONLY_PATTERN.match(sql):
        raise ValueError(f"blocked: only SELECT/DESCRIBE/SHOW are allowed, got: {sql[:60]!r}")


class SqlToolBelt:
    """Bound query tools over one incident's real MySQL database."""

    def __init__(self, host="127.0.0.1", port=3306, user="admin", password="admin", database="env_monitor_db"):
        if mysql is None:
            raise RuntimeError("mysql-connector-python not installed -- this tool belt needs the real DB, run inside SecRL's venv")
        self.conn = mysql.connector.connect(host=host, port=port, user=user, password=password, database=database)
        self.call_log = []

    def list_tables(self):
        cur = self.conn.cursor()
        cur.execute("SHOW TABLES")
        result = [r[0] for r in cur.fetchall()]
        cur.close()
        self.call_log.append({"tool": "list_tables", "args": {}, "n_results": len(result)})
        return result

    def describe_table(self, table):
        _assert_identifier(table)
        try:
            cur = self.conn.cursor()
            cur.execute(f"DESCRIBE `{table}`")
            cols = [{"field": r[0], "type": r[1]} for r in cur.fetchall()]
            cur.close()
        except mysql.connector.Error as e:
            self.call_log.append({"tool": "describe_table", "args": {"table": table}, "n_results": 0, "error": str(e)})
            return {"error": f"{e}. Call list_tables() to see what actually exists."}
        self.call_log.append({"tool": "describe_table", "args": {"table": table}, "n_results": len(cols)})
        return cols

    def query_table(self, table, where=None, limit=20):
        """where: a raw SQL WHERE clause fragment (no leading WHERE), e.g. "AccountUpn = 'x'".
        Deliberately simple/unparameterized to match how the real ExCyTIn baseline agents
        operate (raw SQL, sandboxed throwaway DB) -- read-only guard still applies.

        A model guessing a nonexistent table name is a real, observed failure
        mode (matches hallucinated table names seen in real baseline
        trajectories too) -- this returns a recoverable error instead of
        crashing the whole investigation."""
        _assert_identifier(table)
        where = _normalize_where(where)
        sql = f"SELECT * FROM `{table}`"
        if where:
            sql += f" WHERE {where}"
        sql += f" LIMIT {int(limit)}"
        _assert_read_only(sql)
        try:
            cur = self.conn.cursor(dictionary=True)
            cur.execute(sql)
            rows = cur.fetchall()
            cur.close()
        except mysql.connector.Error as e:
            self.call_log.append({"tool": "query_table", "args": {"table": table, "where": where}, "n_results": 0, "error": str(e)})
            return {"error": f"{e}. Call list_tables() to see what actually exists, or check your WHERE clause syntax."}
        self.call_log.append({"tool": "query_table", "args": {"table": table, "where": where}, "n_results": len(rows)})
        return rows

    def as_dict(self):
        return {
            "list_tables": self.list_tables,
            "describe_table": self.describe_table,
            "query_table": self.query_table,
        }

    def close(self):
        self.conn.close()


def _assert_identifier(name):
    if not re.match(r"^[A-Za-z0-9_]+$", name):
        raise ValueError(f"blocked: not a plain table identifier: {name!r}")


SQL_TOOLS_SCHEMA = [
    {"type": "function", "function": {
        "name": "list_tables",
        "description": "List every table in the incident database.",
        "parameters": {"type": "object", "properties": {}, "required": []},
    }},
    {"type": "function", "function": {
        "name": "describe_table",
        "description": "Show a table's columns and types.",
        "parameters": {"type": "object", "properties": {"table": {"type": "string"}}, "required": ["table"]},
    }},
    {"type": "function", "function": {
        "name": "query_table",
        "description": "SELECT rows from a table, optionally filtered with a raw SQL WHERE clause fragment.",
        "parameters": {"type": "object", "properties": {
            "table": {"type": "string"},
            "where": {"type": "string", "description": "SQL WHERE clause fragment, no leading WHERE keyword, e.g. \"AlertName LIKE '%inbox%'\""},
            "limit": {"type": "integer", "description": "max rows, default 20"},
        }, "required": ["table"]},
    }},
]
