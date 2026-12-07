#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scripted STAND-IN for MCP Toolbox 1.19.0 prebuilt postgres (stdio). Not Toolbox.

Used only because the real binary was not run in this session. It mimics what Muse's transcripts recorded:
the same 29 tool names, `execute_sql` runs one statement as $POSTGRES_USER and reports errors in Toolbox's text
shape, and the metadata tools read pg_catalog, so (like the real list_tables) they list objects the role cannot
read. Results against this stand-in test the proxy, not Toolbox; VERIFIED.md says which runs used which.
"""
import json
import os
import sys

import psycopg

TOOLS = ["list_query_stats", "list_table_stats", "list_locks", "get_column_cardinality", "execute_sql",
         "list_database_stats", "list_memory_configurations", "list_indexes", "list_schemas", "list_roles",
         "list_tables", "list_installed_extensions", "replication_stats", "long_running_transactions",
         "list_stored_procedure", "list_views", "list_invalid_indexes", "database_overview", "list_top_bloated_tables",
         "list_triggers", "list_replication_slots", "list_sequences", "get_query_plan", "list_publication_tables",
         "list_available_extensions", "list_tablespaces", "list_autovacuum_configurations", "list_pg_settings",
         "list_active_queries"]
USER_NS = "n.nspname not in ('pg_catalog','information_schema') and n.nspname !~ '^pg_toast'"
CATALOG = {  # metadata tools: pg_catalog queries that are NOT filtered by privileges
    "list_sequences": f"select n.nspname, c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where c.relkind='S' and {USER_NS}",
    "list_indexes": f"select n.nspname, c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where c.relkind='i' and {USER_NS}",
    "list_views": f"select n.nspname, c.relname from pg_class c join pg_namespace n on n.oid=c.relnamespace where c.relkind='v' and {USER_NS}",
    "list_table_stats": f"select n.nspname, c.relname, c.reltuples from pg_class c join pg_namespace n on n.oid=c.relnamespace where c.relkind='r' and {USER_NS}",
    "list_schemas": "select nspname from pg_namespace where nspname !~ '^pg_' and nspname <> 'information_schema'",
    "list_roles": "select rolname from pg_roles where rolname !~ '^pg_'",
    "list_triggers": "select tgrelid::regclass::text, tgname from pg_trigger where not tgisinternal",
    "get_column_cardinality": f"select c.relname, a.attname from pg_attribute a join pg_class c on c.oid=a.attrelid join pg_namespace n on n.oid=c.relnamespace where c.relkind='r' and a.attnum>0 and {USER_NS}",
    "database_overview": "select current_database(), version()",
}


def dsn():
    e = os.environ
    return (f"host={e['POSTGRES_HOST']} port={e['POSTGRES_PORT']} dbname={e['POSTGRES_DATABASE']} "
            f"user={e['POSTGRES_USER']} password={e.get('POSTGRES_PASSWORD', '')}")


def text(rows):
    return {"content": [{"type": "text", "text": json.dumps(r, default=str)} for r in rows]}


def call(conn, name, args):
    try:
        if name == "execute_sql":
            cur = conn.execute(args.get("sql", ""))
            cols = [d.name for d in cur.description or []]
            return text([dict(zip(cols, r)) for r in (cur.fetchall() if cur.description else [])])
        if name == "list_tables":
            rows = conn.execute(
                f"select n.nspname, c.relname, json_agg(json_build_object('column_name', a.attname, 'data_type', "
                f"format_type(a.atttypid, a.atttypmod), 'ordinal_position', a.attnum) order by a.attnum) "
                f"from pg_class c join pg_namespace n on n.oid=c.relnamespace join pg_attribute a on a.attrelid=c.oid "
                f"and a.attnum>0 and not a.attisdropped where c.relkind in ('r','p') and {USER_NS} group by 1,2 order by 1,2").fetchall()
            return text([{"schema_name": s, "object_name": t, "object_details": {"columns": cols}} for s, t, cols in rows])
        if name in CATALOG:
            cur = conn.execute(CATALOG[name])
            cols = [d.name for d in cur.description]
            return text([dict(zip(cols, r)) for r in cur.fetchall()])
        return text([])
    except psycopg.Error as e:
        return {"content": [{"type": "text", "text": "error processing request: unable to execute query: ERROR: "
                             f"{e.diag.message_primary} (SQLSTATE {e.sqlstate})"}], "isError": True}


def main():
    conn = psycopg.connect(dsn(), autocommit=True)
    for line in sys.stdin:
        if not line.strip():
            continue
        m = json.loads(line)
        if "id" not in m:
            continue
        meth, rid = m.get("method"), m["id"]
        if meth == "initialize":
            res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": False}},
                   "serverInfo": {"name": "toolbox-standin (NOT Toolbox)", "version": "mimics 1.19.0 prebuilt postgres"}}
        elif meth == "tools/list":
            res = {"tools": [{"name": t, "description": t, "inputSchema": {"type": "object", "properties": {}}} for t in TOOLS]}
        elif meth == "tools/call":
            p = m.get("params") or {}
            res = call(conn, p.get("name"), p.get("arguments") or {})
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}}) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
