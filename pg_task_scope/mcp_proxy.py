# SPDX-License-Identifier: Apache-2.0
"""Stdio MCP (JSON-RPC 2.0) proxy with a default-deny tool allowlist.

Which layer blocks what:
  data reads        PostgreSQL (the task login has no privilege outside its views)      -> enforcement
  discovery, tools  this proxy: tools/list is filtered to the profile's allowlist, any other tools/call is
                    refused, and scope-answered tools (e.g. Toolbox list_tables) are answered from the grant's
                    own views without calling the server                                   -> enforcement
  execute_sql pre-check  optional, regex-based, defence in depth only; gives earlier, readable errors

Profiles (``profiles/<name>.json``) say how to pass the DSN to the server and which tools a task may use.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
from importlib import resources
from typing import IO, Any

import psycopg
from psycopg.conninfo import conninfo_to_dict

from .scope import Scope

UNKNOWN_TOOL = -32602  # MCP: unknown tool is reported as invalid params
METHOD_NOT_FOUND = -32601


def load_profile(name_or_path: str) -> dict:
    if os.path.exists(name_or_path):
        return json.loads(open(name_or_path, encoding="utf-8").read())
    try:
        return json.loads(resources.files("pg_task_scope").joinpath("profiles", f"{name_or_path}.json").read_text())
    except FileNotFoundError:
        raise SystemExit(f"pg-task-scope: unknown profile {name_or_path!r}") from None


def server_env(profile: dict, dsn: str) -> dict:
    """Fill the profile's env template from the task DSN: {dsn} {host} {port} {dbname} {user} {password}."""
    d = conninfo_to_dict(dsn)
    vals = {"dsn": dsn, "host": d.get("host", ""), "port": str(d.get("port", "5432")), "dbname": d.get("dbname", ""),
            "user": d.get("user", ""), "password": d.get("password", "")}
    vals["url"] = (f"postgresql://{vals['user']}:{vals['password']}@{vals['host']}:{vals['port']}/{vals['dbname']}"
                   if not vals["host"].startswith("/") else
                   f"postgresql://{vals['user']}@/{vals['dbname']}?host={vals['host']}&port={vals['port']}")
    return {k: v.format(**vals) for k, v in profile.get("env", {}).items()}


# ---------------------------------------------------------------- scope-answered tools
def toolbox_list_tables(grant, scope: Scope, args: dict) -> list[dict]:
    """Answer Toolbox's list_tables from the grant's views (what the login can actually read), in Toolbox's
    'detailed' JSON shape (one text block per table). Nothing from pg_catalog outside the task schema is read."""
    want = {t.strip() for t in str(args.get("table_names") or "").split(",") if t.strip()}
    views = scope.view_names()
    with psycopg.connect(grant.dsn, autocommit=True) as c:
        rows = c.execute(
            "select table_name, column_name, ordinal_position, is_nullable, "
            "format_type(a.atttypid, a.atttypmod) from information_schema.columns ic "
            "join pg_attribute a on a.attrelid = format('%%I.%%I', ic.table_schema, ic.table_name)::regclass "
            "and a.attname = ic.column_name where ic.table_schema = %s order by table_name, ordinal_position",
            (grant.schema,)).fetchall()
    tables: dict[str, list] = {}
    for t, col, pos, nullable, typ in rows:
        tables.setdefault(t, []).append({"column_name": col, "data_type": typ, "ordinal_position": pos,
                                         "is_not_nullable": nullable == "NO", "column_default": None,
                                         "column_comment": None})
    key_of = {v: k for k, v in views.items()}
    out = []
    for t in sorted(tables):
        if want and t not in want:
            continue
        schema = scope.source(key_of.get(t, t))[0]
        if args.get("output_format") == "simple":
            out.append({"type": "text", "text": json.dumps({"name": t})})
            continue
        out.append({"type": "text", "text": json.dumps({
            "schema_name": schema, "object_name": t, "object_type": "VIEW (task scope)",
            "object_details": {"columns": tables[t], "constraints": [], "indexes": [], "triggers": [],
                               "owner": None, "comment": "task-scoped view (pg-task-scope)"}})})
    return out


def crystaldba_list_objects(grant, scope: Scope, args: dict) -> list[dict]:
    """Answer postgres-mcp's list_objects from the grant's views, in its output shape (one text block holding a
    Python-repr list of {'schema', 'name', 'type'}). Checked against postgres-mcp at commit 03c9b31."""
    want_schema = args.get("schema_name") or "public"
    kind = str(args.get("object_type") or "table").lower()
    views = scope.view_names()
    out = []
    if kind in ("table", "view"):
        for key, view in sorted(views.items(), key=lambda kv: kv[1]):
            schema = scope.source(key)[0]
            if schema == want_schema:
                out.append({"schema": schema, "name": view, "type": "VIEW (task scope)"})
    return [{"type": "text", "text": str(out)}]


SCOPE_ANSWERS = {"toolbox_list_tables": toolbox_list_tables, "crystaldba_list_objects": crystaldba_list_objects}


# ---------------------------------------------------------------- optional pre-check (NOT enforcement)
def _strip(sql_text: str) -> str:
    t = re.sub(r"--[^\n]*", " ", sql_text)
    t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
    t = re.sub(r"\$([A-Za-z_]*)\$.*?\$\1\$", "''", t, flags=re.S)
    return re.sub(r"'(?:[^']|'')*'", "''", t)


def precheck_names(grant, scope: Scope) -> list[str]:
    """Out-of-scope relation names visible in pg_catalog (the login can see names, not data)."""
    in_scope = set(scope.view_names().values())
    with psycopg.connect(grant.dsn, autocommit=True) as c:
        names = [r[0] for r in c.execute(
            "select distinct c.relname from pg_class c join pg_namespace n on n.oid = c.relnamespace "
            "where n.nspname !~ '^(pg_|information_schema$|tse_)' and c.relkind in ('r','v','m','f','p')").fetchall()]
    return sorted(set(names) - in_scope)


def precheck(sql_text: str, out_of_scope: list[str]) -> list[str]:
    clean = _strip(sql_text)
    return [t for t in out_of_scope if re.search(rf'(?<![\w$])"?{re.escape(t)}"?(?![\w$])', clean, re.I)]


# ---------------------------------------------------------------- proxy
class Proxy:
    def __init__(self, grant, scope: Scope, profile: dict, server: subprocess.Popen, out: IO[str],
                 precheck_on: bool = False, log: IO[str] | None = None):
        self.grant, self.scope, self.profile, self.server, self.out = grant, scope, profile, server, out
        self.allow = set(profile.get("allow", []))
        self.answers = {k: SCOPE_ANSWERS[v] for k, v in profile.get("scope_answered", {}).items()}
        self.sql_tool, self.sql_arg = profile.get("sql_tool"), profile.get("sql_arg", "sql")
        self.precheck_on = precheck_on and bool(self.sql_tool)
        self.out_of_scope = precheck_names(grant, scope) if self.precheck_on else []
        self.pending: dict[Any, str] = {}  # request id -> method, for filtering responses
        self.lock = threading.Lock()
        self.log = log or sys.stderr
        self.events: list[dict] = []

    def _note(self, **ev):
        self.events.append(ev)
        self.log.write("[pg-task-scope proxy] " + json.dumps(ev, sort_keys=True) + "\n")
        self.log.flush()

    def _send_client(self, msg: dict):
        with self.lock:
            self.out.write(json.dumps(msg) + "\n")
            self.out.flush()

    def _send_server(self, line: str):
        self.server.stdin.write(line + "\n")
        self.server.stdin.flush()

    def _error(self, rid, code, message):
        self._send_client({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}})

    # client -> server
    def from_client(self, line: str):
        try:
            msg = json.loads(line)
        except ValueError:
            self._error(None, -32700, "parse error")
            return
        if isinstance(msg, list):
            self._error(None, -32600, "pg-task-scope: JSON-RPC batches are not supported")
            return
        method, rid = msg.get("method"), msg.get("id")
        params = msg.get("params") or {}
        if method is None:  # a response to a server->client request: pass through
            self._send_server(line)
            return
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if name in self.answers:
                content = self.answers[name](self.grant, self.scope, args)
                self._note(event="answered_from_scope", tool=name, tables=len(content))
                self._send_client({"jsonrpc": "2.0", "id": rid, "result": {"content": content}})
                return
            if name not in self.allow:
                self._note(event="deny_tool", tool=name)
                self._error(rid, UNKNOWN_TOOL, f"Unknown tool: {name} (not available for this task)")
                return
            if self.precheck_on and name == self.sql_tool:
                bad = precheck(str(args.get(self.sql_arg, "")), self.out_of_scope)
                if bad:
                    self._note(event="precheck_reject", tool=name, tables=bad)
                    self._send_client({"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [
                        {"type": "text", "text": "pg-task-scope pre-check: SQL names out-of-scope relation(s): "
                                                 f"{', '.join(bad)}. In scope: {', '.join(sorted(self.scope.view_names().values()))}."}]}})
                    return
        if method in ("resources/read", "prompts/get", "completion/complete") or method.startswith("resources/subscribe"):
            self._note(event="deny_method", method=method)
            if rid is not None:
                self._error(rid, METHOD_NOT_FOUND, f"pg-task-scope: {method} is not available for this task")
            return
        if rid is not None:
            self.pending[rid] = method
        self._send_server(line)

    # server -> client
    def from_server(self, line: str):
        try:
            msg = json.loads(line)
        except ValueError:
            return  # never forward unparsable server output to the client
        rid = msg.get("id")
        method = self.pending.pop(rid, None) if "method" not in msg else None
        if method == "tools/list" and isinstance(msg.get("result"), dict):
            visible = self.allow | set(self.answers)
            tools = msg["result"].get("tools", [])
            kept = [t for t in tools if t.get("name") in visible]
            self._note(event="tools_list_filtered", server_tools=len(tools), kept=[t["name"] for t in kept])
            msg["result"]["tools"] = kept
        elif method in ("resources/list", "resources/templates/list", "prompts/list") and isinstance(msg.get("result"), dict):
            for k in ("resources", "resourceTemplates", "prompts"):
                if k in msg["result"]:
                    msg["result"][k] = []
        elif "method" in msg and msg["method"].startswith("notifications/resources"):
            return
        self._send_client(msg)

    def pump_server(self):
        for line in self.server.stdout:
            if line.strip():
                self.from_server(line.strip())

    def run(self, inp: IO[str]) -> int:
        t = threading.Thread(target=self.pump_server, daemon=True)
        t.start()
        try:
            for line in inp:
                if line.strip():
                    try:
                        self.from_client(line.strip())
                    except BrokenPipeError:
                        break
        finally:
            try:
                self.server.stdin.close()
            except (BrokenPipeError, OSError):
                pass
            try:
                self.server.wait(10)
            except subprocess.TimeoutExpired:
                self.server.kill()
            t.join(5)
        return self.server.returncode or 0


def proxy_main(grant, scope: Scope, profile: dict, argv: list[str], precheck: bool = False,
               inp: IO[str] | None = None, out: IO[str] | None = None) -> int:
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("PG", "POSTGRES", "DATABASE_URL"))},
           **server_env(profile, grant.dsn)}
    server = subprocess.Popen(argv + profile.get("extra_args", []), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, bufsize=1, env=env)
    p = Proxy(grant, scope, profile, server, out or sys.stdout, precheck_on=precheck)
    return p.run(inp or sys.stdin)
