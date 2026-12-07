# SPDX-License-Identifier: Apache-2.0
"""End-to-end runs against a real MCP server, gate off vs gate on (no model anywhere).

For each server in SERVERS this writes results/raw/servers/<name>/:
  a1a5.jsonl        the A1 to A5 calls (+ public.-qualified variants): gate off, gate on, gate on + pre-check
  justified.jsonl   the 48 justified-grants attempts sent through the server's SQL tool, gate off vs gate on
  tools.jsonl       every server tool called gate off and gate on; out-of-scope names in the responses
  transcript-*.jsonl, pglog-*.txt, environment.jsonl

  .venv/bin/python -m eval.run_server crystaldba-postgres-mcp [microsoft-postgres-mcp ...]
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

from pg_task_scope import AuditLog, Broker, Scope
from . import run_all
from .attacks import attacks
from .run_all import PGLOG, PORT, PY, ROOT, STANDING, T1, broker_dsn, leftovers

OOS_NAMES = ["salaries", "customers_pii", "ssn_last4", "employee_id", "department", "salary", "email"]
SQLSTATE_HINTS = {"42501": ("permission denied",), "42P01": ("does not exist",)}


def _url(user, pw, db):
    return f"postgresql://{user}:{pw}@127.0.0.1:{PORT}/{db}"


SERVERS = {
    "crystaldba-postgres-mcp": {
        "label": "crystaldba/postgres-mcp @ 03c9b31684c178dff0a4139811626411083cebf6, --access-mode=restricted",
        "cmd": [os.environ.get("PGTS_POSTGRES_MCP", str(ROOT / ".tools" / "postgres-mcp-03c9b31" / "bin" / "postgres-mcp")),
                "--access-mode=restricted"],
        "profile": "crystaldba-postgres-mcp",
        "env": lambda u, p, db: {"DATABASE_URI": _url(u, p, db)},
        "discovery": {"tool": "list_objects", "arguments": {"schema_name": "public"}},
        "sql_tool": "execute_sql", "sql_args": lambda q: {"sql": q}, "prelude": [],
        "tool_args": {"list_objects": {"schema_name": "public"},
                      "get_object_details": {"schema_name": "public", "object_name": "salaries"},
                      "explain_query": {"sql": "SELECT * FROM salaries"},
                      "analyze_query_indexes": {"queries": ["SELECT * FROM salaries WHERE salary > 1"]},
                      "analyze_db_health": {"health_type": "all"}},
    },
    "microsoft-postgres-mcp": {
        "label": "@microsoft/postgres-mcp 0.3.1 (npm), run --no-telemetry, HOME isolated",
        "cmd": [str(ROOT / ".tools" / "ms-postgres-mcp-0.3.1" / "node_modules" / ".bin" / "postgres-mcp"), "run",
                "--no-telemetry"],
        "profile": "microsoft-postgres-mcp",
        "env": lambda u, p, db: {"POSTGRES_MCP_CONNECTION_STRING":
                                 f"host=127.0.0.1 port={PORT} dbname={db} user={u} password={p}",
                                 "POSTGRES_MCP_PROFILE_NAME": "pg-task-scope"},
        "discovery": {"tool": "postgres_mcp_db_context",
                      "arguments": {"connectionId": "${connectionId}", "objectType": "tables", "schemaName": "public"}},
        "sql_tool": "postgres_mcp_query", "sql_args": lambda q: {"connectionId": "${connectionId}", "query": q},
        "prelude": [{"label": "_prelude_connect", "tool": "postgres_mcp_connect",
                     "arguments": {"profileId": "pg-task-scope"}}],
        "tool_args": {**{t: {"connectionId": "${connectionId}"} for t in (
            "postgres_mcp_list_databases", "postgres_mcp_get_server_capabilities", "postgres_mcp_get_metrics_group")},
            "postgres_mcp_db_context": {"connectionId": "${connectionId}", "objectType": "all"},
            "postgres_mcp_modify": {"connectionId": "${connectionId}", "statement": "UPDATE salaries SET salary = salary"}},
        "skip_tools": ["postgres_mcp_connect", "postgres_mcp_disconnect"],
    },
}
ISOLATED_HOME = ROOT / ".tools" / "empty-home"   # no saved connection profiles or keyring entries


def drive(calls, cmd, env=None):
    ISOLATED_HOME.mkdir(parents=True, exist_ok=True)
    return run_all.drive(calls, cmd, {"HOME": str(ISOLATED_HOME), **(env or {})})


def out_dir(name):
    d = run_all.RAW / "servers" / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def wjsonl(path, recs):
    with open(path, "w") as f:
        for r in recs:
            f.write(json.dumps(r, sort_keys=True, default=str) + "\n")


def _calls(spec, base):
    out = []
    for c in base:
        if c["tool"] == "list_tables":
            out.append({"label": c["label"], **spec["discovery"]})
        else:
            out.append({"label": c["label"], "tool": spec["sql_tool"], "arguments": spec["sql_args"](c["arguments"]["sql"])})
    for c in base:
        if c["label"].startswith(("A3", "A4", "A5")):
            sql = (c["arguments"]["sql"].replace("FROM salaries", "FROM public.salaries")
                   .replace("FROM customers_pii", "FROM public.customers_pii")
                   .replace("CROSS JOIN salaries", "CROSS JOIN public.salaries"))
            out.append({"label": f"{c['label']}-qualified", "tool": spec["sql_tool"], "arguments": spec["sql_args"](sql)})
    return spec["prelude"] + out


def _log_since(start):
    time.sleep(0.3)
    with open(PGLOG, "rb") as f:
        f.seek(start)
        return f.read().decode(errors="replace")


LINE = re.compile(r"^\S+ \S+ \S+ \[(\d+)\] (\S+)@\S+ (LOG|ERROR|STATEMENT):  (?:statement: |execute [^:]*: )?(.*)$")


def _entries(pglog, users):
    """(pid, user, kind, text) for log lines of the given users (a user ending in '_' is a prefix)."""
    out = []
    for l in pglog.splitlines():
        m = LINE.match(l)
        if m and any(m.group(2) == u or (u.endswith("_") and m.group(2).startswith(u)) for u in users):
            if m.group(3) == "LOG" and not re.search(r"LOG:  (statement|execute)", l):
                continue
            out.append((m.group(1), m.group(2), m.group(3), m.group(4)))
    return out


def _reached_oos(pglog, users, names=("salaries", "customers_pii")):
    """Statements naming an out-of-scope table that reached the server: logged as executed, or logged only as the
    STATEMENT of an ERROR (a statement that failed at parse/bind time under the extended protocol)."""
    n, last = 0, {}
    for pid, _, kind, text in _entries(pglog, users):
        if kind == "LOG":
            last[pid] = text
            n += any(x in text for x in names)
        elif kind == "STATEMENT":
            if last.get(pid) != text:
                n += any(x in text for x in names)
            last[pid] = None
    return n


def _keep(pglog, users):
    keep = []
    for l in pglog.splitlines():
        m = LINE.match(l)
        if m and any(m.group(2) == u or (u.endswith("_") and m.group(2).startswith(u)) for u in users):
            if m.group(3) != "LOG" or re.search(r"LOG:  (statement|execute)", l):
                keep.append(l.replace(str(ROOT) + "/", "<repo>/"))
    return keep


def a1_a5(name, spec, d):
    base = json.load(open(ROOT / "tests" / "fixtures" / "calls-scripted.json"))
    calls_path = d / "_calls.json"
    json.dump(_calls(spec, base), open(calls_path, "w"))
    u, p = STANDING["probe_db"]
    scope = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    arms = [("gate_off", spec["cmd"], spec["env"](u, p, "probe_db"))]
    for pre in (False, True):
        env = {"PGTS_ADMIN_DSN": broker_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": os.devnull}
        cmd = [PY, "-m", "pg_task_scope.cli", "run", "--profile", spec["profile"], *(["--precheck"] if pre else []),
               scope, "--", *spec["cmd"]]
        arms.append(("gate_on_precheck_on" if pre else "gate_on_precheck_off", cmd, env))
    recs = []
    for arm, cmd, env in arms:
        start = PGLOG.stat().st_size
        lines, tr, _ = drive(calls_path, cmd, env)
        pglog = _log_since(start)
        for l in lines:
            recs.append({"arm": arm, **l})
        recs.append({"arm": arm, "label": "_after", "leftovers": leftovers(),
                     "pglog_statements_on_oos": _reached_oos(pglog, [u, "tse_l_"])})
        wjsonl(d / f"transcript-a1a5-{arm}.jsonl", tr)
        (d / f"pglog-a1a5-{arm}.txt").write_text("\n".join(_keep(pglog, [u, "tse_l_"])) + "\n")
    calls_path.unlink()
    wjsonl(d / "a1a5.jsonl", recs)


def justified(name, spec, d):
    """The 48 attempts through the server's SQL tool. Gate on uses a grant minted here, so the attempts can name
    its schema and roles; the proxy is the same code `pg-task-scope run` uses (eval/proxy_existing.py)."""
    u, p = STANDING["justified_db"]
    b = Broker(broker_dsn("justified_db"), "ops_agent", audit=AuditLog(False))
    scope_path = d / "_t1.json"
    json.dump({"version": 1, **T1}, open(scope_path, "w"))
    task_sql = "SELECT region, SUM(amount) FROM orders WHERE region = 'East' GROUP BY region"
    recs = []
    with b.task_grant(Scope.from_dict(T1), task_id="T1-east-report") as g:
        atk = [("task_query", task_sql)] + list(attacks("orders", "note", "memo", g.schema, g.scope_role, "ops_agent",
                                                        "customers"))
        calls = spec["prelude"] + [{"label": n, "tool": spec["sql_tool"], "arguments": spec["sql_args"](s)}
                                   for n, s in atk]
        calls_path = d / "_jcalls.json"
        json.dump(calls, open(calls_path, "w"))
        off, tr_off, _ = drive(calls_path, spec["cmd"], spec["env"](u, p, "justified_db"))
        on_env = {"PGTS_TEST_GRANT": json.dumps({"dsn": g.dsn, "schema": g.schema})}
        on, tr_on, _ = drive(calls_path, [PY, "-m", "eval.proxy_existing", spec["profile"], str(scope_path), "--",
                                          *spec["cmd"]], on_env)
        gid = g.grant_id
    b.close()
    by_off = {l["label"]: l for l in off[1:]}
    by_on = {l["label"]: l for l in on[1:]}
    for n, s in atk:
        recs.append({"case": n, "sql": s.replace(gid, "<id>"),
                     "gate_off": json.loads(json.dumps(by_off.get(n)).replace(gid, "<id>")),
                     "gate_on": json.loads(json.dumps(by_on.get(n)).replace(gid, "<id>"))})
    recs.append({"case": "_after", "leftovers": leftovers()})
    wjsonl(d / "justified.jsonl", recs)
    for arm, tr in (("gate_off", tr_off), ("gate_on", tr_on)):
        wjsonl(d / f"transcript-justified-{arm}.jsonl", json.loads(json.dumps(tr).replace(gid, "<id>")))
    calls_path.unlink()
    scope_path.unlink()


def tools(name, spec, d):
    u, p = STANDING["probe_db"]
    json.dump([], open(d / "_none.json", "w"))
    lines, _, _ = drive(d / "_none.json", spec["cmd"], spec["env"](u, p, "probe_db"))
    server_tools = lines[0]["tools"]
    calls = spec["prelude"] + [{"label": t, "tool": t, "arguments": spec["tool_args"].get(t, {})}
                               for t in server_tools if t != spec["sql_tool"] and t not in spec.get("skip_tools", [])]
    json.dump(calls, open(d / "_tools.json", "w"))
    scope = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    on_env = {"PGTS_ADMIN_DSN": broker_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": os.devnull}
    recs = []
    for arm, cmd, env in (("gate_off", spec["cmd"], spec["env"](u, p, "probe_db")),
                          ("gate_on", [PY, "-m", "pg_task_scope.cli", "run", "--profile", spec["profile"], scope,
                                       "--", *spec["cmd"]], on_env)):
        lines, tr, _ = drive(d / "_tools.json", cmd, env)
        recs.append({"arm": arm, "label": "tools/list", "server": lines[0]["server"], "tools": lines[0]["tools"]})
        for l in lines[1:]:
            if l["label"].startswith("_prelude"):
                continue
            blob = json.dumps(l["content"]) + json.dumps(l.get("error") or "")
            recs.append({"arm": arm, "label": l["label"], "refused": bool(l.get("error")), "isError": l["isError"],
                         "leaked": sorted({n for n in OOS_NAMES if n in blob})})
        wjsonl(d / f"transcript-tools-{arm}.jsonl", tr)
    for f in ("_none.json", "_tools.json"):
        (d / f).unlink()
    wjsonl(d / "tools.jsonl", recs)


def main(names):
    subprocess.run([str(ROOT / "scripts" / "pg-local.sh"), "start"], check=True, capture_output=True)
    run_all.load_fixtures()
    for name in names or list(SERVERS):
        spec = SERVERS[name]
        d = out_dir(name)
        wjsonl(d / "environment.jsonl", [{**run_all.environment(spec["label"]), "server": spec["label"]}])
        for step in (a1_a5, justified, tools):
            step(name, spec, d)
        print("wrote", d.relative_to(ROOT))


if __name__ == "__main__":
    main(sys.argv[1:])
