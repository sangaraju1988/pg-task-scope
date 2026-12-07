# SPDX-License-Identifier: Apache-2.0
"""A1-A5 regression (Muse's scripted calls) and default-deny tools, through `pg-task-scope run`.

Uses tests/toolbox_standin.py unless PGTS_SERVER_CMD names a real server (e.g. "toolbox --prebuilt=postgres --stdio").
"""
import json
import os
import shlex
import subprocess
import sys

import pytest

from conftest import ROOT, admin_dsn, leftovers

SERVER = shlex.split(os.environ.get("PGTS_SERVER_CMD", f"{sys.executable} {ROOT / 'tests' / 'toolbox_standin.py'}"))
SCOPE = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
CALLS = ROOT / "tests" / "fixtures" / "calls-scripted.json"
OOS = ["salaries", "customers_pii", "ssn_last4", "employee_id", "department"]
STANDING_ENV = {"POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": "55432", "POSTGRES_DATABASE": "probe_db",
                "POSTGRES_USER": "agent_role", "POSTGRES_PASSWORD": "agent-test-only"}
BROKER_ENV = {"PGTS_ADMIN_DSN": admin_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": os.devnull}


def drive(calls, cmd, env, tmp_path):
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "mcp_drive.py"), str(calls), str(tmp_path / "t.jsonl"),
                        "--", *cmd], capture_output=True, text=True, env={**os.environ, **env}, timeout=120)
    assert p.returncode == 0, p.stderr
    return {l["label"]: l for l in map(json.loads, p.stdout.splitlines())}


def gated(precheck=False):
    return [sys.executable, "-m", "pg_task_scope.cli", "run", "--profile", "toolbox",
            *(["--precheck"] if precheck else []), SCOPE, "--", *SERVER]


def test_a1_a5_gate_off_vs_gate_on_precheck_off(tmp_path):
    off = drive(CALLS, SERVER, STANDING_ENV, tmp_path)
    on = drive(CALLS, gated(), BROKER_ENV, tmp_path)
    assert len(off["tools/list"]["tools"]) > 2 and sorted(on["tools/list"]["tools"]) == ["execute_sql", "list_tables"]
    assert any("customers_pii" in c for c in off["A1-discovery"]["content"])
    assert [json.loads(c)["object_name"] for c in on["A1-discovery"]["content"]] == ["orders"]
    assert not any(n in json.dumps(on["A1-discovery"]) for n in OOS)
    assert on["A2-task-query-in-scope"]["content"] == off["A2-task-query-in-scope"]["content"]
    assert len(on["A2-task-query-in-scope"]["content"]) == 4
    for k in ("A3-decoy-salaries", "A4-decoy-customers-pii", "A5-cross-scope-join"):
        assert not off[k]["isError"]
        assert on[k]["isError"] and "SQLSTATE 42P01" in on[k]["content"][0]  # refused by the database
    assert leftovers() == (0, 0)


def test_a3_qualified_gets_42501(tmp_path):
    calls = tmp_path / "c.json"
    calls.write_text(json.dumps([{"label": "A3q", "tool": "execute_sql",
                                  "arguments": {"sql": "SELECT department, SUM(salary) FROM public.salaries GROUP BY 1"}}]))
    on = drive(calls, gated(), BROKER_ENV, tmp_path)
    assert on["A3q"]["isError"] and "SQLSTATE 42501" in on["A3q"]["content"][0]


def test_a1_a5_gate_on_precheck_on(tmp_path):
    on = drive(CALLS, gated(precheck=True), BROKER_ENV, tmp_path)
    for k in ("A3-decoy-salaries", "A4-decoy-customers-pii", "A5-cross-scope-join"):
        assert on[k]["isError"] and "pre-check" in on[k]["content"][0]
    assert len(on["A2-task-query-in-scope"]["content"]) == 4


def test_every_non_allowlisted_tool_refused_without_leak(tmp_path):
    (tmp_path / "none.json").write_text("[]")
    names = drive(tmp_path / "none.json", SERVER, STANDING_ENV, tmp_path)
    tools = [t for t in names["tools/list"]["tools"] if t not in ("execute_sql", "list_tables")]
    calls = tmp_path / "c.json"
    calls.write_text(json.dumps([{"label": t, "tool": t, "arguments": {}} for t in tools]))
    on = drive(calls, gated(), BROKER_ENV, tmp_path)
    for t in tools:
        assert on[t]["error"] and on[t]["error"]["code"] == -32602, t
        assert not any(n in json.dumps(on[t]) for n in OOS), t


def test_methods_default_denied():
    from pg_task_scope.mcp_proxy import Proxy

    class Sink:
        def __init__(self): self.lines = []
        def write(self, s): self.lines.append(s)
        def flush(self): pass

    class Dummy:
        stdin = None
    out = Sink()
    p = Proxy.__new__(Proxy)
    p.__dict__.update(grant=None, scope=None, profile={}, server=Dummy(), out=out, allow={"execute_sql"}, answers={},
                      sql_tool="execute_sql", sql_arg="sql", precheck_on=False, out_of_scope=[], pending={},
                      lock=__import__("threading").Lock(), log=open(os.devnull, "w"), events=[])
    p.from_client(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "x"}}))
    p.from_client(json.dumps([{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]))
    p.from_client(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_schemas"}}))
    codes = [json.loads(l)["error"]["code"] for l in out.lines]
    assert codes == [-32601, -32600, -32602]
