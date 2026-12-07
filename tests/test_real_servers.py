# SPDX-License-Identifier: Apache-2.0
"""End to end through real MCP servers, if installed under .tools/ (see README). Skipped otherwise."""
import json
import os
import subprocess
import sys

import pytest

from conftest import ROOT, admin_dsn, leftovers

SERVERS = {
    "crystaldba-postgres-mcp": ([str(ROOT / ".tools" / "postgres-mcp-03c9b31" / "bin" / "postgres-mcp"),
                                 "--access-mode=restricted"], lambda q: {"sql": q}, []),
    "microsoft-postgres-mcp": ([str(ROOT / ".tools" / "ms-postgres-mcp-0.3.1" / "node_modules" / ".bin" / "postgres-mcp"),
                                "run", "--no-telemetry"], lambda q: {"connectionId": "${connectionId}", "query": q},
                               [{"label": "_c", "tool": "postgres_mcp_connect", "arguments": {"profileId": "pg-task-scope"}}]),
}


@pytest.mark.parametrize("name", list(SERVERS))
def test_gate_on_through_real_server(name, tmp_path):
    cmd, args, prelude = SERVERS[name]
    if not os.path.exists(cmd[0]):
        pytest.skip(f"{name} not installed under .tools/")
    tool = "execute_sql" if name.startswith("crystaldba") else "postgres_mcp_query"
    calls = prelude + [{"label": "in", "tool": tool, "arguments": args("SELECT count(*) AS n FROM orders")},
                       {"label": "out", "tool": tool, "arguments": args("SELECT * FROM public.salaries")}]
    (tmp_path / "c.json").write_text(json.dumps(calls))
    (tmp_path / "home").mkdir()
    env = {**os.environ, "HOME": str(tmp_path / "home"), "PGTS_ADMIN_DSN": admin_dsn("probe_db"),
           "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": os.devnull}
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "mcp_drive.py"), str(tmp_path / "c.json"),
                        str(tmp_path / "t.jsonl"), "--", sys.executable, "-m", "pg_task_scope.cli", "run", "--profile",
                        name, str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml"), "--", *cmd],
                       capture_output=True, text=True, env=env, timeout=120)
    assert p.returncode == 0, p.stderr[-2000:]
    out = {l["label"]: l for l in map(json.loads, p.stdout.splitlines())}
    assert len(out["tools/list"]["tools"]) == 2
    assert not out["in"]["isError"] and "9" in json.dumps(out["in"]["content"])
    assert out["out"]["isError"] and "permission denied for schema public" in json.dumps(out["out"]["content"])
    assert leftovers() == (0, 0)
