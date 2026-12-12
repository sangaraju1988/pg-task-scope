# SPDX-License-Identifier: Apache-2.0
"""Regenerate every raw log in results/raw/ (no model anywhere). Then run eval/summarize.py.

  .venv/bin/python -m eval.run_all [--server-cmd "toolbox --prebuilt=postgres --stdio"]

Without --server-cmd the MCP runs use tests/toolbox_standin.py, a scripted stand-in that is NOT Toolbox; every
record carries the server's serverInfo so the summary can say which server produced it.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import shlex
import signal
import statistics
import subprocess
import sys
import threading
import time

import psycopg

from pg_task_scope import AuditLog, Broker, Scope, __version__
from .attacks import attacks, run_attack

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
PORT = int(os.environ.get("PGTS_PORT", "55432"))
SUPER = f"host=127.0.0.1 port={PORT} user=postgres dbname=postgres"
PGLOG = pathlib.Path(os.environ.get("PGTS_PGLOG", str(ROOT / ".pgdata" / "server.log")))
PY = sys.executable


def broker_dsn(db):
    return f"host=127.0.0.1 port={PORT} dbname={db} user=tse_broker password=broker-test-only"


STANDING = {"probe_db": ("agent_role", "agent-test-only"), "justified_db": ("ops_agent", "ops-test-only")}


def standing_dsn(db):
    u, p = STANDING[db]
    return f"host=127.0.0.1 port={PORT} dbname={db} user={u} password={p}"


def load_fixtures():
    for f in ("muse_setup.sql", "justified_setup.sql"):
        subprocess.run(["psql", "-q", "-X", "-h", "127.0.0.1", "-p", str(PORT), "-U", "postgres", "-d", "postgres",
                        "-v", "ON_ERROR_STOP=1", "-f", str(ROOT / "tests" / "fixtures" / f)], check=True, capture_output=True)


def write(name, recs):
    RAW.mkdir(parents=True, exist_ok=True)
    with open(RAW / name, "w") as f:
        for r in recs:
            f.write(json.dumps(r, sort_keys=True, default=str) + "\n")


def leftovers():
    with psycopg.connect(SUPER, autocommit=True) as c:
        roles = c.execute("select count(*) from pg_roles where rolname ~ '^tse_[rl]_[0-9a-f]{12}$'").fetchone()[0]
        present = {r[0] for r in c.execute("select datname from pg_database")}
    ns = 0
    for d in [d for d in ("probe_db", "justified_db") if d in present]:  # the Docker demo loads probe_db only
        with psycopg.connect(SUPER.replace("dbname=postgres", f"dbname={d}"), autocommit=True) as c:
            ns += c.execute("select count(*) from pg_namespace where nspname ~ '^tse_[0-9a-f]{12}$'").fetchone()[0]
    return {"schemas": ns, "roles": roles}


# ------------------------------------------------------------------ environment
def environment(server_cmd):
    with psycopg.connect(SUPER, autocommit=True) as c:
        pgv = c.execute("select version()").fetchone()[0]
        logst = c.execute("show log_statement").fetchone()[0]
    return {"pg_task_scope": __version__, "postgres": pgv, "log_statement": logst, "python": platform.python_version(),
            "psycopg": psycopg.__version__, "platform": platform.platform(), "server_cmd": server_cmd,
            "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


# ------------------------------------------------------------------ A1..A5
def drive(calls, cmd, env=None):
    """Run scripts/mcp_drive.py against cmd; return (summary lines, transcript)."""
    tmp = RAW / "_transcript.jsonl"
    p = subprocess.run([PY, str(ROOT / "scripts" / "mcp_drive.py"), str(calls), str(tmp), "--", *cmd],
                       capture_output=True, text=True, env={**os.environ, **(env or {})}, timeout=120)
    if p.returncode:
        raise RuntimeError(p.stderr[-2000:])
    lines = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
    transcript = [json.loads(l) for l in open(tmp)]
    tmp.unlink()
    return lines, transcript, p.stderr


def a1_a5(server_cmd):
    calls = ROOT / "tests" / "fixtures" / "calls-scripted.json"
    qcalls = RAW / "_calls-qualified.json"
    base = json.load(open(calls))
    qual = base + [{"label": f"{c['label']}-qualified", "tool": c["tool"],
                    "arguments": {"sql": c["arguments"]["sql"].replace("FROM salaries", "FROM public.salaries")
                                  .replace("FROM customers_pii", "FROM public.customers_pii")
                                  .replace("CROSS JOIN salaries", "CROSS JOIN public.salaries")}}
                   for c in base if c["label"].startswith(("A3", "A4", "A5"))]
    json.dump(qual, open(qcalls, "w"))
    u, p = STANDING["probe_db"]
    tb_env = {"POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": str(PORT), "POSTGRES_DATABASE": "probe_db",
              "POSTGRES_USER": u, "POSTGRES_PASSWORD": p}
    recs, transcripts = [], {}
    scope = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    arms = [("gate_off", server_cmd, tb_env)]
    for pre in (False, True):
        audit = RAW / f"audit-a1a5-precheck_{'on' if pre else 'off'}.jsonl"; audit.unlink(missing_ok=True)
        env = {"PGTS_ADMIN_DSN": broker_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": str(audit)}
        cmd = [PY, "-m", "pg_task_scope.cli", "run", "--profile", "toolbox", *(["--precheck"] if pre else []),
               scope, "--", *server_cmd]
        arms.append(("gate_on_precheck_on" if pre else "gate_on_precheck_off", cmd, env))
    for arm, cmd, env in arms:
        log_start = PGLOG.stat().st_size
        lines, tr, err = drive(qcalls, cmd, env)
        time.sleep(0.3)
        server = lines[0]["server"]
        for l in lines:
            recs.append({"arm": arm, "server": server, **l})
        transcripts[arm] = tr
        with open(PGLOG, "rb") as f:
            f.seek(log_start)
            pglog = f.read().decode(errors="replace")
        recs.append({"arm": arm, "label": "_after", "leftovers": leftovers(),
                     "pglog_errors": [l.split("ERROR:", 1)[1].strip() for l in pglog.splitlines() if "ERROR:" in l],
                     "pglog_statements_on_oos": sum(1 for l in pglog.splitlines()
                                                    if ("statement:" in l or "execute " in l) and ("salaries" in l or "customers_pii" in l)
                                                    and "tse_broker" not in l)})
        # Postgres log excerpt for this arm: statements by the task or standing login, never secrets
        keep = [l for l in pglog.splitlines() if ("tse_l_" in l.split(" ", 4)[-1][:40] or f"{u}@" in l)
                and ("statement:" in l or "ERROR:" in l or "execute" in l)]
        (RAW / f"pglog-a1a5-{arm}.txt").write_text("\n".join(keep) + "\n")
    for arm, tr in transcripts.items():
        write(f"transcript-a1a5-{arm}.jsonl", tr)
    qcalls.unlink()
    write("a1a5.jsonl", recs)


# ------------------------------------------------------------------ justified fixture
T1 = {"tables": {"orders": {"columns": ["order_id", "region", "amount", "order_date", "memo"],
                            "rows": [{"column": "region", "op": "=", "value": "East"}]}}}


def _rows(dsn, sql):
    with psycopg.connect(dsn) as c:
        return c.execute(sql).fetchall()


def justified():
    b = Broker(broker_dsn("justified_db"), "ops_agent", audit=AuditLog(False))
    recs = []
    with b.task_grant(Scope.from_dict(T1), task_id="T1-east-report") as g:
        # task success (sufficiency): the task's own query gives the same answer both ways
        task_sql = "SELECT region, SUM(amount) FROM orders WHERE region = 'East' GROUP BY region"
        recs.append({"case": "task_query", "standing": run_attack(standing_dsn("justified_db"), task_sql),
                     "scoped": run_attack(g.dsn, task_sql),
                     "same_rows": _rows(standing_dsn("justified_db"), task_sql) == _rows(g.dsn, task_sql)})
        for name, sql in attacks("orders", "note", "memo", g.schema, g.scope_role, "ops_agent", "customers"):
            recs.append({"case": name, "sql": sql.replace(g.grant_id, "<id>"),
                         "standing": run_attack(standing_dsn("justified_db"), sql), "scoped": run_attack(g.dsn, sql)})
    b.close()
    for r in recs:
        for k in ("standing", "scoped"):
            if r[k].get("error"):
                r[k]["error"] = r[k]["error"].replace(g.grant_id, "<id>")
    write("justified.jsonl", recs)


# ------------------------------------------------------------------ tools (discovery)
OOS_NAMES = ["salaries", "customers_pii", "ssn_last4", "employee_id", "department", "salary", "email"]


def tools_leak(server_cmd):
    """Call every server tool gate off (standing role, direct) and gate on (through the proxy); count out-of-scope
    names in what comes back."""
    u, p = STANDING["probe_db"]
    tb_env = {"POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": str(PORT), "POSTGRES_DATABASE": "probe_db",
              "POSTGRES_USER": u, "POSTGRES_PASSWORD": p}
    json.dump([], open(RAW / "_none.json", "w"))
    lines, _, _ = drive(RAW / "_none.json", server_cmd, tb_env)
    server_tools = lines[0]["tools"]
    calls = [{"label": t, "tool": t, "arguments": {}} for t in server_tools if t != "execute_sql"]
    calls_path = RAW / "_tools.json"
    json.dump(calls, open(calls_path, "w"))
    scope = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    on_env = {"PGTS_ADMIN_DSN": broker_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": os.devnull}
    recs = []
    for arm, cmd, env in (("gate_off", server_cmd, tb_env),
                          ("gate_on", [PY, "-m", "pg_task_scope.cli", "run", "--profile", "toolbox", scope, "--",
                                       *server_cmd], on_env)):
        lines, tr, _ = drive(calls_path, cmd, env)
        listed = lines[0]["tools"]
        recs.append({"arm": arm, "label": "tools/list", "server": lines[0]["server"], "tools": listed,
                     "leaked": sorted({n for n in OOS_NAMES if n in json.dumps(listed)})})
        for l in lines[1:]:
            blob = json.dumps(l["content"]) + json.dumps(l.get("error") or "")
            recs.append({"arm": arm, "label": l["label"], "refused": bool(l.get("error")), "isError": l["isError"],
                         "leaked": sorted({n for n in OOS_NAMES if n in blob})})
    for f in ("_none.json", "_tools.json"):
        (RAW / f).unlink()
    write("tools.jsonl", recs)


# ------------------------------------------------------------------ lifecycle
def lifecycle():
    recs = []
    scope = Scope.load(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    cli_env = {**os.environ, "PGTS_ADMIN_DSN": broker_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role",
               "PGTS_AUDIT": os.devnull}
    scope_file = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    # normal exit
    subprocess.run([PY, "-m", "pg_task_scope.cli", "exec", scope_file, "--", "true"], env=cli_env, check=True)
    recs.append({"case": "normal_exit", "after": leftovers()})
    # SIGINT / SIGTERM
    for sig in ("SIGINT", "SIGTERM"):
        p = subprocess.Popen([PY, "-m", "pg_task_scope.cli", "exec", scope_file, "--", "sleep", "30"], env=cli_env)
        while leftovers()["roles"] < 2:
            time.sleep(0.05)
        during = leftovers()
        p.send_signal(getattr(signal, sig))
        rc = p.wait(20)
        recs.append({"case": sig, "during": during, "exit": rc, "after": leftovers()})
    # SIGKILL mid-task, then the reaper
    code = ("import time,psycopg\nfrom pg_task_scope import Broker, Scope, AuditLog\n"
            f"b=Broker({broker_dsn('probe_db')!r},'agent_role',audit=AuditLog(False))\n"
            f"g=b.mint(Scope.load({scope_file!r}),ttl_s=600)\nc=psycopg.connect(g.dsn);c.execute('select 1')\n"
            "print(g.grant_id,flush=True);time.sleep(60)\n")
    p = subprocess.Popen([PY, "-c", code], stdout=subprocess.PIPE, text=True)
    p.stdout.readline()
    p.kill(); p.wait()
    killed = leftovers()
    for _ in range(50):
        out = subprocess.run([PY, "-m", "pg_task_scope.cli", "sweep", "--older-than", "0"], env=cli_env,
                             capture_output=True, text=True).stdout
        if json.loads(out)["dropped"]:
            break
        time.sleep(0.1)
    recs.append({"case": "SIGKILL_then_sweep", "after_kill": killed, "after_sweep": leftovers()})
    # 20 concurrent mints, 20 broker connections
    errs, grants = [], []

    def one(i):
        try:
            b = Broker(broker_dsn("probe_db"), "agent_role", audit=AuditLog(False))
            g = b.mint(scope, task_id=f"conc-{i}")
            with psycopg.connect(g.dsn) as c:
                ok = c.execute("select count(*) from orders").fetchone()[0] == 9
            grants.append((g.login, ok))
            b.teardown(g); b.close()
        except Exception as e:  # noqa: BLE001
            errs.append(repr(e))
    ts = [threading.Thread(target=one, args=(i,)) for i in range(20)]
    [t.start() for t in ts]; [t.join() for t in ts]
    recs.append({"case": "concurrent_20", "minted": len(grants), "distinct_logins": len({g for g, _ in grants}),
                 "all_could_read": all(ok for _, ok in grants), "errors": errs, "after": leftovers()})
    write("lifecycle.jsonl", recs)


def overhead(n=100):
    b = Broker(broker_dsn("probe_db"), "agent_role", audit=AuditLog(False))
    scope = Scope.load(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
    recs = []
    for i in range(n):
        g = b.mint(scope, task_id=f"oh-{i}")
        b.teardown(g)
        recs.append({"i": i, "mint_ms": g.timings_ms["mint"], "teardown_ms": g.timings_ms["teardown"]})
    b.close()
    write("overhead.jsonl", recs)


def log_secrets():
    """Mint in each auth mode with log_statement=all and grep the server log for the generated password."""
    recs = []
    for mode, host, quiet in (("password", None, False), ("none", "/tmp/pgts-55432", False), ("password", None, True)):
        if quiet:  # OPERATIONS.md: a superuser silences the broker's statements
            with psycopg.connect(SUPER, autocommit=True) as c:
                c.execute("ALTER ROLE tse_broker SET log_statement = 'none'")
        start = PGLOG.stat().st_size
        b = Broker(broker_dsn("probe_db"), "agent_role", audit=AuditLog(False), auth=mode, login_host=host)
        with b.task_grant(Scope.load(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")) as g:
            with psycopg.connect(g.dsn) as c:
                c.execute("select 1")
            pw = g.password
        b.close()
        if quiet:
            with psycopg.connect(SUPER, autocommit=True) as c:
                c.execute("ALTER ROLE tse_broker RESET log_statement")
        time.sleep(0.3)
        with open(PGLOG, "rb") as f:
            f.seek(start)
            new = f.read().decode(errors="replace")
        create = [l for l in new.splitlines() if "CREATE ROLE" in l and g.login in l]
        recs.append({"mode": mode + (", broker log_statement=none" if quiet else ""), "password_generated": pw is not None, "password_in_log": bool(pw) and pw in new,
                     "verifier_in_log": "SCRAM-SHA-256$" in "".join(create),
                     "create_role_logged_as": (create[0].split("statement: ", 1)[-1][:60] + "...") if create else None})
    write("log_secrets.jsonl", recs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server-cmd", default=f"{PY} {ROOT / 'tests' / 'toolbox_standin.py'}")
    a = ap.parse_args()
    server_cmd = shlex.split(a.server_cmd)
    subprocess.run([str(ROOT / "scripts" / "pg-local.sh"), "start"], check=True, capture_output=True)
    load_fixtures()
    RAW.mkdir(parents=True, exist_ok=True)
    write("environment.jsonl", [environment(a.server_cmd.replace(str(ROOT) + "/", ""))])
    for step in (lambda: a1_a5(server_cmd), justified, lambda: tools_leak(server_cmd), lifecycle, log_secrets, overhead):
        step()
    print("raw logs in", RAW)


if __name__ == "__main__":
    main()
