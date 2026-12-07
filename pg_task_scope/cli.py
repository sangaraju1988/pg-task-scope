# SPDX-License-Identifier: Apache-2.0
"""pg-task-scope command line.

  pg-task-scope preflight
  pg-task-scope mint SCOPE [--ttl S] [--task-id ID]          prints JSON with the DSN (holds the password)
  pg-task-scope teardown GRANT_ID
  pg-task-scope sweep [--older-than S] [--dry-run]           reaper: cron / launchd / Kubernetes CronJob
  pg-task-scope exec SCOPE [--ttl S] -- CMD ...              mint, run CMD with PG* env, always tear down
  pg-task-scope run --profile NAME SCOPE -- SERVER CMD ...   same, plus the MCP stdio proxy (see mcp_proxy.py)

Connection: --admin-dsn or $PGTS_ADMIN_DSN (the broker role); --user-role or $PGTS_USER_ROLE.
Audit JSON lines go to --audit FILE, $PGTS_AUDIT, or stderr.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys

from psycopg.conninfo import conninfo_to_dict

from .audit import AuditLog
from .broker import Broker, PreflightError, ScopeDenied, _iso
from .scope import Scope, ScopeError


def _broker(a) -> Broker:
    dsn = a.admin_dsn or os.environ.get("PGTS_ADMIN_DSN")
    role = a.user_role or os.environ.get("PGTS_USER_ROLE")
    if not dsn:
        sys.exit("pg-task-scope: set --admin-dsn or PGTS_ADMIN_DSN")
    if a.cmd != "sweep" and not role:
        sys.exit("pg-task-scope: set --user-role or PGTS_USER_ROLE")
    audit = a.audit or os.environ.get("PGTS_AUDIT")
    return Broker(dsn, role or "", audit=AuditLog(audit), auth=a.auth, login_host=a.login_host,
                  statement_timeout_ms=a.statement_timeout_ms, strict=a.cmd != "sweep" and not a.no_strict)


def task_env(dsn: str) -> dict:
    """Environment for a child process: DATABASE_URL-style DSN plus libpq PG* variables."""
    d = conninfo_to_dict(dsn)
    env = {"PGTS_DSN": dsn, "PGHOST": d.get("host", ""), "PGPORT": str(d.get("port", "")),
           "PGDATABASE": d.get("dbname", ""), "PGUSER": d.get("user", "")}
    if d.get("password"):
        env["PGPASSWORD"] = d["password"]
    return env


class _Terminated(Exception):
    pass


def _raise_on_signal(*_):
    raise _Terminated()


def run_child(broker: Broker, scope: Scope, ttl: int, task_id: str | None, argv: list[str],
              extra_env=None, wrap=None) -> int:
    """Mint, run argv (or wrap(grant) -> returncode), tear down on exit, SIGINT or SIGTERM."""
    old = {s: signal.signal(s, _raise_on_signal) for s in (signal.SIGTERM, signal.SIGHUP)}
    g = broker.mint(scope, ttl, task_id)
    proc = None
    try:
        if wrap is not None:
            return wrap(g)
        env = {**os.environ, **task_env(g.dsn), **(extra_env(g) if extra_env else {})}
        proc = subprocess.Popen(argv, env=env)
        return proc.wait()
    except (KeyboardInterrupt, _Terminated):
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
        return 130
    finally:
        broker.teardown(g)
        for s, h in old.items():
            signal.signal(s, h)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pg-task-scope", description=__doc__.split("\n\n")[0])
    ap.add_argument("--admin-dsn")
    ap.add_argument("--user-role")
    ap.add_argument("--audit", help="audit JSON-lines file (default: stderr)")
    ap.add_argument("--auth", default="auto", choices=["auto", "password", "none"])
    ap.add_argument("--login-host", help="host or socket directory for the task DSN")
    ap.add_argument("--statement-timeout-ms", type=int, default=60_000)
    ap.add_argument("--no-strict", action="store_true", help="mint even if preflight finds problems")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight")
    m = sub.add_parser("mint")
    m.add_argument("scope"); m.add_argument("--ttl", type=int, default=900); m.add_argument("--task-id")
    t = sub.add_parser("teardown")
    t.add_argument("grant_id")
    s = sub.add_parser("sweep")
    s.add_argument("--older-than", type=int, default=None, help="also drop grants older than N s with no sessions")
    s.add_argument("--dry-run", action="store_true")
    for name in ("exec", "run"):
        e = sub.add_parser(name)
        if name == "run":
            e.add_argument("--profile", required=True)
            e.add_argument("--precheck", action="store_true", help="execute_sql pre-check (defence in depth only)")
        e.add_argument("scope"); e.add_argument("--ttl", type=int, default=900); e.add_argument("--task-id")
        e.add_argument("argv", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)

    try:
        if a.cmd == "preflight":
            b = _broker(a)
            problems = b.preflight()
            print(json.dumps({"ok": not problems, "problems": problems}, indent=2))
            return 0 if not problems else 1
        b = _broker(a)
        if a.cmd == "mint":
            g = b.mint(Scope.load(a.scope), a.ttl, a.task_id)
            print(json.dumps({"grant_id": g.grant_id, "task_id": g.task_id, "login": g.login, "dsn": g.dsn,
                              "expires_at": _iso(g.expires_at), "scope_hash": g.scope_hash}))
            return 0
        if a.cmd == "teardown":
            b.teardown_id(a.grant_id)
            return 0
        if a.cmd == "sweep":
            out = b.sweep(a.older_than, a.dry_run)
            print(json.dumps({"dropped" if not a.dry_run else "would_drop": out}))
            return 0
        argv_ = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
        if not argv_:
            sys.exit(f"pg-task-scope {a.cmd}: give the command after --")
        scope = Scope.load(a.scope)
        if a.cmd == "exec":
            return run_child(b, scope, a.ttl, a.task_id, argv_)
        from .mcp_proxy import load_profile, proxy_main
        prof = load_profile(a.profile)
        return run_child(b, scope, a.ttl, a.task_id, argv_,
                         wrap=lambda g: proxy_main(g, scope, prof, argv_, precheck=a.precheck))
    except (PreflightError, ScopeDenied, ScopeError) as e:
        print(f"pg-task-scope: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
