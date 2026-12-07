# SPDX-License-Identifier: Apache-2.0
"""Secrets in logs, expiry at the database, reaper, crash safety (PROMPT step 3)."""
import json
import os
import signal
import subprocess
import sys
import time

import psycopg
import pytest

from pg_task_scope import AuditLog, Broker, Scope
from conftest import ROOT, admin_dsn, leftovers

LOG = ROOT / ".pgdata" / "server.log"
SCOPE = str(ROOT / "pg_task_scope" / "examples" / "orders-whole-table.yaml")
CLI = [sys.executable, "-m", "pg_task_scope.cli"]
ENV = {**os.environ, "PGTS_ADMIN_DSN": admin_dsn("probe_db"), "PGTS_USER_ROLE": "agent_role", "PGTS_AUDIT": os.devnull}


def broker(**kw):
    return Broker(admin_dsn("probe_db"), "agent_role", audit=AuditLog(False), **kw)


@pytest.mark.parametrize("mode,host", [("password", None), ("none", "/tmp/pgts-55432")])
def test_no_plaintext_password_in_server_log(mode, host):
    with psycopg.connect(admin_dsn("probe_db"), autocommit=True) as c:
        assert c.execute("show log_statement").fetchone()[0] == "all"
    start = LOG.stat().st_size
    b = broker(auth=mode, login_host=host)
    with b.task_grant(Scope.load(SCOPE)) as g:
        with psycopg.connect(g.dsn, autocommit=True) as c:
            c.execute("select count(*) from orders").fetchone()
        secret = g.password
    b.close()
    time.sleep(0.3)
    with open(LOG, "rb") as f:
        f.seek(start)
        new = f.read().decode(errors="replace")
    assert f"CREATE ROLE \"{g.login}\"" in new  # we are looking at the right log window
    if mode == "password":
        assert secret and secret not in new
        assert "SCRAM-SHA-256$4096:" in new  # the verifier is logged, the password never is
    else:
        assert secret is None and "PASSWORD NULL" in new and "SCRAM-SHA-256$" not in new.split(g.login, 1)[1][:400]


def test_expiry_enforced_by_database_and_swept():
    b = broker()
    g = b.mint(Scope.load(SCOPE), ttl_s=1)
    time.sleep(2.5)
    with pytest.raises(psycopg.OperationalError, match="password authentication failed"):
        psycopg.connect(g.dsn)  # VALID UNTIL has passed
    out = b.sweep()
    assert [r["why"] for r in out if r["grant_id"] == g.grant_id] == ["expired"]
    b.close()
    assert leftovers() == (0, 0)


def test_sweep_spares_live_grants():
    b = broker()
    with b.task_grant(Scope.load(SCOPE), ttl_s=600) as g, psycopg.connect(g.dsn) as held:
        held.execute("select 1")
        assert b.sweep() == [] and b.sweep(older_than_s=0) == []
    b.close()


def test_sigkill_mid_task_then_sweep():
    code = ("import sys,time,psycopg\n"
            "from pg_task_scope import Broker, Scope, AuditLog\n"
            f"b=Broker({admin_dsn('probe_db')!r},'agent_role',audit=AuditLog(False))\n"
            f"g=b.mint(Scope.load({SCOPE!r}),ttl_s=600)\n"
            "c=psycopg.connect(g.dsn); c.execute('select 1')\n"
            "print(g.grant_id, flush=True); time.sleep(60)\n")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    gid = p.stdout.readline().strip()
    os.kill(p.pid, signal.SIGKILL)
    p.wait()
    assert leftovers() == (1, 2)  # the broker died: schema and both roles remain
    for _ in range(50):  # the server notices the dead client's socket
        if subprocess.run(CLI + ["sweep", "--older-than", "0"], env=ENV, capture_output=True, text=True).stdout.count(gid):
            break
        time.sleep(0.1)
    assert leftovers() == (0, 0)


def test_sigint_and_sigterm_on_exec_tear_down():
    for sig in (signal.SIGINT, signal.SIGTERM):
        p = subprocess.Popen(CLI + ["exec", SCOPE, "--", "sleep", "30"], env=ENV)
        for _ in range(100):
            if leftovers() == (1, 2):
                break
            time.sleep(0.05)
        assert leftovers() == (1, 2)
        p.send_signal(sig)
        assert p.wait(20) == 130
        assert leftovers() == (0, 0)


def test_concurrent_sweeps_are_safe():
    b = broker()
    gids = [b.mint(Scope.load(SCOPE), ttl_s=600).grant_id for _ in range(8)]  # orphans: never torn down
    b.close()
    procs = [subprocess.Popen(CLI + ["sweep", "--older-than", "0"], env=ENV, stdout=subprocess.PIPE, text=True)
             for _ in range(4)]
    outs = [json.loads(p.communicate(timeout=60)[0]) for p in procs]
    assert all(p.returncode == 0 for p in procs)
    dropped = [r["grant_id"] for o in outs for r in o["dropped"] if "error" not in r]
    assert sorted(set(dropped)) == sorted(gids)
    assert leftovers() == (0, 0)


def test_twenty_concurrent_mints_do_not_collide():
    import threading
    out, errs = [], []

    def one(i):
        try:
            b = broker()
            g = b.mint(Scope.load(SCOPE), task_id=f"c{i}")
            with psycopg.connect(g.dsn) as c:
                out.append((g.login, c.execute("select count(*) from orders").fetchone()[0]))
            b.teardown(g)
            b.close()
        except Exception as e:  # noqa: BLE001
            errs.append(repr(e))
    ts = [threading.Thread(target=one, args=(i,)) for i in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert errs == [] and len({l for l, _ in out}) == 20 and all(n == 9 for _, n in out)
    assert leftovers() == (0, 0)
