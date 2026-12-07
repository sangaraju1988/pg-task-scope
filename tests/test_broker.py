# SPDX-License-Identifier: Apache-2.0
"""Live tests of mint / widen / teardown against PostgreSQL 16 on port 55432."""
import json
import time

import psycopg
import pytest

from pg_task_scope import AuditLog, Broker, PreflightError, Scope, ScopeDenied
from conftest import SUPER, admin_dsn, leftovers

A2 = "SELECT region, SUM(amount) AS total FROM orders WHERE order_date >= DATE '2026-10-01' GROUP BY region ORDER BY region"


@pytest.fixture
def probe():
    b = Broker(admin_dsn("probe_db"), "agent_role", audit=AuditLog(False))
    yield b
    b.sweep(older_than_s=0)
    b.close()


@pytest.fixture
def unit():
    b = Broker(admin_dsn("pgts_unit"), "analyst_u", audit=AuditLog(False))
    yield b
    b.sweep(older_than_s=0)
    b.close()


def q(dsn, sql, params=()):
    with psycopg.connect(dsn, autocommit=True) as c:
        return c.execute(sql, params).fetchall()


def sqlstate(dsn, sql):
    try:
        q(dsn, sql)
        return "OK"
    except psycopg.Error as e:
        return e.sqlstate


def test_preflight_rejects_superuser_broker():
    with pytest.raises(PreflightError, match="superuser"):
        Broker(SUPER.replace("dbname=postgres", "dbname=probe_db"), "agent_role", audit=AuditLog(False))


def test_whole_table_view_is_drop_in(probe):
    standing = q("host=127.0.0.1 port=55432 dbname=probe_db user=agent_role password=agent-test-only", A2)
    s = Scope.load("pg_task_scope/examples/orders-whole-table.yaml")
    with probe.task(s) as dsn:
        assert q(dsn, A2) == standing
        assert [d for d in q(dsn, "select * from orders order by 1 limit 1")[0]][0] == 1  # base column order
        assert q(dsn, "show search_path")[0][0].startswith("tse_")
        assert q(dsn, "show default_transaction_read_only") == [("on",)]
        assert q(dsn, "show statement_timeout") == [("1min",)]
    assert leftovers() == (0, 0)


def test_column_and_row_scope(unit):
    s = Scope.from_dict({"tables": {"sales": {"columns": ["region", "amount"],
                                             "rows": [{"column": "sold_on", "op": ">=", "value": "2026-10-01"}]}}})
    with unit.task(s) as dsn:
        assert sorted(q(dsn, "select region, amount from sales")) == sorted(
            [("East", 100), ("West", 200), ("O'Hara", 50)])  # North removed by the user role's RLS, Sep by the filter
        assert sqlstate(dsn, "select note from sales") == "42703"  # column not in the view
        assert sqlstate(dsn, "select * from public.sales") == "42501"


def test_literal_injection_is_inert(unit):
    s = Scope.from_dict({"tables": {"sales": {"columns": ["region"],
                                             "rows": [{"column": "region", "op": "in", "value": ["x' OR '1'='1", "O'Hara"]}]}}})
    with unit.task(s) as dsn:
        assert q(dsn, "select region from sales") == [("O'Hara",)]


def test_mint_denied_outside_user_privileges(unit):
    s = Scope.from_dict({"tables": {"sales": {"columns": ["region", "margin"]}}})
    with pytest.raises(ScopeDenied, match="sales.margin"):
        unit.mint(s)
    assert unit.audit.records[-1]["event"] == "deny"
    assert leftovers() == (0, 0)


def test_view_bounded_by_user_rls_even_if_scope_asks_for_more(unit):
    s = Scope.from_dict({"tables": {"sales": {"columns": ["region"], "rows": [{"column": "region", "op": "=", "value": "North"}]}}})
    with unit.task(s) as dsn:
        assert q(dsn, "select count(*) from sales") == [(0,)]


def test_widen_columns_and_relax(unit):
    s = Scope.from_dict({"tables": {"sales": {"columns": ["id", "region"],
                                             "rows": [{"column": "region", "op": "=", "value": "East"}]}}})
    with unit.task_grant(s) as g:
        assert q(g.dsn, "select count(*) from sales") == [(2,)]
        unit.widen(g, columns={"sales": ["amount"]}, relax={"sales": "*"}, reason="need totals for all regions")
        assert q(g.dsn, "select count(*), sum(amount) from sales") == [(4, 750)]
        assert [d.name for d in psycopg.connect(g.dsn).execute("select * from sales").description] == ["id", "region", "amount"]
        with pytest.raises(ScopeDenied, match="margin"):
            unit.widen(g, columns={"sales": ["margin"]}, reason="want margin")
        with pytest.raises(ScopeDenied, match="reason"):
            unit.widen(g, columns={"sales": ["note"]}, reason=" ")
        events = [(r["event"], r.get("action")) for r in unit.audit.records]
        assert events[-3:] == [("widen", "widen"), ("deny", "widen"), ("deny", "widen")]


def test_widen_budget(unit):
    unit.max_widen = 1
    s = Scope.from_dict({"tables": {"sales": {"columns": ["id"]}}})
    with unit.task_grant(s) as g:
        unit.widen(g, columns={"sales": ["region"]}, reason="r1")
        with pytest.raises(ScopeDenied, match="budget"):
            unit.widen(g, columns={"sales": ["amount"]}, reason="r2")


def test_audit_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    b = Broker(admin_dsn("probe_db"), "agent_role", audit=AuditLog(path), principal="alice")
    s = Scope.load("pg_task_scope/examples/orders-whole-table.yaml")
    with b.task_grant(s, task_id="t-1") as g:
        pw = g.password
    b.close()
    text = path.read_text()
    assert pw not in text and "SCRAM" not in text
    recs = [json.loads(l) for l in text.splitlines()]
    assert [r["event"] for r in recs] == ["mint", "teardown"]
    for r in recs:
        assert r["task_id"] == "t-1" and r["principal"] == "alice" and r["scope_hash"] == s.hash() and r["ts"]


def test_valid_until_and_comment(probe):
    s = Scope.load("pg_task_scope/examples/orders-whole-table.yaml")
    with probe.task_grant(s, ttl_s=120, task_id="ttl") as g:
        with psycopg.connect(SUPER, autocommit=True) as c:
            vu, com = c.execute("select rolvaliduntil, shobj_description(oid,'pg_authid') from pg_roles where rolname=%s",
                                (g.login,)).fetchone()
        assert abs(vu.timestamp() - g.expires_at) < 3
        assert json.loads(com)["expires_at"] >= int(g.expires_at)


def test_teardown_kills_sessions_and_is_verified(probe):
    s = Scope.load("pg_task_scope/examples/orders-whole-table.yaml")
    g = probe.mint(s)
    held = psycopg.connect(g.dsn, autocommit=True)
    held.execute("select 1")
    probe.teardown(g)
    assert probe.audit.records[-1]["sessions_terminated"] == 1
    with pytest.raises(psycopg.OperationalError):
        held.execute("select 1")
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(g.dsn)
    probe.teardown(g)  # idempotent
    assert leftovers() == (0, 0)
