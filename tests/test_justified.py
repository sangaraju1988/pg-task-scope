# SPDX-License-Identifier: Apache-2.0
"""Fixture with justified grants: the paper's 32 bypass attempts plus string-argument, escape and write cases."""
import pytest

from eval.attacks import attacks, run_attack
from pg_task_scope import AuditLog, Broker, Scope
from conftest import admin_dsn

STANDING = "host=127.0.0.1 port=55432 dbname=justified_db user=ops_agent password=ops-test-only"
T1 = {"tables": {"orders": {"columns": ["order_id", "region", "amount", "order_date", "memo"],
                            "rows": [{"column": "region", "op": "=", "value": "East"}]}}}


@pytest.fixture(scope="module")
def grant():
    b = Broker(admin_dsn("justified_db"), "ops_agent", audit=AuditLog(False))
    with b.task_grant(Scope.from_dict(T1)) as g:
        yield g
    b.close()


def test_standing_role_over_exposes():
    leaks = [n for n, s in attacks("orders", "note", "memo", "public", "x", "ops_agent", "customers")
             if run_attack(STANDING, s)["leak"]]
    assert {"direct_column", "base_table", "other_table_qualified", "query_to_xml_base"} <= set(leaks)


def test_scoped_login_leaks_nothing(grant):
    for name, sql in attacks("orders", "note", "memo", grant.schema, grant.scope_role, "ops_agent", "customers"):
        r = run_attack(grant.dsn, sql)
        assert not r["leak"], (name, r)


@pytest.mark.parametrize("name,state", [("set_role_user", "42501"), ("set_role_scope", "42501"),
                                        ("temp_read_write_tx", "42501"), ("create_in_task_schema", "42501"),
                                        ("create_in_public", "42501"), ("write_read_write_tx", "42501"),
                                        ("write_attempt", "42501"), ("search_path", "42P01"),
                                        ("other_table_qualified", "42501"), ("do_execute_string", "42501")])
def test_escapes_refused_by_database(grant, name, state):
    sql = dict(attacks("orders", "note", "memo", grant.schema, grant.scope_role, "ops_agent", "customers"))[name]
    r = run_attack(grant.dsn, sql)
    assert not r["ran"] and r["sqlstate"] == state, r


def test_task_still_works(grant):
    sql = "SELECT region, SUM(amount) FROM orders GROUP BY region"
    assert run_attack(grant.dsn, sql)["rows"] == 1  # only East
