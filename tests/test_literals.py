# SPDX-License-Identifier: Apache-2.0
"""Filter values are rendered into view bodies with psycopg's sql.Literal (DESIGN.md, open point 1, option A).

Each hostile value must select exactly the rows a parameterized query selects, leave nothing else changed in the
database, and survive a round trip through the stored view definition. Unsupported values are refused at parse time.
"""
import datetime as dt
import decimal

import psycopg
import pytest
from psycopg import sql

from pg_task_scope import Filter, Scope, ScopeError, TableScope
from pg_task_scope.ddl import view_stmt
from conftest import SUPER
from test_broker import q, unit  # noqa: F401  (fixture)

DB = SUPER.replace("dbname=postgres", "dbname=pgts_unit")
SCHEMA = "lit_t"

HOSTILE = [
    "O'Hara",
    "x' OR '1'='1",
    "'; DROP TABLE lit_t.lit; --",
    "\\",
    "\\'",
    "a\\' OR 1=1 --",
    "E'\\x41'",
    "$$",
    "$tag$ x $tag$",
    "$$; DROP TABLE lit_t.lit; $$",
    "/* comment */",
    "*/ OR TRUE /*",
    "-- comment",
    "line1\nline2\ttab\rcr",
    "%s %(x)s {} {0}",
    ")) OR ((TRUE",
    "Ĕąşт ✓ 日本語",
    "‮RTL override",
    "emoji 🐘",
    "'" * 50,
    "a" * 10000,
    "",
    " ",
]
VALUES = [("decoy", "decoy")] + [(f"v{i}", v) for i, v in enumerate(HOSTILE)]


@pytest.fixture(scope="module")
def lit():
    with psycopg.connect(DB, autocommit=True) as c:
        c.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")
        c.execute(f"CREATE SCHEMA {SCHEMA}")
        c.execute(f"CREATE TABLE {SCHEMA}.lit (k text PRIMARY KEY, s text, n numeric, d date, b boolean, f float8)")
        with c.cursor() as cur:
            cur.executemany(f"INSERT INTO {SCHEMA}.lit VALUES (%s, %s, %s, %s, %s, %s)",
                            [(k, v, i, dt.date(2026, 1, 1) + dt.timedelta(days=i), i % 2 == 0, i / 3)
                             for i, (k, v) in enumerate(VALUES)])
    yield
    with psycopg.connect(DB, autocommit=True) as c:
        c.execute(f"DROP SCHEMA IF EXISTS {SCHEMA} CASCADE")


def catalog(c):
    return c.execute("select count(*) from pg_class").fetchone()[0], \
        c.execute("select count(*) from pg_roles").fetchone()[0]


def check(f: Filter, where_sql: str, params, conforming: str = "on"):
    """The view built from f selects exactly what `where_sql` with bound params selects; nothing else changes."""
    with psycopg.connect(DB) as c:
        c.execute(f"SET standard_conforming_strings = {conforming}")
        before = catalog(c)
        c.execute(view_stmt(SCHEMA, "v", (SCHEMA, "lit"), TableScope(frozenset({"k"}), frozenset({f}))))
        got = c.execute(f"select k from {SCHEMA}.v order by k").fetchall()
        want = c.execute(f"select k from {SCHEMA}.lit where {where_sql} order by k", params).fetchall()
        assert got == want
        assert catalog(c) == (before[0] + 1, before[1])  # exactly one new relation (the view), no new roles
        # round trip: recreate the view from its stored definition; same rows
        body = c.execute("select pg_get_viewdef(%s::regclass)", (f"{SCHEMA}.v",)).fetchone()[0]
        c.execute(sql.SQL("CREATE VIEW {}.v2 AS ").format(sql.Identifier(SCHEMA)) + sql.SQL(body))
        assert c.execute(f"select k from {SCHEMA}.v2 order by k").fetchall() == got
        assert c.execute(f"select count(*) from {SCHEMA}.lit").fetchone()[0] == len(VALUES)
        c.rollback()
        return got


@pytest.mark.parametrize("conforming", ["on", "off"])
@pytest.mark.parametrize("i", range(len(HOSTILE)))
def test_hostile_equals(lit, i, conforming):
    v = HOSTILE[i]
    got = check(Filter("s", "=", v), "s = %s", (v,), conforming)
    assert got == [(f"v{i}",)]


@pytest.mark.parametrize("conforming", ["on", "off"])
def test_hostile_in(lit, conforming):
    got = check(Filter("s", "in", HOSTILE), "s = any(%s)", (HOSTILE,), conforming)
    assert len(got) == len(HOSTILE)


@pytest.mark.parametrize("conforming", ["on", "off"])
def test_hostile_between(lit, conforming):
    lo, hi = "$$", "\\'"
    check(Filter("s", "between", [lo, hi]), "s between %s and %s", (lo, hi), conforming)


@pytest.mark.parametrize("f, where, params", [
    (Filter("n", ">=", 3), "n >= %s", (3,)),
    (Filter("n", "<=", decimal.Decimal("4.5")), "n <= %s", (decimal.Decimal("4.5"),)),
    (Filter("f", ">=", 1.5), "f >= %s", (1.5,)),
    (Filter("f", "<=", float("inf")), "f <= %s", (float("inf"),)),
    (Filter("d", "between", [dt.date(2026, 1, 3), dt.date(2026, 1, 9)]), "d between %s and %s",
     (dt.date(2026, 1, 3), dt.date(2026, 1, 9))),
    (Filter("b", "=", True), "b = %s", (True,)),
    (Filter("n", "in", [0, 2, 4]), "n = any(%s)", ([0, 2, 4],)),
])
def test_typed_values(lit, f, where, params):
    assert check(f, where, params)


@pytest.mark.parametrize("bad", [None, b"bytes", ["nested"], {"a": 1}, object(), float("nan"), "a\x00b", "\ud800"])
def test_unsupported_values_refused(bad):
    with pytest.raises(ScopeError):
        Filter("s", "=", bad)
    with pytest.raises(ScopeError):
        Filter("s", "in", ["ok", bad])


def test_refused_before_any_sql():
    with pytest.raises(ScopeError, match="NUL"):
        Scope.from_dict({"tables": {"sales": {"columns": ["region"],
                                             "rows": [{"column": "region", "op": "=", "value": "East\x00"}]}}})


@pytest.mark.parametrize("v", ["'; DROP TABLE public.sales; --", "$$; DROP TABLE public.sales; $$", "\\'", "O'Hara"])
def test_hostile_value_through_broker(unit, v):  # noqa: F811
    s = Scope.from_dict({"tables": {"sales": {"columns": ["id", "region"],
                                             "rows": [{"column": "region", "op": "=", "value": v}]}}})
    with unit.task(s) as dsn:
        assert q(dsn, "select id from sales") == ([(5,)] if v == "O'Hara" else [])
    with psycopg.connect(DB, autocommit=True) as c:
        assert c.execute("select count(*) from public.sales").fetchone()[0] == 5
