# SPDX-License-Identifier: Apache-2.0
"""Declarative task scope: table -> (columns, conjunctive literal-only row filter).

A scope document (YAML or JSON, see ``scope.schema.json``)::

    version: 1
    base_schema: public            # optional, default "public"
    tables:
      orders:
        columns: [order_id, region, amount, order_date]
        rows:                      # optional; all conjuncts must hold
          - {column: region, op: in, value: [East, West]}
          - {column: order_date, op: between, value: ["2026-10-01", "2026-12-31"]}

Predicates are literal-only. Values are type-checked here and rendered with psycopg's ``sql.Literal`` (driver
quoting) by :mod:`pg_task_scope.ddl`; no caller text is ever spliced into SQL. PostgreSQL does not accept bind
parameters in ``CREATE VIEW``, so driver-side literal quoting is the strongest form available for a view body.
Strings holding NUL or lone surrogates are refused here, before any SQL is built. ``tests/test_literals.py`` checks
hostile values (quotes, backslashes, dollar quotes, comment markers, Unicode, long strings) against a parameterized
query, also with ``standard_conforming_strings = off``.
"""
from __future__ import annotations

import datetime as dt
import decimal
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

OPS = ("=", "in", "between", ">=", "<=")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]{0,62}$")
SCALARS = (str, int, float, bool, decimal.Decimal, dt.date, dt.datetime)


class ScopeError(ValueError):
    pass


def _ident(name: str, what: str) -> str:
    if not isinstance(name, str) or not IDENT_RE.match(name):
        raise ScopeError(f"invalid {what} name {name!r} (letters, digits, _ and $; max 63 chars)")
    return name


def _scalar(v: Any, where: str) -> Any:
    if v is None or not isinstance(v, SCALARS):
        raise ScopeError(f"{where}: value must be a string, number, boolean or date, not {type(v).__name__}")
    if isinstance(v, float) and v != v:
        raise ScopeError(f"{where}: NaN is not allowed")
    if isinstance(v, str):
        if "\x00" in v:
            raise ScopeError(f"{where}: NUL characters are not allowed (PostgreSQL text cannot hold them)")
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise ScopeError(f"{where}: string is not valid Unicode (lone surrogate)") from None
    return v


def _canon(v: Any) -> Any:
    if isinstance(v, (dt.date, dt.datetime)):
        return v.isoformat()
    if isinstance(v, decimal.Decimal):
        return str(v)
    return v


@dataclass(frozen=True)
class Filter:
    column: str
    op: str
    value: Any

    def __post_init__(self):
        _ident(self.column, "column")
        if self.op not in OPS:
            raise ScopeError(f"unsupported op {self.op!r}; allowed: {', '.join(OPS)}")
        where = f"filter on {self.column}"
        if self.op == "in":
            if isinstance(self.value, (str, bytes)) or not isinstance(self.value, Iterable):
                raise ScopeError(f"{where}: 'in' needs a list")
            vals = tuple(_scalar(x, where) for x in self.value)
            if not vals:
                raise ScopeError(f"{where}: 'in' needs at least one value")
            object.__setattr__(self, "value", tuple(sorted(set(vals), key=lambda x: (type(x).__name__, repr(x)))))
        elif self.op == "between":
            if isinstance(self.value, (str, bytes)) or not isinstance(self.value, Iterable) or len(list(self.value)) != 2:
                raise ScopeError(f"{where}: 'between' needs [low, high]")
            lo, hi = (_scalar(x, where) for x in self.value)
            object.__setattr__(self, "value", (lo, hi))
        else:
            _scalar(self.value, where)

    @classmethod
    def from_dict(cls, d: Mapping) -> "Filter":
        extra = set(d) - {"column", "op", "value"}
        if extra:
            raise ScopeError(f"unknown filter keys {sorted(extra)}")
        try:
            return cls(d["column"], d["op"], d["value"])
        except KeyError as e:
            raise ScopeError(f"filter is missing {e.args[0]!r}") from None

    def to_dict(self) -> dict:
        v = [_canon(x) for x in self.value] if self.op in ("in", "between") else _canon(self.value)
        return {"column": self.column, "op": self.op, "value": v}


@dataclass(frozen=True)
class TableScope:
    columns: frozenset
    rows: frozenset = field(default_factory=frozenset)  # of Filter, conjunctive

    def __post_init__(self):
        cols = frozenset(_ident(c, "column") for c in self.columns)
        if not cols:
            raise ScopeError("a table scope needs at least one column")
        object.__setattr__(self, "columns", cols)
        object.__setattr__(self, "rows", frozenset(self.rows))


@dataclass(frozen=True)
class Scope:
    tables: Mapping[str, TableScope]  # key: "table" or "schema.table"
    base_schema: str = "public"

    def __post_init__(self):
        _ident(self.base_schema, "schema")
        if not self.tables:
            raise ScopeError("scope has no tables")
        seen = {}
        for key in self.tables:
            parts = key.split(".")
            if len(parts) > 2:
                raise ScopeError(f"table key {key!r}: use table or schema.table")
            for p in parts:
                _ident(p, "table/schema")
            if parts[-1] in seen:
                raise ScopeError(f"tables {seen[parts[-1]]!r} and {key!r} would map to the same view name")
            seen[parts[-1]] = key

    # ---- construction ----
    @classmethod
    def from_dict(cls, d: Mapping) -> "Scope":
        if not isinstance(d, Mapping):
            raise ScopeError("scope document must be a mapping")
        if d.get("version", 1) != 1:
            raise ScopeError(f"unsupported scope version {d.get('version')!r}")
        extra = set(d) - {"version", "base_schema", "tables", "description"}
        if extra:
            raise ScopeError(f"unknown top-level keys {sorted(extra)}")
        tables = {}
        for t, v in (d.get("tables") or {}).items():
            extra = set(v) - {"columns", "rows"}
            if extra:
                raise ScopeError(f"table {t!r}: unknown keys {sorted(extra)}")
            if "columns" not in v:
                raise ScopeError(f"table {t!r}: 'columns' is required")
            tables[t] = TableScope(frozenset(v["columns"]), frozenset(Filter.from_dict(f) for f in v.get("rows", ())))
        return cls(tables, d.get("base_schema", "public"))

    @classmethod
    def load(cls, path: str | os.PathLike) -> "Scope":
        text = open(path, encoding="utf-8").read()
        if str(path).endswith((".yaml", ".yml")):
            try:
                import yaml  # optional extra: pip install pg-task-scope[yaml]
            except ImportError:
                raise ScopeError("YAML scopes need PyYAML: pip install 'pg-task-scope[yaml]' (or use JSON)") from None
            return cls.from_dict(yaml.safe_load(text))
        return cls.from_dict(json.loads(text))

    @classmethod
    def tables_only(cls, tables_to_columns: Mapping[str, Iterable[str]], base_schema: str = "public") -> "Scope":
        return cls({t: TableScope(frozenset(c)) for t, c in tables_to_columns.items()}, base_schema)

    # ---- serialisation ----
    def to_dict(self) -> dict:
        out = {"version": 1, "base_schema": self.base_schema, "tables": {}}
        for t, ts in sorted(self.tables.items()):
            e = {"columns": sorted(ts.columns)}
            if ts.rows:
                e["rows"] = sorted((f.to_dict() for f in ts.rows), key=lambda x: json.dumps(x, sort_keys=True))
            out["tables"][t] = e
        return out

    def hash(self) -> str:
        """sha256 of the canonical JSON form; recorded in every audit line."""
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    # ---- helpers ----
    def source(self, key: str) -> tuple[str, str]:
        """(schema, table) of the base relation a view reads from."""
        parts = key.split(".")
        return (parts[0], parts[1]) if len(parts) == 2 else (self.base_schema, parts[0])

    def view_names(self) -> dict[str, str]:
        return {k: k.split(".")[-1] for k in self.tables}

    def cols(self) -> set[tuple[str, str]]:
        return {(t, c) for t, ts in self.tables.items() for c in ts.columns}

    def leq(self, other: "Scope") -> bool:
        """self ⊑ other: every table/column of self is in other and other's filters are a subset of self's."""
        for t, ts in self.tables.items():
            o = other.tables.get(t)
            if o is None or not ts.columns <= o.columns or not o.rows <= ts.rows:
                return False
        return True

    def widened(self, columns: Mapping[str, Iterable[str]] | None = None,
                relax: Mapping[str, Iterable[str] | str] | None = None) -> "Scope":
        """Add columns (possibly of new tables) and drop filters. Never narrows.

        relax: {table: "*"} drops every filter on the table; {table: [col, ...]} drops filters on those columns.
        """
        tables = dict(self.tables)
        for t, cs in (columns or {}).items():
            cur = tables.get(t)
            tables[t] = TableScope((cur.columns if cur else frozenset()) | frozenset(cs), cur.rows if cur else frozenset())
        for t, what in (relax or {}).items():
            if t not in tables:
                raise ScopeError(f"relax: table {t!r} is not in scope")
            keep = frozenset() if what == "*" else frozenset(f for f in tables[t].rows if f.column not in set(what))
            tables[t] = TableScope(tables[t].columns, keep)
        return Scope(tables, self.base_schema)
