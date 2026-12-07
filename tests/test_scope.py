# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import json
import pathlib

import jsonschema
import pytest
import yaml

from pg_task_scope import Filter, Scope, ScopeError, TableScope
from pg_task_scope.ddl import predicate, scram_verifier

PKG = pathlib.Path(__file__).resolve().parent.parent / "pg_task_scope"


def test_examples_validate_against_schema_and_load():
    schema = json.loads((PKG / "scope.schema.json").read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    files = sorted((PKG / "examples").glob("*"))
    assert len(files) == 3
    for f in files:
        jsonschema.validate(yaml.safe_load(f.read_text()), schema, cls=jsonschema.Draft202012Validator)
        Scope.load(f)


@pytest.mark.parametrize("bad", [
    {"tables": {}},
    {"tables": {"t": {"columns": []}}},
    {"tables": {"t; drop table x": {"columns": ["a"]}}},
    {"tables": {"t": {"columns": ["a b"]}}},
    {"tables": {"t": {"columns": ["a"], "rows": [{"column": "a", "op": "like", "value": "%"}]}}},
    {"tables": {"t": {"columns": ["a"], "rows": [{"column": "a", "op": "in", "value": "x"}]}}},
    {"tables": {"t": {"columns": ["a"], "rows": [{"column": "a", "op": "between", "value": [1]}]}}},
    {"tables": {"t": {"columns": ["a"], "rows": [{"column": "a", "op": "=", "value": None}]}}},
    {"tables": {"t": {"columns": ["a"], "rows": [{"column": "a", "op": "=", "value": {"sql": "1=1"}}]}}},
    {"tables": {"t": {"columns": ["a"], "where": "1=1"}}},
    {"tables": {"a.t": {"columns": ["a"]}, "b.t": {"columns": ["a"]}}},
])
def test_invalid_scopes_rejected(bad):
    with pytest.raises(ScopeError):
        Scope.from_dict(bad)


def test_hash_is_canonical():
    a = Scope.from_dict({"tables": {"t": {"columns": ["b", "a"], "rows": [
        {"column": "x", "op": "in", "value": [2, 1]}, {"column": "y", "op": "=", "value": 1}]}}})
    b = Scope.from_dict({"version": 1, "base_schema": "public", "tables": {"t": {"columns": ["a", "b"], "rows": [
        {"column": "y", "op": "=", "value": 1}, {"column": "x", "op": "in", "value": [1, 2]}]}}})
    assert a.hash() == b.hash() and a == b


def test_literals_are_quoted_not_spliced():
    import psycopg
    f = Filter("region", "=", "x' OR '1'='1")
    rendered = predicate(f).as_string(None)
    assert rendered == "\"region\" = 'x'' OR ''1''=''1'"
    assert predicate(Filter("d", "between", [dt.date(2026, 1, 1), dt.date(2026, 2, 1)])).as_string(None).startswith('"d" BETWEEN')


def test_widened_never_narrows():
    s = Scope.from_dict({"tables": {"t": {"columns": ["a"], "rows": [{"column": "a", "op": "=", "value": 1}]}}})
    w = s.widened(columns={"t": ["b"], "u": ["c"]}, relax={"t": "*"})
    assert s.leq(w) and not w.leq(s)
    assert w.tables["t"].rows == frozenset() and w.tables["u"].columns == {"c"}


def test_scram_verifier_matches_rfc7677_vector():
    # RFC 7677 section 3: user "user", password "pencil", salt W22ZaJ0SNY7soEsUEjb6gQ==, i=4096
    import base64
    v = scram_verifier("pencil", 4096, base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ=="))
    assert v.startswith("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$")
    stored, server = v.split("$")[2].split(":")
    # ServerSignature in the RFC is derived from ServerKey; check ServerKey via the published ServerSignature
    import hashlib, hmac
    auth_msg = (b"n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                b"s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0")
    sig = hmac.new(base64.b64decode(server), auth_msg, hashlib.sha256).digest()
    assert base64.b64encode(sig).decode() == "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
