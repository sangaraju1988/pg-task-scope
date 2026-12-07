# SPDX-License-Identifier: Apache-2.0
"""Compile a Scope into the paper's ephemeral objects (``tse/compile.py``), as psycopg ``sql.Composed`` statements.

Per task, with id = 12 random hex digits:
  schema  tse_<id>        owned by the broker; CREATE granted to the user role U only while its views are made
  views   tse_<id>.<t>    WITH (security_barrier), SELECT <scoped columns> FROM <base>.<t> WHERE <filters>;
                          OWNED BY U, so U's column grants and RLS apply (result is bounded by U)
  role    tse_r_<id>      NOLOGIN: USAGE on the schema, SELECT on the views, CONNECT on the database
  role    tse_l_<id>      LOGIN: member of tse_r_<id> WITH INHERIT TRUE, SET FALSE; search_path, read-only and
                          statement_timeout pinned; VALID UNTIL = task expiry; CONNECTION LIMIT; SCRAM verifier
                          (never the password) or no password at all
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

from psycopg import sql

from .scope import Filter, Scope, TableScope

SCRAM_ITERATIONS = 4096  # PostgreSQL's default scram_iterations


def scram_verifier(password: str, iterations: int = SCRAM_ITERATIONS, salt: bytes | None = None) -> str:
    """RFC 5802 / 7677 SCRAM-SHA-256 verifier in PostgreSQL's stored format.

    The password must be ASCII (generated passwords are hex), so SASLprep is the identity.
    """
    if not password.isascii():
        raise ValueError("scram_verifier: only ASCII passwords are supported")
    salt = salt or os.urandom(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = lambda b: base64.b64encode(b).decode()
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def predicate(f: Filter) -> sql.Composable:
    col = sql.Identifier(f.column)
    if f.op == "in":
        return sql.SQL("{} IN ({})").format(col, sql.SQL(", ").join(sql.Literal(v) for v in f.value))
    if f.op == "between":
        return sql.SQL("{} BETWEEN {} AND {}").format(col, sql.Literal(f.value[0]), sql.Literal(f.value[1]))
    return sql.SQL("{} {} {}").format(col, sql.SQL(f.op), sql.Literal(f.value))  # op is from a fixed allowlist


def view_stmt(schema: str, view: str, src: tuple[str, str], ts: TableScope, columns: list[str] | None = None,
              replace: bool = False) -> sql.Composed:
    cols = columns if columns is not None else sorted(ts.columns)
    where = sql.SQL("")
    if ts.rows:
        conj = sorted(ts.rows, key=lambda f: json.dumps(f.to_dict(), sort_keys=True))
        where = sql.SQL(" WHERE ") + sql.SQL(" AND ").join(predicate(f) for f in conj)
    return sql.SQL("CREATE {}VIEW {}.{} WITH (security_barrier = true) AS SELECT {} FROM {}.{}{}").format(
        sql.SQL("OR REPLACE " if replace else ""), sql.Identifier(schema), sql.Identifier(view),
        sql.SQL(", ").join(sql.Identifier(c) for c in cols), sql.Identifier(src[0]), sql.Identifier(src[1]), where)


def mint_stmts(*, schema: str, scope_role: str, login: str, user_role: str, database: str, scope: Scope,
               verifier: str | None, valid_until: str, comment: dict, statement_timeout_ms: int,
               connection_limit: int, column_order: dict[str, list[str]] | None = None) -> list[sql.Composed]:
    I, L = sql.Identifier, sql.Literal
    s, R, Lg, U, D = I(schema), I(scope_role), I(login), I(user_role), I(database)
    out = [sql.SQL("CREATE SCHEMA {}").format(s),
           sql.SQL("GRANT USAGE, CREATE ON SCHEMA {} TO {}").format(s, U),
           sql.SQL("SET LOCAL ROLE {}").format(U)]
    order = column_order or {}
    out += [view_stmt(schema, v, scope.source(k), scope.tables[k], order.get(k))
            for k, v in sorted(scope.view_names().items())]
    out += [sql.SQL("RESET ROLE"),
            sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}").format(s, U),
            sql.SQL("CREATE ROLE {} NOLOGIN").format(R),
            sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(s, R),
            sql.SQL("SET LOCAL ROLE {}").format(U),
            sql.SQL("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {}").format(s, R),
            sql.SQL("RESET ROLE"),
            sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(D, R),
            sql.SQL("CREATE ROLE {} LOGIN {} CONNECTION LIMIT {} VALID UNTIL {}").format(
                Lg, sql.SQL("PASSWORD {}").format(L(verifier)) if verifier else sql.SQL("PASSWORD NULL"),
                L(int(connection_limit)), L(valid_until)),
            sql.SQL("COMMENT ON ROLE {} IS {}").format(Lg, L(json.dumps(comment, sort_keys=True))),
            sql.SQL("GRANT {} TO {} WITH INHERIT TRUE, SET FALSE").format(R, Lg),
            sql.SQL("ALTER ROLE {} IN DATABASE {} SET search_path = {}").format(Lg, D, s),
            sql.SQL("ALTER ROLE {} IN DATABASE {} SET default_transaction_read_only = on").format(Lg, D),
            sql.SQL("ALTER ROLE {} IN DATABASE {} SET statement_timeout = {}").format(Lg, D, L(int(statement_timeout_ms)))]
    return out
