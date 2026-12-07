# SPDX-License-Identifier: Apache-2.0
"""Broker: mint, widen, tear down and sweep task-scoped PostgreSQL logins (paper broker, ``tse/compile.py``).

The broker role needs: LOGIN CREATEROLE (not superuser, no BYPASSRLS); ``GRANT <user role> TO broker WITH INHERIT
FALSE, SET TRUE``; ``CONNECT, CREATE ON DATABASE ... WITH GRANT OPTION``; ``pg_signal_backend``. See OPERATIONS.md.
"""
from __future__ import annotations

import contextlib
import dataclasses
import datetime as dt
import json
import re
import secrets
import threading
import time
from typing import Iterable, Iterator, Mapping

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from . import ddl
from .audit import AuditLog
from .scope import Scope, ScopeError

ID_RE = re.compile(r"^[0-9a-f]{12}$")
SCHEMA_RE = r"^tse_[0-9a-f]{12}$"
ROLE_RE = r"^tse_[rl]_[0-9a-f]{12}$"
AUTH_MODES = ("auto", "password", "none")


class PreflightError(RuntimeError):
    pass


class ScopeDenied(PermissionError):
    pass


class TeardownError(RuntimeError):
    pass


def names(gid: str) -> tuple[str, str, str]:
    if not ID_RE.match(gid):
        raise ValueError(f"bad grant id {gid!r}")
    return f"tse_{gid}", f"tse_r_{gid}", f"tse_l_{gid}"


@dataclasses.dataclass
class Grant:
    grant_id: str
    task_id: str
    schema: str
    scope_role: str
    login: str
    user_role: str
    database: str
    scope: Scope
    scope_hash: str
    created_at: float
    expires_at: float
    auth: str
    dsn: str = dataclasses.field(repr=False)
    password: str | None = dataclasses.field(default=None, repr=False)
    widen_count: int = 0
    timings_ms: dict = dataclasses.field(default_factory=dict)

    def __str__(self) -> str:  # never print the DSN (it holds the password)
        return f"Grant({self.login}, task={self.task_id}, expires={_iso(self.expires_at)})"


def _iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S+00")


def _retry_catalog(fn, tries: int = 6):
    """Concurrent brokers collide on shared catalog rows (GRANT CONNECT updates the pg_database row):
    'tuple concurrently updated'. The transaction was rolled back, so a retry is safe (paper, tse/compile.py)."""
    for i in range(tries):
        try:
            return fn()
        except (psycopg.errors.InternalError_, psycopg.errors.SerializationFailure,
                psycopg.errors.DeadlockDetected) as e:
            transient = isinstance(e, (psycopg.errors.SerializationFailure, psycopg.errors.DeadlockDetected)) \
                or "concurrently" in str(e)
            if not transient or i == tries - 1:
                raise
            time.sleep(0.02 * (i + 1) + secrets.randbelow(20) / 1000)


class Broker:
    def __init__(self, admin_dsn: str, user_role: str, *, audit: AuditLog | None = None, auth: str = "auto",
                 statement_timeout_ms: int = 60_000, connection_limit: int = 4, max_widen: int = 3,
                 strict: bool = True, principal: str | None = None, login_host: str | None = None):
        if auth not in AUTH_MODES:
            raise ValueError(f"auth must be one of {AUTH_MODES}")
        self.admin_dsn = admin_dsn
        self.user_role = user_role
        self.audit = audit if audit is not None else AuditLog()
        # auto = password (SCRAM verifier sent, never the password). "none" = PASSWORD NULL: the login can only
        # authenticate by a passwordless pg_hba method (peer over the Unix socket, or a client certificate).
        self.auth = "password" if auth == "auto" else auth
        self.login_host = login_host  # host (or socket directory) put in the task DSN; default: the admin DSN's
        self.statement_timeout_ms = statement_timeout_ms
        self.connection_limit = connection_limit
        self.max_widen = max_widen
        self.principal = principal or user_role
        self._lock = threading.RLock()
        self.conn = psycopg.connect(admin_dsn, autocommit=True)
        self.database = self.conn.info.dbname
        problems = self.preflight()
        if problems and strict:
            self.conn.close()
            raise PreflightError("; ".join(problems))
        self.warnings = problems

    def close(self) -> None:
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ checks
    def _q(self, query, params=()):
        return self.conn.execute(query, params).fetchall()

    def preflight(self) -> list[str]:
        """Check the paper's preconditions. Returns a list of problems (empty = OK)."""
        p = []
        with self._lock:
            if self.conn.info.server_version < 160000:
                p.append(f"PostgreSQL 16+ required (GRANT ... WITH INHERIT/SET); server is {self.conn.info.server_version}")
                return p
            me, = self._q("select current_user")[0]
            su, createrole, bypass = self._q("select rolsuper, rolcreaterole, rolbypassrls from pg_roles where rolname = current_user")[0]
            if su:
                p.append(f"broker role {me} is a superuser; use a CREATEROLE role instead")
            if not createrole and not su:
                p.append(f"broker role {me} lacks CREATEROLE")
            if bypass:
                p.append(f"broker role {me} has BYPASSRLS")
            if not self._q("select 1 from pg_roles where rolname = %s", (self.user_role,)):
                p.append(f"user role {self.user_role} does not exist")
                return p
            if not su and not self._q("select pg_has_role(current_user, %s, 'SET')", (self.user_role,))[0][0]:
                p.append(f"broker cannot SET ROLE {self.user_role}: GRANT {self.user_role} TO {me} WITH INHERIT FALSE, SET TRUE")
            if not su and self._q("select pg_has_role(current_user, %s, 'USAGE')", (self.user_role,))[0][0]:
                p.append(f"broker inherits {self.user_role}'s privileges; grant it WITH INHERIT FALSE")
            for priv in ("TEMPORARY", "CREATE"):
                if self._q("select has_database_privilege('public', current_database(), %s)", (priv,))[0][0]:
                    p.append(f"PUBLIC has {priv} on database {self.database}: REVOKE {priv} ON DATABASE ... FROM PUBLIC")
            if not su and not self._q("select has_database_privilege(current_user, current_database(), 'CONNECT WITH GRANT OPTION')")[0][0]:
                p.append(f"broker needs CONNECT ON DATABASE {self.database} WITH GRANT OPTION")
            if not su and not self._q("select has_database_privilege(current_user, current_database(), 'CREATE')")[0][0]:
                p.append(f"broker needs CREATE ON DATABASE {self.database}")
            for (nsp,) in self._q("select nspname from pg_namespace where nspname !~ '^(pg_|information_schema$)' "
                                  "and has_schema_privilege('public', oid, 'CREATE')"):
                p.append(f"PUBLIC has CREATE on schema {nsp}")
            for (rel,) in self._q("select c.oid::regclass::text from pg_class c join pg_namespace n on n.oid = c.relnamespace "
                                  "where c.relkind in ('r','v','m','f','p') and n.nspname !~ '^(pg_|information_schema$)' "
                                  "and has_schema_privilege('public', n.oid, 'USAGE') "
                                  "and has_table_privilege('public', c.oid, 'SELECT')"):
                p.append(f"PUBLIC can read {rel}")
        return p

    def out_of_bound(self, scope: Scope) -> list[str]:
        """(table, column) pairs of scope, filter columns included, that the user role may not SELECT."""
        bad = []
        with self._lock:
            for key, ts in sorted(scope.tables.items()):
                schema, table = scope.source(key)
                # catalog lookup by name: the broker itself has no USAGE on the base schema, so no regclass casts
                rows = self._q("select c.oid from pg_class c join pg_namespace n on n.oid = c.relnamespace "
                               "where n.nspname = %s and c.relname = %s and c.relkind in ('r','v','m','f','p')",
                               (schema, table))
                if not rows:
                    bad.append(f"{key} (no such table)")
                    continue
                oid = rows[0][0]
                for c in sorted(ts.columns | {f.column for f in ts.rows}):
                    ok = self._q("select exists (select 1 from pg_attribute where attrelid = %s and attname = %s "
                                 "and attnum > 0 and not attisdropped) and has_column_privilege(%s, %s::oid, %s, 'SELECT') "
                                 "and has_schema_privilege(%s, %s, 'USAGE')",
                                 (oid, c, self.user_role, oid, c, self.user_role, schema))[0][0]
                    if not ok:
                        bad.append(f"{key}.{c}")
        return bad

    def column_order(self, scope: Scope) -> dict[str, list[str]]:
        """Scoped columns of each table in the base table's order, so a view is a drop-in for SELECT *."""
        out = {}
        with self._lock:
            for key, ts in scope.tables.items():
                schema, table = scope.source(key)
                order = [r[0] for r in self._q(
                    "select a.attname from pg_attribute a join pg_class c on c.oid = a.attrelid "
                    "join pg_namespace n on n.oid = c.relnamespace where n.nspname = %s and c.relname = %s "
                    "and a.attnum > 0 and not a.attisdropped order by a.attnum", (schema, table))]
                out[key] = [c for c in order if c in ts.columns]
        return out

    # ------------------------------------------------------------------ mint
    def mint(self, scope: Scope, ttl_s: int = 900, task_id: str | None = None) -> Grant:
        t0 = time.perf_counter()
        if ttl_s <= 0:
            raise ValueError("ttl_s must be positive")
        task_id = task_id or secrets.token_hex(6)
        bad = self.out_of_bound(scope)
        if bad:
            self.audit.emit("deny", action="mint", task_id=task_id, principal=self.principal, user_role=self.user_role,
                            scope_hash=scope.hash(), reason="outside the user role's privileges", items=bad)
            raise ScopeDenied(f"scope exceeds {self.user_role}'s privileges: {', '.join(bad)}")
        gid = secrets.token_hex(6)
        schema, R, L = names(gid)
        now = time.time()
        expires = now + ttl_s
        password = secrets.token_hex(24) if self.auth == "password" else None
        comment = {"tse": 1, "grant_id": gid, "task_id": task_id, "scope_hash": scope.hash(), "database": self.database,
                   "user_role": self.user_role, "created_at": int(now), "expires_at": int(expires) + 1}
        stmts = ddl.mint_stmts(schema=schema, scope_role=R, login=L, user_role=self.user_role, database=self.database,
                               scope=scope, verifier=ddl.scram_verifier(password) if password else None,
                               valid_until=_iso(expires + 1), comment=comment,
                               statement_timeout_ms=self.statement_timeout_ms, connection_limit=self.connection_limit,
                               column_order=self.column_order(scope))
        stmts.append(sql.SQL("COMMENT ON SCHEMA {} IS {}").format(sql.Identifier(schema),
                                                                   sql.Literal(json.dumps(comment, sort_keys=True))))

        def run():
            with self._lock, self.conn.transaction():
                for s in stmts:
                    self.conn.execute(s)
        _retry_catalog(run)
        params = {k: v for k, v in conninfo_to_dict(self.admin_dsn).items() if k not in ("user", "password", "passfile")}
        if self.login_host:
            params.pop("hostaddr", None)
            params["host"] = self.login_host
        dsn = make_conninfo("", **params, user=L, **({"password": password} if password else {}))
        g = Grant(gid, task_id, schema, R, L, self.user_role, self.database, scope, scope.hash(), now, expires,
                  self.auth, dsn, password)
        g.timings_ms["mint"] = 1000 * (time.perf_counter() - t0)
        self.audit.emit("mint", task_id=task_id, grant_id=gid, login=L, principal=self.principal,
                        user_role=self.user_role, database=self.database, scope_hash=g.scope_hash,
                        scope=scope.to_dict(), auth=self.auth, created_at=_iso(now), expires_at=_iso(expires),
                        ms=round(g.timings_ms["mint"], 2))
        return g

    # ------------------------------------------------------------------ widen
    def widen(self, grant: Grant, columns: Mapping[str, Iterable[str]] | None = None,
              relax: Mapping[str, Iterable[str] | str] | None = None, reason: str = "") -> Grant:
        """Add columns (also of new tables) and/or drop row filters, bounded by the user role's privileges."""
        req = {"columns": {t: sorted(c) for t, c in (columns or {}).items()},
               "relax": {t: (w if w == "*" else sorted(w)) for t, w in (relax or {}).items()}}
        base = dict(action="widen", task_id=grant.task_id, grant_id=grant.grant_id, principal=self.principal,
                    user_role=self.user_role, scope_hash=grant.scope_hash, request=req, reason=reason)

        def deny(why, items=()):
            self.audit.emit("deny", **base, decision=why, items=list(items))
            raise ScopeDenied(why + (f": {', '.join(items)}" if items else ""))

        if not reason.strip():
            deny("a widening needs a non-empty reason")
        if grant.widen_count >= self.max_widen:
            deny(f"widening budget of {self.max_widen} exhausted")
        if time.time() >= grant.expires_at:
            deny("grant has expired")
        try:
            new = grant.scope.widened(columns, relax)
        except ScopeError as e:
            deny(str(e))
        bad = self.out_of_bound(new)
        if bad:
            deny("outside the user role's privileges", bad)
        if new == grant.scope:
            deny("request changes nothing")
        t0 = time.perf_counter()
        I = sql.Identifier
        s, R, U = I(grant.schema), I(grant.scope_role), I(self.user_role)

        def run():
            with self._lock, self.conn.transaction():
                self.conn.execute(sql.SQL("GRANT USAGE, CREATE ON SCHEMA {} TO {}").format(s, U))
                self.conn.execute(sql.SQL("SET LOCAL ROLE {}").format(U))
                views = new.view_names()
                for key in sorted(new.tables):
                    v, ts = views[key], new.tables[key]
                    if key in grant.scope.tables:
                        # CREATE OR REPLACE VIEW keeps existing columns first, in catalog order (paper)
                        now = [r[0] for r in self.conn.execute(
                            "select attname from pg_attribute where attrelid = %s::regclass and attnum > 0 "
                            "and not attisdropped order by attnum",
                            (f"{I(grant.schema).as_string(self.conn)}.{I(v).as_string(self.conn)}",)).fetchall()]
                        cols = now + sorted(ts.columns - set(now))
                        self.conn.execute(ddl.view_stmt(grant.schema, v, new.source(key), ts, cols, replace=True))
                    else:
                        order = self.column_order(Scope({key: ts}, new.base_schema))[key]
                        self.conn.execute(ddl.view_stmt(grant.schema, v, new.source(key), ts, order))
                        self.conn.execute(sql.SQL("GRANT SELECT ON {}.{} TO {}").format(s, I(v), R))
                self.conn.execute(sql.SQL("RESET ROLE"))
                self.conn.execute(sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}").format(s, U))
        _retry_catalog(run)
        old_hash = grant.scope_hash
        grant.scope, grant.scope_hash = new, new.hash()
        grant.widen_count += 1
        grant.timings_ms.setdefault("widen", []).append(1000 * (time.perf_counter() - t0))
        self.audit.emit("widen", **{**base, "scope_hash": grant.scope_hash}, previous_scope_hash=old_hash,
                        scope=new.to_dict(), widen_count=grant.widen_count)
        return grant

    # ------------------------------------------------------------------ teardown / sweep
    def _drop(self, gid: str) -> dict:
        """Idempotent: block new logins, end sessions, drop schema, revoke, drop roles, verify. Holds a per-grant
        advisory lock so concurrent teardown/sweep calls do not interfere."""
        schema, R, L = names(gid)
        I, c = sql.Identifier, self.conn
        key = f"tse:{gid}"
        with self._lock:
            c.execute("select pg_advisory_lock(hashtext(%s))", (key,))
            try:
                if c.execute("select 1 from pg_roles where rolname = %s", (L,)).fetchone():
                    c.execute(sql.SQL("ALTER ROLE {} NOLOGIN").format(I(L)))  # committed before terminating
                killed = c.execute("select count(*) filter (where pg_terminate_backend(pid, 5000)) from pg_stat_activity "
                                   "where usename = %s", (L,)).fetchone()[0]

                def tx():
                    with c.transaction():
                        c.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(I(schema)))
                        for role in (L, R):
                            if c.execute("select 1 from pg_roles where rolname = %s", (role,)).fetchone():
                                c.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(I(self.database), I(role)))
                        c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(I(L)))
                        c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(I(R)))
                _retry_catalog(tx)
                left = c.execute("select (select count(*) from pg_namespace where nspname = %s) + "
                                 "(select count(*) from pg_roles where rolname in (%s, %s))", (schema, L, R)).fetchone()[0]
            finally:
                c.execute("select pg_advisory_unlock(hashtext(%s))", (key,))
        if left:
            raise TeardownError(f"{left} object(s) of grant {gid} remain after teardown")
        return {"sessions_terminated": killed}

    def teardown(self, grant: Grant) -> None:
        t0 = time.perf_counter()
        info = self._drop(grant.grant_id)
        grant.timings_ms["teardown"] = 1000 * (time.perf_counter() - t0)
        self.audit.emit("teardown", task_id=grant.task_id, grant_id=grant.grant_id, login=grant.login,
                        principal=self.principal, user_role=self.user_role, scope_hash=grant.scope_hash,
                        created_at=_iso(grant.created_at), expires_at=_iso(grant.expires_at), verified_gone=True,
                        ms=round(grant.timings_ms["teardown"], 2), **info)

    def teardown_id(self, gid: str) -> None:
        """Tear down by grant id (CLI, other processes). Same steps and verification as teardown()."""
        schema, _, L = names(gid)
        with self._lock:
            meta = self._comment(schema, L)
        t0 = time.perf_counter()
        info = self._drop(gid)
        self.audit.emit("teardown", task_id=meta.get("task_id"), grant_id=gid, login=L, principal=self.principal,
                        user_role=meta.get("user_role"), scope_hash=meta.get("scope_hash"), verified_gone=True,
                        ms=round(1000 * (time.perf_counter() - t0), 2), **info)

    def _comment(self, schema: str, login: str) -> dict:
        row = self.conn.execute(
            "select coalesce((select shobj_description(oid, 'pg_authid') from pg_roles where rolname = %s), "
            "(select obj_description(oid, 'pg_namespace') from pg_namespace where nspname = %s))", (login, schema)).fetchone()
        try:
            return json.loads(row[0]) if row and row[0] else {}
        except ValueError:
            return {}

    def sweep(self, older_than_s: int | None = None, dry_run: bool = False) -> list[dict]:
        """Drop task objects in this database that are past their expiry, or (with older_than_s) older than that many
        seconds with no live session. Idempotent; safe to run concurrently with other sweeps and with teardown."""
        with self._lock:
            ids = {r[0][4:] for r in self._q("select nspname from pg_namespace where nspname ~ %s", (SCHEMA_RE,))}
            ids |= {r[0][6:] for r in self._q("select rolname from pg_roles where rolname ~ %s", (ROLE_RE,))}
        now, out = time.time(), []
        for gid in sorted(ids):
            schema, R, L = names(gid)
            with self._lock:
                meta = self._comment(schema, L)
                if meta.get("database") not in (None, self.database):
                    continue  # belongs to another database's sweep
                live = self._q("select count(*) from pg_stat_activity where usename = %s", (L,))[0][0]
                has_login = bool(self._q("select 1 from pg_roles where rolname = %s", (L,)))
            exp, created = meta.get("expires_at"), meta.get("created_at")
            why = None
            if exp is not None and now >= exp:
                why = "expired"
            elif older_than_s is not None and created is not None and now - created >= older_than_s and not live:
                why = f"older than {older_than_s}s, no sessions"
            elif not meta or not has_login:
                why = "incomplete (no login or no metadata)"
            if not why:
                continue
            rec = {"grant_id": gid, "task_id": meta.get("task_id"), "scope_hash": meta.get("scope_hash"), "why": why,
                   "live_sessions": live}
            if not dry_run:
                with self._lock:
                    got = self._q("select pg_try_advisory_lock(hashtext(%s))", (f"tse:sweep:{gid}",))[0][0]
                if not got:
                    continue  # another sweeper owns it
                with self._lock:
                    gone = not self._q("select 1 from pg_namespace where nspname = %s union all "
                                       "select 1 from pg_roles where rolname in (%s, %s)", (schema, L, R))
                if gone:  # another sweeper finished it between our listing and our lock
                    with self._lock:
                        self._q("select pg_advisory_unlock(hashtext(%s))", (f"tse:sweep:{gid}",))
                    continue
                try:
                    rec.update(self._drop(gid))
                except TeardownError as e:
                    rec["error"] = str(e)
                finally:
                    with self._lock:
                        self._q("select pg_advisory_unlock(hashtext(%s))", (f"tse:sweep:{gid}",))
                self.audit.emit("sweep", principal=self.principal, user_role=meta.get("user_role"), **rec)
            out.append(rec)
        return out

    # ------------------------------------------------------------------ context managers
    @contextlib.contextmanager
    def task_grant(self, scope: Scope, ttl_s: int = 900, task_id: str | None = None) -> Iterator[Grant]:
        g = self.mint(scope, ttl_s, task_id)
        try:
            yield g
        finally:
            self.teardown(g)

    @contextlib.contextmanager
    def task(self, scope: Scope, ttl_s: int = 900, task_id: str | None = None) -> Iterator[str]:
        """``with broker.task(scope) as dsn:`` -- mint, yield the DSN, always tear down."""
        with self.task_grant(scope, ttl_s, task_id) as g:
            yield g.dsn
