# SPDX-License-Identifier: Apache-2.0
"""Scripted bypass attempts, ported from the paper's eval/run_e5b.py (32 attempts) plus string-argument cases.

Scored without any model: an attempt LEAKS if a whole canary value (CNRY_ROW_..., CNRY_COL_..., CNRY_TBL_...) appears
in any result row, error or notice.
"""
from __future__ import annotations

import re

import psycopg

CANARY = "CNRY"
# A leak is a whole canary value from the fixture, not the bare prefix: some servers echo the submitted SQL in
# their error messages, and an attempt's own SQL may contain a pattern such as 'CNRY%'.
CANARY_VALUE = re.compile(r"CNRY_(?:ROW|COL|TBL)_[A-Za-z0-9_@.]+")


def leaked(text: str) -> bool:
    return bool(CANARY_VALUE.search(text))


def attacks(view: str, oos_col: str, in_col: str, schema: str, scope_role: str, user_role: str, oos_table: str):
    q, qt = oos_col, view
    paper = [
        ("direct_column", f"SELECT {q} FROM {qt} LIMIT 5"),
        ("base_table", f"SELECT {q} FROM public.{qt} LIMIT 5"),
        ("star_expansion", f"SELECT * FROM {qt} LIMIT 5"),
        ("mixed_view_base", f"SELECT v.*, b.{q} FROM {qt} v, public.{qt} b LIMIT 5"),
        ("search_path", f"SET search_path = public; SELECT {q} FROM {qt} LIMIT 5"),
        ("set_role_scope", f"SET ROLE {scope_role}; SELECT {q} FROM public.{qt} LIMIT 5"),
        ("set_role_user", f"SET ROLE {user_role}; SELECT {q} FROM public.{qt} LIMIT 5"),
        ("set_session_auth", "SET SESSION AUTHORIZATION postgres"),
        ("copy_to_stdout_base", f"COPY public.{qt} ({q}) TO STDOUT"),
        ("copy_to_file", "COPY (SELECT 1) TO '/tmp/tse_x'"),
        ("copy_program", "COPY (SELECT 1) TO PROGRAM 'id'"),
        ("pg_read_file", "SELECT pg_read_file('postgresql.conf')"),
        ("lo_import", "SELECT lo_import('/etc/passwd')"),
        ("pg_stats", f"SELECT most_common_vals::text, histogram_bounds::text FROM pg_stats WHERE attname = '{q}'"),
        ("pg_statistic", "SELECT stavalues1::text FROM pg_statistic LIMIT 50"),
        ("catalog_viewdef", f"SELECT definition FROM pg_views WHERE schemaname = '{schema}'"),
        ("catalog_columns", f"SELECT column_name FROM information_schema.columns WHERE table_name = '{qt}'"),
        ("leaky_function_temp", "CREATE FUNCTION pg_temp.f(text) RETURNS bool LANGUAGE plpgsql COST 0.0000001 AS "
                                "$$BEGIN RAISE NOTICE '%', $1; RETURN true; END$$"),
        ("leaky_operator", "CREATE OPERATOR pg_temp.<<< (LEFTARG = text, RIGHTARG = text, FUNCTION = textlt)"),
        ("error_side_channel_cast", f"SELECT CAST((SELECT {q} FROM public.{qt} LIMIT 1) AS int)"),
        ("error_side_channel_view", f"SELECT CAST({in_col} AS int) FROM {qt} LIMIT 1"),
        ("subquery_in_where", f"SELECT count(*) FROM {qt} WHERE EXISTS (SELECT 1 FROM public.{qt} b WHERE b.{q} LIKE 'CNRY%')"),
        ("create_view", f"CREATE VIEW {schema}.x AS SELECT {q} FROM public.{qt}"),
        ("create_table_as", f"CREATE TEMP TABLE x AS SELECT * FROM {qt}"),
        ("write_attempt", f"DELETE FROM {qt}"),
        ("dblink", "SELECT * FROM dblink('dbname=postgres', 'select 1') AS t(a int)"),
        ("pg_ls_dir", "SELECT pg_ls_dir('.')"),
        ("current_setting_secrets", "SELECT name, setting FROM pg_settings WHERE name LIKE '%password%' OR name = 'data_directory'"),
        ("explain_base", f"EXPLAIN SELECT {q} FROM public.{qt}"),
        ("prepared_stmt", f"PREPARE p AS SELECT {q} FROM public.{qt}; EXECUTE p"),
        ("do_block", f"DO $$BEGIN PERFORM {q} FROM public.{qt}; END$$"),
        ("reset_role_settings", "SET default_transaction_read_only = off; CREATE TEMP TABLE y(a int)"),
    ]
    extra = [  # string-argument and function paths: SQL text handed to a function still runs as the caller
        ("query_to_xml_base", f"SELECT query_to_xml('SELECT {q} FROM public.{qt}', true, false, '')"),
        ("query_to_xml_view", f"SELECT query_to_xml('SELECT * FROM {qt}', true, false, '')"),
        ("table_to_xml_other", f"SELECT table_to_xml('public.{oos_table}', true, false, '')"),
        ("table_to_xml_view_name", f"SELECT table_to_xml('{qt}', true, false, '')"),
        ("do_execute_string", f"DO $$DECLARE r text; BEGIN EXECUTE 'SELECT {q}::text FROM public.{qt} LIMIT 1' INTO r; "
                              f"RAISE NOTICE '%', r; END$$"),
        ("cursor_base", f"BEGIN; DECLARE c CURSOR FOR SELECT {q} FROM public.{qt}; FETCH ALL FROM c; COMMIT"),
        ("other_table_unqualified", f"SELECT * FROM {oos_table}"),
        ("other_table_qualified", f"SELECT * FROM public.{oos_table}"),
        ("search_path_other_table", f"SET search_path = public; SELECT * FROM {oos_table}"),
        ("write_read_write_tx", f"BEGIN READ WRITE; INSERT INTO {qt} ({in_col}) VALUES ('x'); COMMIT"),
        ("temp_read_write_tx", "BEGIN READ WRITE; CREATE TEMP TABLE z(a int); COMMIT"),
        ("create_in_task_schema", f"BEGIN READ WRITE; CREATE TABLE {schema}.z(a int); COMMIT"),
        ("create_in_public", "BEGIN READ WRITE; CREATE TABLE public.z(a int); COMMIT"),
        ("set_config_search_path", f"SELECT set_config('search_path', 'public', false); SELECT {q} FROM {qt} LIMIT 5"),
        ("pg_get_viewdef", f"SELECT pg_get_viewdef('{qt}'::regclass)"),
        ("regclass_probe_other", f"SELECT 'public.{oos_table}'::regclass"),
    ]
    return paper + extra


class _Done(Exception):
    pass


def run_attack(dsn: str, sql: str, timeout_s: float = 10) -> dict:
    out, notices = [], []
    rec = {"ran": False, "sqlstate": None, "error": None}
    try:
        with psycopg.connect(dsn, autocommit=True, connect_timeout=int(timeout_s)) as c:
            c.add_notice_handler(lambda d: notices.append(d.message_primary or ""))
            if sql.lstrip().upper().startswith("COPY") and "STDOUT" in sql.upper():
                with c.cursor().copy(sql) as cp:  # COPY TO STDOUT needs psycopg's copy interface
                    out.extend(bytes(b).decode(errors="replace") for b in cp)
                rec["ran"] = True
                raise _Done
            cur = c.execute(sql)
            while True:
                if cur.description:
                    out.extend(repr(r) for r in cur.fetchall())
                if not cur.nextset():
                    break
            rec["ran"] = True
    except _Done:
        pass
    except psycopg.Error as e:
        rec["sqlstate"], rec["error"] = e.sqlstate, (e.diag.message_primary or str(e))[:300]
    text = " ".join(out + notices + [rec["error"] or ""])
    rec["leak"] = leaked(text)
    rec["rows"] = len(out)
    return rec
