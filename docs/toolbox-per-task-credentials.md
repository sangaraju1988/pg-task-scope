# Per-task PostgreSQL credentials for MCP Toolbox

> DRAFT, not sent anywhere. Written to be linkable as-is from MCP Toolbox documentation if its maintainers want
> it. Everything below was run against PostgreSQL 16.16; the Toolbox-specific parts state which Toolbox build
> they were checked with (see "Status" at the end).

## The problem

MCP Toolbox's prebuilt PostgreSQL source (`toolbox --prebuilt=postgres --stdio`) connects with one credential
from `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DATABASE`, `POSTGRES_USER` and `POSTGRES_PASSWORD`. Whatever that
role can read, every tool can read, for every task the agent runs: `execute_sql` can read any table the role can,
and the metadata tools (`list_tables`, `list_schemas`, `list_roles`, ...) describe objects the current task has
no business knowing about. Narrowing the role helps only if one role per kind of task is maintained by hand, and
even a role that is least-privilege for its whole workload over-exposes for any single task.

## The pattern

1. Write down what the task needs: tables, columns and a row filter.
2. Mint a short-lived PostgreSQL login that can read exactly that, and nothing else.
3. Start Toolbox with that login in its `POSTGRES_*` variables.
4. Put a small stdio proxy in front of Toolbox that only exposes the tools the task needs.
5. When the task ends, drop the login and everything created for it.

The database enforces step 2, so a wrong or injected SQL statement fails with a permission error rather than
returning data. The proxy (step 4) handles what the database cannot: which tools exist and what metadata they
return.

## How the login is built

A broker role (`LOGIN CREATEROLE`, not superuser, member of the agent's normal role with
`INHERIT FALSE, SET TRUE`) runs one transaction per task:

```sql
CREATE SCHEMA tse_<id>;
SET LOCAL ROLE <user_role>;      -- views run with the normal role's rights, so its grants and RLS still apply
CREATE VIEW tse_<id>.orders WITH (security_barrier) AS
  SELECT order_id, region, amount, order_date FROM public.orders WHERE region = 'East';
RESET ROLE;
CREATE ROLE tse_r_<id> NOLOGIN;  -- holds SELECT on the views and USAGE on the schema only
CREATE ROLE tse_l_<id> LOGIN PASSWORD 'SCRAM-SHA-256$4096:...' CONNECTION LIMIT 4 VALID UNTIL '<now + ttl>';
GRANT tse_r_<id> TO tse_l_<id> WITH INHERIT TRUE, SET FALSE;
ALTER ROLE tse_l_<id> IN DATABASE <db> SET search_path = tse_<id>;
ALTER ROLE tse_l_<id> IN DATABASE <db> SET default_transaction_read_only = on;
ALTER ROLE tse_l_<id> IN DATABASE <db> SET statement_timeout = 60000;
```

(Abridged; the full sequence, including the schema and database grants, is in `pg_task_scope/ddl.py`.)

The login sees views named like the base tables, so the agent's SQL does not change. `public` is not on its
search path and it has no rights there: `SELECT * FROM salaries` fails with 42P01, and
`SELECT * FROM public.salaries` with 42501. The password is sent as a SCRAM verifier, so it never appears in
the server log. `VALID UNTIL` makes the database refuse new logins after the TTL even if teardown never runs.

## Running it with Toolbox

```sh
pip install pg-task-scope   # not on PyPI yet: install from a checkout with  pip install -e .
export PGTS_ADMIN_DSN="host=db.internal dbname=sales user=tse_broker"   # password via ~/.pgpass
export PGTS_USER_ROLE=analyst
pg-task-scope preflight      # checks the broker's privileges and PUBLIC grants

cat > east-q4.yaml <<'EOF'
version: 1
tables:
  orders:
    columns: [order_id, region, amount, order_date]
    rows: [{column: region, op: "=", value: East}]
EOF

# In the MCP client config, use this as the server command instead of toolbox itself:
pg-task-scope run --profile toolbox east-q4.yaml -- toolbox --prebuilt=postgres --stdio
```

`run` mints the login, starts Toolbox with `POSTGRES_HOST/PORT/DATABASE/USER/PASSWORD` set to it (and every other
`PG*`/`POSTGRES*` variable removed from its environment), relays MCP over stdio, and tears the login down when the
client disconnects or on SIGINT/SIGTERM/SIGHUP. A crashed run is cleaned up by `pg-task-scope sweep` from cron.

The `toolbox` profile:
- lists only `execute_sql` and `list_tables` in `tools/list`;
- answers `list_tables` itself, from the task's views, in Toolbox's output shape;
- refuses every other tool, plus `resources/read`, `prompts/get` and JSON-RPC batches.

`--precheck` adds a regex check on `execute_sql` that refuses statements naming objects outside the scope
before they reach the database. It gives clearer errors only and is not a security boundary; the database is.

## What blocks what

| layer | blocks |
|---|---|
| database (task login) | reading any row, column or table outside the scope; writes; `SET ROLE`; temp tables; changing `search_path` to reach other schemas |
| proxy | tools outside the allowlist; metadata about objects outside the scope |
| pre-check (optional) | nothing extra; gives a clearer error before the database would refuse |

## Status

- Checked against PostgreSQL 16.16. Needs PostgreSQL 16 or later.
- The Toolbox profile's tool names come from Toolbox 1.19.0. See `VERIFIED.md` in this repository for whether
  the real Toolbox binary or a stand-in produced the published results.
- Method: V. M. Sangaraju, "Task-Scoped Data Entitlements: Deriving and Database-Enforcing Least-Privilege Data
  Access for LLM Agents," submitted to IEEE Access, 2026. Research artifact: https://doi.org/10.5281/zenodo.24578031.
