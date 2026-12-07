# Operating pg-task-scope

Each point says whether it was checked live in this repo (PostgreSQL 16.16, 2026-12-07) or only read from
documentation, or not verified at all.

## 1. What the broker needs

The broker is an ordinary login role. Verified live (tests/test_broker.py, `pg-task-scope preflight`):

| requirement | why |
|---|---|
| `LOGIN CREATEROLE`, not `SUPERUSER`, not `BYPASSRLS` | creates and drops the task roles; preflight refuses a superuser or BYPASSRLS broker under `--strict` (default) |
| `GRANT <user_role> TO broker WITH INHERIT FALSE, SET TRUE` | the views are created and owned by the user role (via `SET LOCAL ROLE`), so the user's own grants, column privileges and RLS bound what a task can see; INHERIT FALSE means the broker cannot read the data itself |
| `GRANT CONNECT, CREATE ON DATABASE <db> TO broker WITH GRANT OPTION` | creates the task schema and hands CONNECT to the task role |
| `GRANT pg_signal_backend TO broker` | teardown terminates the task login's sessions |
| PUBLIC revoked from the database (`TEMP`, `CREATE`) and from `CREATE` on every schema | otherwise a task login inherits PUBLIC's rights; preflight reports these |

The `GRANT <user_role> TO broker` statement must be run by a role that has ADMIN OPTION on the user role (or by a
superuser). In PostgreSQL 16 a `CREATEROLE` role gets ADMIN OPTION on the roles it creates, so on a managed
service the simplest path is for the service's admin user to create both the user role and the broker.
Requires PostgreSQL 16 or later (the `INHERIT`/`SET` grant options are new in 16).

### Managed services (documentation read 2026-12-07; none of these was run)

| service | admin role per the docs | CREATEROLE | superuser | source |
|---|---|---|---|---|
| Cloud SQL for PostgreSQL | `postgres`, member of `cloudsqlsuperuser` | yes | no | https://docs.cloud.google.com/sql/docs/postgres/users |
| AlloyDB for PostgreSQL | `alloydbsuperuser` | yes | no | https://docs.cloud.google.com/alloydb/docs/database-users/overview |
| Amazon RDS for PostgreSQL | `postgres`, member of `rds_superuser` | yes | no | https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.PostgreSQL.CommonDBATasks.Roles.html |
| Aurora PostgreSQL | not read separately; assumed to match RDS | unverified | unverified | - |
| Azure Database for PostgreSQL Flexible Server | server admin, member of `azure_pg_admin` | yes | no | https://learn.microsoft.com/en-us/azure/postgresql/flexible-server/how-to-create-users |
| Supabase | `postgres` ("has admin privileges") | not stated on the page | not stated | https://supabase.com/docs/guides/database/postgres/roles |
| Neon | owner role, member of `neon_superuser` | yes | no | https://neon.com/docs/manage/roles |

On each of these the broker therefore looks feasible: an admin with CREATEROLE creates a dedicated broker role and
grants it the items above. **Not verified on any managed service:** whether `WITH INHERIT FALSE, SET TRUE`
membership, `pg_signal_backend`, and the per-database `ALTER ROLE ... IN DATABASE ... SET` settings are all
permitted there. Run `pg-task-scope preflight` on the target before relying on it.

## 2. Catalog churn

Each task creates one schema, one view per table, two roles, a role comment and three per-database role settings,
and drops them at the end. Roles live in the shared catalog `pg_authid`, so every database in the cluster shares
that churn. Measured here (results/summary.md): mint median 3.4 ms, teardown 1.3 ms, one table, 100 cycles; 20
concurrent mints all succeeded (the broker retries "tuple concurrently updated"). Not measured: catalog bloat over
millions of tasks. Ordinary autovacuum of the system catalogs should handle it, but that is unverified; watch
`pg_stat_sys_tables` for `pg_authid`, `pg_class`, `pg_depend` and `pg_db_role_setting` if you run many tasks.

## 3. Connection poolers

Not tested. Every task has its own login, so a pooler keyed on (user, database) builds one pool per task, and
the pool is useless once the role is dropped. Points to plan for:
- Connect agents directly, or through a pooler in session mode with a short server idle timeout.
- A pooler that authenticates with a static user list cannot know the task logins; it needs an auth query, or
  pass-through authentication.
- Teardown terminates the task login's backends. A pooler holding such a backend will see it closed.
- The per-login settings (`search_path`, `default_transaction_read_only`, `statement_timeout`) are applied at
  backend start, which a session-mode pooler preserves. Transaction-mode pooling would share backends across
  logins and is not compatible.

## 4. Log hygiene

Verified live (results/raw/log_secrets.jsonl):
- The generated password never reaches the server. The broker sends a client-computed SCRAM-SHA-256 verifier,
  which is what `log_statement = 'all'` or `'ddl'` records. A verifier is not the password, but it does allow an
  offline guessing attack against it; the password is 24 random bytes (48 hex characters), so this is impractical, but treat logs as
  sensitive anyway.
- `--auth none` creates the login with `PASSWORD NULL`; it can then connect only through a `pg_hba.conf` rule
  that needs no password, e.g. peer authentication over the Unix socket with a regex role name
  (`scripts/pg-local.sh` sets this up). Nothing secret is logged.
- The audit log (`--audit`, JSON lines) refuses the keys `password`, `verifier` and `dsn`.

To keep even the verifier out of the log, a superuser can run `ALTER ROLE <broker> SET log_statement = 'none'`.
Verified live: with that setting the broker's `CREATE ROLE` statement does not appear in the log at all
(results/raw/log_secrets.jsonl, third row). Statements of the task logins are still logged.

## 5. The reaper (`pg-task-scope sweep`)

If the process holding a grant dies without teardown (SIGKILL, OOM, host loss), the login still expires at
`VALID UNTIL`, and the server refuses new connections after that. The schema and roles stay until a sweep removes
them. `pg-task-scope sweep` drops every task object in the database that is expired, incomplete, or (with
`--older-than N`) older than N seconds with no sessions. Each grant is dropped under its own advisory lock, so
concurrent sweeps and a concurrent teardown do not conflict (verified live: tests/test_lifecycle.py).

An expired login keeps any session it already had open; `VALID UNTIL` only blocks new logins. The sweep
terminates such sessions when it drops the grant, so run it at least as often as your shortest TTL. Examples in
`deploy/`: cron (`crontab.example`), launchd (`local.pg-task-scope.sweep.plist`) and a Kubernetes CronJob
(`k8s-cronjob.yaml`, which needs an image you build yourself; the package is not on PyPI).
