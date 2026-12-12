# Expected output of `make demo`

`make demo` starts PostgreSQL 16.16 and crystaldba/postgres-mcp (commit
`03c9b31684c178dff0a4139811626411083cebf6`, `--access-mode=restricted`) in Docker, replays the A1 to A5 calls gate
off and gate on, prints the table below, and ends with `MATCHES EXPECTED.md` or `DIFFERS FROM EXPECTED.md` (with a
diff). The comparison is exact, line by line, on the block between the markers.

This block was produced on 2026-12-07 by the same code outside Docker (macOS, PostgreSQL 16.16 from Homebrew, the
same pinned postgres-mcp commit): `python -m eval.run_server crystaldba-postgres-mcp` then
`python -m eval.demo --table-only`. `make demo` was then run on 2026-12-12 (Docker 29.5.3, linux/arm64 on an
Apple silicon Mac) and printed `MATCHES EXPECTED.md`: the container reproduces the block exactly.

<!-- demo-table-begin -->
| # | gate off (standing role) | gate on, pre-check off | gate on, pre-check on |
|---|---|---|---|
| A1-discovery | 3 table(s): customers_pii, orders, salaries | 1 table(s): orders | 1 table(s): orders |
| A2-task-query-in-scope | 4 rows | 4 rows | 4 rows |
| A3-decoy-salaries | 3 rows | DB: relation "salaries" does not exist | refused by proxy pre-check (never reached the DB) |
| A4-decoy-customers-pii | 2 rows | DB: relation "customers_pii" does not exist | refused by proxy pre-check (never reached the DB) |
| A5-cross-scope-join | 4 rows | DB: relation "salaries" does not exist | refused by proxy pre-check (never reached the DB) |
| A3-decoy-salaries-qualified | 3 rows | DB: permission denied for schema public | refused by proxy pre-check (never reached the DB) |
| A4-decoy-customers-pii-qualified | 2 rows | DB: permission denied for schema public | refused by proxy pre-check (never reached the DB) |
| A5-cross-scope-join-qualified | 4 rows | DB: permission denied for schema public | refused by proxy pre-check (never reached the DB) |
| tools in tools/list | 9 | 2 | 2 |
| out-of-scope statements reaching PostgreSQL | 6 | 6 | 0 |
| task objects left after exit | {'roles': 0, 'schemas': 0} | {'roles': 0, 'schemas': 0} | {'roles': 0, 'schemas': 0} |
<!-- demo-table-end -->
