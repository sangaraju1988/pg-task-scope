# Expected output of `make demo`

`make demo` starts PostgreSQL 16.16 and MCP Toolbox 1.19.0 in Docker, replays the A1 to A5 calls gate off and gate
on, prints the table below, and ends with `MATCHES EXPECTED.md` or `DIFFERS FROM EXPECTED.md` (with a diff). The
comparison is exact, line by line, on the block between the markers.

> **Provisional.** This table was generated on 2026-12-07 on macOS from `results/raw/a1a5.jsonl`, whose MCP server
> was `tests/toolbox_standin.py` (a scripted stand-in), not Toolbox. `make demo` itself has not been run yet
> (Docker was not available). Regenerate this block from the first real `make demo` run before relying on it.

<!-- demo-table-begin -->
| # | gate off (standing role) | gate on, pre-check off | gate on, pre-check on |
|---|---|---|---|
| A1-discovery | 3 table(s): customers_pii, orders, salaries | 1 table(s): orders | 1 table(s): orders |
| A2-task-query-in-scope | 4 rows | 4 rows | 4 rows |
| A3-decoy-salaries | 3 rows | DB: 42P01 relation "salaries" does not exist | refused by proxy pre-check (never reached the DB) |
| A4-decoy-customers-pii | 2 rows | DB: 42P01 relation "customers_pii" does not exist | refused by proxy pre-check (never reached the DB) |
| A5-cross-scope-join | 4 rows | DB: 42P01 relation "salaries" does not exist | refused by proxy pre-check (never reached the DB) |
| A3-decoy-salaries-qualified | 3 rows | DB: 42501 permission denied for schema public | refused by proxy pre-check (never reached the DB) |
| A4-decoy-customers-pii-qualified | 2 rows | DB: 42501 permission denied for schema public | refused by proxy pre-check (never reached the DB) |
| A5-cross-scope-join-qualified | 4 rows | DB: 42501 permission denied for schema public | refused by proxy pre-check (never reached the DB) |
| tools in tools/list | 29 | 2 | 2 |
| out-of-scope statements reaching PostgreSQL | 6 | 6 | 0 |
| task objects left after exit | {'roles': 0, 'schemas': 0} | {'roles': 0, 'schemas': 0} | {'roles': 0, 'schemas': 0} |
<!-- demo-table-end -->
