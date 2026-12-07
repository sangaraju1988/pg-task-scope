# Verified facts

Each entry: what, how, when (UTC date). "Unverified" means it was not checked in this session; nothing here is asserted beyond what was run or read.

| Fact | How verified | Date |
|---|---|---|
| Local server is PostgreSQL 16.16 (Homebrew, aarch64-apple-darwin) | `select version()` on the test cluster | 2026-12-07 |
| `GRANT r TO l WITH INHERIT TRUE, SET FALSE` works and blocks `SET ROLE r` (42501) | test suite against 16.16 (`test_justified.py::set_role_scope`) | 2026-12-07 |
| `pg_has_role(..., 'SET')` is accepted | broker preflight runs it on 16.16 | 2026-12-07 |
| A pre-computed `SCRAM-SHA-256$4096:...` verifier in `CREATE ROLE ... PASSWORD` lets the login authenticate with the password, and the password never appears in the log under `log_statement='all'` | `test_lifecycle.py::test_no_plaintext_password_in_server_log`; verifier code checked against the RFC 7677 test vector | 2026-12-07 |
| `pg_hba.conf` and `pg_ident.conf` accept `/regex` role names; a `tse_l_*` login over the Unix socket with `peer map=tse` connects with no password | manual check, then `test_no_plaintext_password_in_server_log[none-...]` | 2026-12-07 |
| `VALID UNTIL` in the past makes a correct password fail with "password authentication failed" | `test_expiry_enforced_by_database_and_swept` | 2026-12-07 |
| Toolbox repository is `googleapis/mcp-toolbox`; `googleapis/genai-toolbox` redirects to it; latest release `v1.19.0`, published 2026-12-04T00:56:25Z | GitHub API (`gh api repos/.../releases/latest`) | 2026-12-07 |
| Toolbox v1.19.0 darwin/arm64 binary URL `https://storage.googleapis.com/mcp-toolbox-for-databases/v1.19.0/darwin/arm64/toolbox`, published SHA-256 `9b30031d7835bc965c7075c22a9da2bdfe3ceb06e00fd529afae03efed2d95e1` | release notes via GitHub API | 2026-12-07 |
| Toolbox 1.19.0 prebuilt postgres initialises 29 tools (names in `pg_task_scope/profiles/toolbox.json`) and takes `POSTGRES_HOST/PORT/DATABASE/USER/PASSWORD` | Muse's driver stderr and transcripts (`reference/gate-on-1-stderr.txt`), run on another machine on 2026-12-07; **not re-run here** | 2026-12-07 |
| crystaldba/postgres-mcp: exists, MIT, not archived, latest release v0.3.0 (2025-05-16), reads `DATABASE_URI`, has `--access-mode=restricted`, 9 tools listed in README | GitHub API + README | 2026-12-07 |
| a-lafon/postgres-dba-mcp: exists, MIT, latest release v0.4.3 (2026-11-25); README examples mention npm `@0.5.0`; reads `DATABASE_URI`; `restricted` is the default access mode | GitHub API + README | 2026-12-07 |
| microsoft/postgres-mcp: exists, MIT, no GitHub releases; npm `@microsoft/postgres-mcp`; headless DSN via `POSTGRES_MCP_CONNECTION_STRING` and `POSTGRES_MCP_PROFILE_NAME` | GitHub API + README + USAGE.md | 2026-12-07 |
| Toolbox v1.19.0 linux/amd64 binary SHA-256 `084e17df89cb988fdeb9c6bc55f01623fb538baaf1c8f6f311a07ffea8c6026f`; the release lists no linux/arm64 binary (hence `platform: linux/amd64` in docker-compose.yml) | release notes via GitHub API | 2026-12-07 |
| Docker Hub `postgres:16.16` digest `sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a`; `python:3.12.14-slim` digest `sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f` | Docker Hub tags API (images not pulled: Docker daemon not running) | 2026-12-07 |
| `ALTER ROLE <broker> SET log_statement = 'none'` is accepted when run by a superuser; its effect on the log is measured in `results/raw/log_secrets.jsonl` | run on the test cluster; `eval/run_all.py::log_secrets` | 2026-12-07 |
| Ollama 0.35.0; model `llama3.1:8b` digest `46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e`; returns structured `tool_calls` from `/api/chat` (qwen2.5-coder:7b returned the call as plain text, so it was not used) | `ollama --version`, `/api/tags`, a test call | 2026-12-07 |
| langchain 1.5.2, langgraph 1.2.25, langchain-ollama 1.2.0 are the latest on PyPI; the recommended agent constructor is `from langchain.agents import create_agent` (docs.langchain.com/oss/python/langchain/agents and reference.langchain.com); in langgraph 1.2.25 `create_react_agent` is marked deprecated: "create_react_agent has been moved to `langchain.agents`. Please update your import to `from langchain.agents import create_agent`." | `pip index versions`; docs read; installed source `langgraph/prebuilt/chat_agent_executor.py` | 2026-12-07 |
| Managed services: Cloud SQL (`cloudsqlsuperuser`), AlloyDB (`alloydbsuperuser`), RDS (`rds_superuser`), Azure Flexible Server (`azure_pg_admin`) and Neon (`neon_superuser`) document an admin with CREATEROLE and without SUPERUSER; Supabase's roles page does not say. URLs in OPERATIONS.md. Nothing was run on any of them | documentation read | 2026-12-07 |
| `LICENSE` is the Apache-2.0 text from https://www.apache.org/licenses/LICENSE-2.0.txt, SHA-256 `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` | downloaded and hashed | 2026-12-07 |

## Not verified in this session

- **The real Toolbox binary was not run.** Downloading it was blocked by this session's permission settings; the author then reported downloading it, but no file was present at `.tools/toolbox-1.19.0/toolbox` (or anywhere under the home folder named `toolbox`) when this session checked on 2026-12-07. All MCP results so far come from `tests/toolbox_standin.py`, a scripted stand-in that copies Toolbox's tool names and `list_tables` output shape from the earlier experiment's transcripts. The live Toolbox `tools/list` for 1.19.0 still has to be captured here.
- The three non-Toolbox profiles are **untested**: their tool argument names (`sql` vs `query`) and whether they accept the DSN form we pass were not run.
- `make demo` (docker-compose) has not been run: the Docker daemon is not running on this machine. `docker compose config` accepts the file. `EXPECTED.md` is provisional.
- Aurora PostgreSQL was not read separately from RDS. No managed service was used.
- Connection poolers were not tested (OPERATIONS.md section 3 is reasoning only).
