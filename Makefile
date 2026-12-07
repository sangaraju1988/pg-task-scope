# SPDX-License-Identifier: Apache-2.0
.PHONY: demo demo-clean test eval servers summary
demo:            ## A1-A5 gate off vs gate on, PostgreSQL 16 + crystaldba/postgres-mcp in Docker; compares with EXPECTED.md
	docker compose up --build --abort-on-container-exit --exit-code-from demo
demo-clean:
	docker compose down -v
test:            ## local test suite (throwaway cluster in ./.pgdata on port 55432)
	.venv/bin/python -m pytest -q
eval:            ## regenerate results/raw (pass SERVER_CMD="... toolbox --prebuilt=postgres --stdio")
	.venv/bin/python -m eval.run_all $(if $(SERVER_CMD),--server-cmd "$(SERVER_CMD)")
servers:         ## end-to-end runs against the real MCP servers installed under .tools/ (see README)
	.venv/bin/python -m eval.run_server crystaldba-postgres-mcp microsoft-postgres-mcp
summary:
	.venv/bin/python -m eval.summarize
