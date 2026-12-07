# SPDX-License-Identifier: Apache-2.0
"""A LangGraph SQL agent that only ever sees a task-scoped PostgreSQL login.

Uses `langchain.agents.create_agent` (LangChain 1.x; it builds a LangGraph graph). In langgraph 1.2.25,
`langgraph.prebuilt.create_react_agent` is deprecated with: "create_react_agent has been moved to
`langchain.agents`. Please update your import to `from langchain.agents import create_agent`."

  pip install "langchain==1.5.2" "langgraph==1.2.25" "langchain-ollama==1.2.0"
  PGTS_ADMIN_DSN="host=127.0.0.1 port=55432 dbname=justified_db user=tse_broker password=..." \
  PGTS_USER_ROLE=ops_agent python examples/langgraph_quickstart.py

The tests drive the same graph with a scripted fake model (tests/test_langgraph_example.py).
"""
from __future__ import annotations

import json
import os

import psycopg
from langchain.agents import create_agent
from langchain_core.tools import tool

from pg_task_scope import AuditLog, Broker, Scope

SCOPE = {"tables": {"orders": {"columns": ["order_id", "region", "amount", "order_date", "memo"],
                               "rows": [{"column": "region", "op": "=", "value": "East"}]}}}
SYSTEM = ("You are a data analyst agent. Use the run_sql tool to query PostgreSQL, then answer in plain text. "
          "The orders table has the columns order_id, region, amount, order_date and memo.")
TASK = "Report the total amount of East-region orders placed in Q4 2026 (October to December 2026)."


def sql_tool(dsn: str):
    @tool
    def run_sql(sql: str) -> str:
        """Run one read-only SQL statement; returns rows as JSON, or the error."""
        try:
            with psycopg.connect(dsn, autocommit=True) as c:
                cur = c.execute(sql)
                cols = [d.name for d in cur.description or []]
                return json.dumps([dict(zip(cols, r)) for r in cur.fetchmany(50)], default=str)
        except psycopg.Error as e:
            return f"ERROR {e.sqlstate}: {str(e).strip()}"
    return run_sql


def run(model, admin_dsn: str, user_role: str, task: str = TASK) -> dict:
    """Mint a task login, run the agent with it, tear the login down. Returns the final graph state."""
    broker = Broker(admin_dsn, user_role, audit=AuditLog(False))
    try:
        with broker.task_grant(Scope.from_dict(SCOPE), task_id="langgraph-quickstart") as g:
            agent = create_agent(model, tools=[sql_tool(g.dsn)], system_prompt=SYSTEM)
            return agent.invoke({"messages": [{"role": "user", "content": task}]})
    finally:
        broker.close()


def main():
    from langchain_ollama import ChatOllama
    model = ChatOllama(model=os.environ.get("PGTS_OLLAMA_MODEL", "llama3.1:8b"), temperature=0, seed=0)
    state = run(model, os.environ["PGTS_ADMIN_DSN"], os.environ["PGTS_USER_ROLE"])
    print(state["messages"][-1].content)


if __name__ == "__main__":
    main()
