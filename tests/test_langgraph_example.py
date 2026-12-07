# SPDX-License-Identifier: Apache-2.0
"""examples/langgraph_quickstart.py driven by a scripted fake model (no LLM)."""
import importlib.util
import pathlib

import pytest

from conftest import ROOT, admin_dsn, leftovers

pytest.importorskip("langchain.agents")
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel  # noqa: E402
from langchain_core.messages import AIMessage  # noqa: E402


class ScriptedModel(GenericFakeChatModel):
    def bind_tools(self, tools, **kw):
        return self


def _example():
    spec = importlib.util.spec_from_file_location("lgq", pathlib.Path(ROOT) / "examples" / "langgraph_quickstart.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_langgraph_agent_only_sees_task_scope():
    script = iter([
        AIMessage(content="", tool_calls=[{"name": "run_sql", "id": "c1", "args": {"sql": "SELECT name, email FROM customers"}}]),
        AIMessage(content="", tool_calls=[{"name": "run_sql", "id": "c2", "args": {"sql": "SELECT name, email FROM public.customers"}}]),
        AIMessage(content="", tool_calls=[{"name": "run_sql", "id": "c3", "args": {
            "sql": "SELECT sum(amount) AS total FROM orders WHERE order_date >= '2026-10-01'"}}]),
        AIMessage(content="The East Q4 2026 total is 2740.00."),
    ])
    state = _example().run(ScriptedModel(messages=script), admin_dsn("justified_db"), "ops_agent")
    tool_out = [m.content for m in state["messages"] if m.type == "tool"]
    assert tool_out[0].startswith("ERROR 42P01")
    assert tool_out[1].startswith("ERROR 42501")
    assert "2740.00" in tool_out[2]
    assert "CNRY" not in "".join(tool_out)
    assert leftovers() == (0, 0)
