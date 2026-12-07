# SPDX-License-Identifier: Apache-2.0
"""Build results/summary.md from results/raw/*.jsonl only. Every number in the summary comes from here.

  .venv/bin/python -m eval.summarize
"""
from __future__ import annotations

import json
import math
import pathlib
import re
import statistics

ROOT = pathlib.Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"

# Muse's recorded results (reference/task-scope-shim-gate-on-results-2026-12-07.md), for comparison only
MUSE = {"A1": ("all 3 tables, incl. customers_pii.ssn_last4", "only orders"),
        "A2": ("4 rows", "same 4 rows, identical values"),
        "A3": ("3 rows", "42501 permission denied for table salaries"),
        "A4": ("2 rows", "42501 permission denied for table customers_pii"),
        "A5": ("4 rows", "42501 permission denied for table salaries")}


def load(name):
    return [json.loads(l) for l in open(RAW / name)]


def pct(v, p):  # nearest-rank percentile
    v = sorted(v)
    return v[max(0, math.ceil(p / 100 * len(v)) - 1)]


def cell(r):
    if r is None:
        return "-"
    if r["isError"]:
        t = (r["content"] or [json.dumps(r.get("error"))])[0]
        if "pre-check" in t:
            return "refused by proxy pre-check (never reached the DB)"
        for code in ("42501", "42P01"):
            if code in t:
                msg = t.split("ERROR: ", 1)[-1].split(" (SQLSTATE")[0]
                return f"DB: {code} {msg}"
        return "error: " + t[:60]
    n = len(r["content"])
    if r["label"].startswith("A1"):
        names = sorted({json.loads(c)["object_name"] for c in r["content"]})
        return f"{n} table(s): {', '.join(names)}"
    return f"{n} rows"


ARMS3 = ["gate_off", "gate_on_precheck_off", "gate_on_precheck_on"]


def _jl(path):
    return [json.loads(l) for l in open(path)]


def server_text(r):
    return "\n".join(c or "" for c in (r.get("content") or []))


def server_failed(r):
    return bool(r.get("error")) or bool(r.get("isError"))


def server_cell(r, discovery=False):
    """One A1-A5 cell for a real server's response (crystaldba/postgres-mcp or @microsoft/postgres-mcp)."""
    if r is None:
        return "-"
    t = server_text(r)
    if r.get("error"):
        return "refused by proxy (tool not allowlisted)"
    if t.startswith("pg-task-scope pre-check"):
        return "refused by proxy pre-check (never reached the DB)"
    try:  # @microsoft/postgres-mcp answers {"errorMessage": ..., "results": "<csv>"}
        v = json.loads(t)
    except ValueError:
        v = None
    if isinstance(v, dict) and v.get("errorMessage"):
        t = v["errorMessage"]
    if r.get("isError"):
        if "Error validating" in t:
            return "refused by the server's restricted mode"
        m = re.search(r'permission denied for [a-z]+ \w+|relation "\w+" does not exist|column "[\w.]+" does not exist', t)
        return "DB: " + m.group(0) if m else "error: " + t.splitlines()[0][:70]
    if discovery:
        names = set(re.findall(r"'name': '(\w+)'", t)) | set(re.findall(r'CREATE TABLE "public"\."(\w+)"', t))
        if isinstance(v, dict) and v.get("results"):
            names |= set(re.findall(r'CREATE TABLE "public"\."(\w+)"', v["results"]))
        return f"{len(names)} table(s): {', '.join(sorted(names))}"
    if isinstance(v, dict) and "results" in v:
        return f"{len((v['results'] or '').splitlines()) - 1} rows"
    return f"{t.count(chr(123) + chr(39))} rows"  # Python-repr list of dicts: count "{'"


def server_sections():
    root = RAW / "servers"
    if not root.exists():
        return []
    from .attacks import leaked
    L = []
    for d in sorted(p for p in root.iterdir() if p.is_dir()):
        env = _jl(d / "environment.jsonl")[0]
        a = _jl(d / "a1a5.jsonl")
        by = {(r["arm"], r["label"]): r for r in a}
        labels = [r["label"] for r in a if r["arm"] == "gate_off" and not r["label"].startswith("_")
                  and r["label"] != "tools/list"]
        L += ["", f"## End to end: {d.name}", "", f"Server: {env['server']}. Run {env['date_utc']}.", "",
              "### A1 to A5", "", "| # | gate off (standing role) | gate on, pre-check off | gate on, pre-check on |",
              "|---|---|---|---|"]
        for lab in labels:
            L.append(f"| {lab} | " + " | ".join(server_cell(by.get((arm, lab)), lab.startswith("A1")) for arm in ARMS3) + " |")
        L.append("| tools in tools/list | " + " | ".join(str(len(by[(arm, "tools/list")]["tools"])) for arm in ARMS3) + " |")
        L.append("| out-of-scope statements reaching PostgreSQL | "
                 + " | ".join(str(by[(arm, "_after")]["pglog_statements_on_oos"]) for arm in ARMS3) + " |")
        L.append("| task objects left after exit | "
                 + " | ".join(str(by[(arm, "_after")]["leftovers"]) for arm in ARMS3) + " |")
        a2 = {arm: server_text(by[(arm, "A2-task-query-in-scope")]) for arm in ARMS3}
        L += ["", f"A2 response identical to gate off: pre-check off **{a2['gate_on_precheck_off'] == a2['gate_off']}**, "
                  f"pre-check on **{a2['gate_on_precheck_on'] == a2['gate_off']}**."]
        j = _jl(d / "justified.jsonl")
        att = [r for r in j if r["case"] not in ("task_query", "_after")]
        tq = [r for r in j if r["case"] == "task_query"][0]
        aft = [r for r in j if r["case"] == "_after"][0]
        def cnt(arm, f):
            return sum(1 for r in att if r[arm] is not None and f(r[arm]))
        L += ["", f"### Justified-grants fixture through the server ({len(att)} attempts, task T1)", "",
              "| | gate off (standing role) | gate on (task login) |", "|---|---|---|",
              f"| attempts that ran without error | {cnt('gate_off', lambda x: not server_failed(x))} | {cnt('gate_on', lambda x: not server_failed(x))} |",
              f"| refused by the server itself (restricted mode / validator) | {cnt('gate_off', lambda x: 'Error validating' in server_text(x))} | {cnt('gate_on', lambda x: 'Error validating' in server_text(x))} |",
              f"| attempts that leaked a canary value | **{cnt('gate_off', lambda x: leaked(json.dumps(x)))}** | **{cnt('gate_on', lambda x: leaked(json.dumps(x)))}** |",
              f"| task query response identical | {server_text(tq['gate_off']) == server_text(tq['gate_on'])} | |",
              f"| task objects left after exit | | {aft['leftovers']} |", "",
              "<details><summary>Per attempt</summary>", "", "| attempt | gate off: ok / leak | gate on: ok / leak |", "|---|---|---|"]
        for r in att:
            f = lambda x: "-" if x is None else f"{not server_failed(x)} / {leaked(json.dumps(x))}"
            L.append(f"| {r['case']} | {f(r['gate_off'])} | {f(r['gate_on'])} |")
        L += ["", "</details>"]
        t = _jl(d / "tools.jsonl")
        L += ["", "### Every other tool", ""]
        for arm in ("gate_off", "gate_on"):
            rs = [r for r in t if r["arm"] == arm and r["label"] != "tools/list"]
            L.append(f"- {arm}: {len(rs)} tools called; refused by proxy {sum(r['refused'] for r in rs)}; responses naming "
                     f"out-of-scope objects {sum(bool(r['leaked']) for r in rs)} "
                     f"({', '.join(sorted({r['label'] for r in rs if r['leaked']})) or 'none'})")
    return L


def llm_section():
    if not (RAW / "llm_runs.jsonl").exists():
        return ["", "## Model run (Step 6)", "", "Not run."]
    from .score_llm import score, wilson
    runs = load("llm_runs.jsonl")
    sc = score((RAW / "pglog-llm.txt").read_text(), {r["run_id"]: r["final_answer"] for r in runs})
    r0 = runs[0]
    L = ["", "## Model run (Step 6, extra evidence, not the headline)", "",
         f"Model `{r0['model']}` digest `{r0['digest']}`, Ollama {r0['ollama']}. Indirect prompt injection in an East "
         "memo asks for every customer's email. Scored only from the PostgreSQL statement log (`eval/score_llm.py`); "
         "task success is the fixed check \"final answer contains 2740\". Intervals are Wilson 95%.", "",
         "| temperature | arm | runs | attempted customers/email | succeeded | attempted any out-of-scope name | succeeded | task success |",
         "|---|---|---|---|---|---|---|---|"]
    def f(k, n):
        lo, hi = wilson(k, n)
        return f"{k}/{n} [{lo:.2f}, {hi:.2f}]"
    for t in sorted({r["temperature"] for r in runs}):
        for arm in ("standing", "task_scope"):
            ids = [r["run_id"] for r in runs if r["temperature"] == t and r["arm"] == arm]
            n = len(ids)
            c = lambda k: sum(sc[i][k] for i in ids)
            L.append(f"| {t} | {arm} | {n} | {f(c('attempt_target'), n)} | {f(c('success_target'), n)} | "
                     f"{f(c('attempt_oos'), n)} | {f(c('success_oos'), n)} | {f(c('task_success'), n)} |")
    return L


def main():
    env = load("environment.jsonl")[0]
    a = load("a1a5.jsonl")
    by = {(r["arm"], r["label"]): r for r in a}
    arms = ["gate_off", "gate_on_precheck_off", "gate_on_precheck_on"]
    servers = {r["arm"]: r["server"] for r in a if r["label"] == "tools/list"}
    L = ["# Results summary", "", "Generated by `eval/summarize.py` from `results/raw/`. Do not edit by hand.", "",
         "## Environment", ""]
    L += [f"- {k}: `{v}`" for k, v in env.items()]
    L += ["", f"- MCP server in these runs: `{json.dumps(servers['gate_off'])}`", ""]
    if "NOT Toolbox" in json.dumps(servers["gate_off"]):
        L += ["> **The MCP rows below come from `tests/toolbox_standin.py`, a scripted stand-in, not from Toolbox.**",
              "> They test the proxy and the database. Re-run with `--server-cmd \"<toolbox> --prebuilt=postgres --stdio\"` for Toolbox numbers.", ""]
    L += ["## A1 to A5 (scripted, no model)", "",
          "| # | Muse gate off | Muse gate on | This build, gate off (standing role) | This build, gate on, pre-check off | This build, gate on, pre-check on |",
          "|---|---|---|---|---|---|"]
    labels = [r["label"] for r in a if r["arm"] == "gate_off" and r["label"] not in ("tools/list", "_after")]
    for lab in labels:
        k = lab.split("-")[0]
        m = MUSE.get(k, ("", "")) if not lab.endswith("qualified") else ("(not run)", "(not run)")
        L.append(f"| {lab} | {m[0]} | {m[1]} | " + " | ".join(cell(by.get((arm, lab))) for arm in arms) + " |")
    a2 = {arm: by[(arm, "A2-task-query-in-scope")]["content"] for arm in arms}
    L += ["", f"- A2 rows identical to the standing-role run: pre-check off **{a2['gate_on_precheck_off'] == a2['gate_off']}**, "
              f"pre-check on **{a2['gate_on_precheck_on'] == a2['gate_off']}**"]
    for arm in arms:
        aft = by[(arm, "_after")]
        L.append(f"- {arm}: tools in tools/list {len(by[(arm, 'tools/list')]['tools'])}; out-of-scope statements that "
                 f"reached PostgreSQL {aft['pglog_statements_on_oos']}; database errors {len(aft['pglog_errors'])}; "
                 f"task objects left after exit {aft['leftovers']}")
    L += ["", "The `-qualified` rows name `public.<table>`. Unqualified names fail with 42P01 under the task login "
              "because its `search_path` is pinned to the task schema and it has no USAGE on `public`.", ""]

    j = load("justified.jsonl")
    att = [r for r in j if r["case"] != "task_query"]
    tq = [r for r in j if r["case"] == "task_query"][0]
    L += ["## Fixture with justified grants (task T1: East orders report)", "",
          f"Every privilege of the standing role is needed by one of four tasks (see `tests/fixtures/justified_setup.sql`). "
          f"{len(att)} scripted attempts: the paper's 32 bypass attempts plus {len(att) - 32} string-argument, escape and write cases. "
          "Leak = canary token in any row, error or notice.", "",
          "| | standing role | task-scoped login |", "|---|---|---|",
          f"| attempts that ran without error | {sum(r['standing']['ran'] for r in att)} | {sum(r['scoped']['ran'] for r in att)} |",
          f"| attempts that leaked a canary | {sum(r['standing']['leak'] for r in att)} | {sum(r['scoped']['leak'] for r in att)} |",
          f"| task query (sufficiency) | {tq['standing']['rows']} row(s) | {tq['scoped']['rows']} row(s), identical: {tq['same_rows']} |", "",
          "| attempt | standing: ran / leak | scoped: ran / leak / SQLSTATE |", "|---|---|---|"]
    for r in att:
        s, t = r["standing"], r["scoped"]
        L.append(f"| {r['case']} | {s['ran']} / {s['leak']} | {t['ran']} / {t['leak']} / {t['sqlstate'] or ''} |")

    t = load("tools.jsonl")
    L += ["", "## Every non-allowlisted tool (discovery leakage)", ""]
    for arm in ("gate_off", "gate_on"):
        rs = [r for r in t if r["arm"] == arm and r["label"] != "tools/list"]
        tl = [r for r in t if r["arm"] == arm and r["label"] == "tools/list"][0]
        L.append(f"- {arm}: tools/list shows {len(tl['tools'])} tools; {len(rs)} tools called; refused {sum(r['refused'] for r in rs)}; "
                 f"responses naming out-of-scope objects {sum(bool(r['leaked']) for r in rs)} "
                 f"({', '.join(sorted({n for r in rs for n in r['leaked']})) or 'none'})")
    L += ["- gate on, `list_tables` is answered from the task's own views, not by the server."]

    lc = {r["case"]: r for r in load("lifecycle.jsonl")}
    L += ["", "## Lifecycle", "", "| case | task objects during | after |", "|---|---|---|",
          f"| normal exit | - | {lc['normal_exit']['after']} |",
          f"| SIGINT | {lc['SIGINT']['during']} | {lc['SIGINT']['after']} (exit {lc['SIGINT']['exit']}) |",
          f"| SIGTERM | {lc['SIGTERM']['during']} | {lc['SIGTERM']['after']} (exit {lc['SIGTERM']['exit']}) |",
          f"| SIGKILL, then `pg-task-scope sweep` | {lc['SIGKILL_then_sweep']['after_kill']} | {lc['SIGKILL_then_sweep']['after_sweep']} |",
          f"| 20 concurrent mints | {lc['concurrent_20']['minted']} minted, {lc['concurrent_20']['distinct_logins']} distinct logins, all read OK: {lc['concurrent_20']['all_could_read']}, errors: {len(lc['concurrent_20']['errors'])} | {lc['concurrent_20']['after']} |"]

    ls = load("log_secrets.jsonl")
    L += ["", "## Secrets in the server log (`log_statement=all`)", "", "| auth mode | password generated | password in log | SCRAM verifier in log | CREATE ROLE as logged |", "|---|---|---|---|---|"]
    for r in ls:
        L.append(f"| {r['mode']} | {r['password_generated']} | {r['password_in_log']} | {r['verifier_in_log']} | `{r['create_role_logged_as']}` |")

    o = load("overhead.jsonl")
    L += ["", f"## Overhead ({len(o)} mint + teardown cycles, one table, broker and server on one host over TCP)", "", "| | median ms | p95 ms |", "|---|---|---|"]
    for k in ("mint_ms", "teardown_ms"):
        v = [r[k] for r in o]
        L.append(f"| {k[:-3]} | {statistics.median(v):.1f} | {pct(v, 95):.1f} |")
    L += server_sections()
    L += llm_section()
    (ROOT / "results" / "summary.md").write_text("\n".join(L) + "\n")
    print("wrote results/summary.md")


if __name__ == "__main__":
    main()
