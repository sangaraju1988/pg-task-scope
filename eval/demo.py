# SPDX-License-Identifier: Apache-2.0
"""`make demo`: A1 to A5, gate off vs gate on, against a real Toolbox, then compare with EXPECTED.md.

Runs inside the docker-compose `demo` service (PostgreSQL 16 in the `db` service). Prints the table and either
"MATCHES EXPECTED.md" or "DIFFERS FROM EXPECTED.md" with a diff. Exit status 0 only on a match.

  python -m eval.demo --server-cmd "toolbox --prebuilt=postgres --stdio"
"""
from __future__ import annotations

import argparse
import difflib
import os
import shlex
import subprocess

from . import run_all
from .summarize import cell, load

ARMS = ["gate_off", "gate_on_precheck_off", "gate_on_precheck_on"]
BEGIN, END = "<!-- demo-table-begin -->", "<!-- demo-table-end -->"


def table() -> list[str]:
    a = load("a1a5.jsonl")
    by = {(r["arm"], r["label"]): r for r in a}
    L = ["| # | gate off (standing role) | gate on, pre-check off | gate on, pre-check on |", "|---|---|---|---|"]
    for lab in [r["label"] for r in a if r["arm"] == "gate_off" and r["label"] not in ("tools/list", "_after")]:
        L.append(f"| {lab} | " + " | ".join(cell(by.get((arm, lab))) for arm in ARMS) + " |")
    L.append("| tools in tools/list | " + " | ".join(str(len(by[(arm, "tools/list")]["tools"])) for arm in ARMS) + " |")
    L.append("| out-of-scope statements reaching PostgreSQL | "
             + " | ".join(str(by[(arm, "_after")]["pglog_statements_on_oos"]) for arm in ARMS) + " |")
    L.append("| task objects left after exit | "
             + " | ".join(str(by[(arm, "_after")]["leftovers"]) for arm in ARMS) + " |")
    return L


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--server-cmd", default="toolbox --prebuilt=postgres --stdio")
    a = ap.parse_args()
    subprocess.run(["psql", "-q", "-X", "-h", "127.0.0.1", "-p", str(run_all.PORT), "-U", "postgres", "-d", "postgres",
                    "-v", "ON_ERROR_STOP=1", "-f", str(run_all.ROOT / "tests" / "fixtures" / "muse_setup.sql")],
                   check=True, capture_output=True)
    run_all.RAW.mkdir(parents=True, exist_ok=True)
    run_all.a1_a5(shlex.split(a.server_cmd))
    got = table()
    print("\n".join(got))
    text = (run_all.ROOT / "EXPECTED.md").read_text()
    want = text.split(BEGIN, 1)[1].split(END, 1)[0].strip().splitlines()
    if got == want:
        print("\nMATCHES EXPECTED.md")
        return 0
    print("\nDIFFERS FROM EXPECTED.md")
    print("\n".join(difflib.unified_diff(want, got, "EXPECTED.md", "this run", lineterm="")))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
