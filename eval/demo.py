# SPDX-License-Identifier: Apache-2.0
"""`make demo`: A1 to A5, gate off vs gate on, against crystaldba/postgres-mcp (--access-mode=restricted), then
compare with EXPECTED.md.

Runs inside the docker-compose `demo` service (PostgreSQL 16.16 in the `db` service). Prints the table and either
"MATCHES EXPECTED.md" or "DIFFERS FROM EXPECTED.md" with a diff. Exit status 0 only on a match. The same table is
what `python -m eval.demo --table-only` prints from results/raw/servers/ on the host.
"""
from __future__ import annotations

import argparse
import difflib
import subprocess
import sys

from . import run_all, run_server
from .summarize import ARMS3, _jl, server_cell

SERVER = "crystaldba-postgres-mcp"
BEGIN, END = "<!-- demo-table-begin -->", "<!-- demo-table-end -->"


def table() -> list[str]:
    a = _jl(run_all.RAW / "servers" / SERVER / "a1a5.jsonl")
    by = {(r["arm"], r["label"]): r for r in a}
    L = ["| # | gate off (standing role) | gate on, pre-check off | gate on, pre-check on |", "|---|---|---|---|"]
    for lab in [r["label"] for r in a if r["arm"] == "gate_off" and not r["label"].startswith("_")
                and r["label"] != "tools/list"]:
        L.append(f"| {lab} | " + " | ".join(server_cell(by.get((arm, lab)), lab.startswith("A1")) for arm in ARMS3) + " |")
    L.append("| tools in tools/list | " + " | ".join(str(len(by[(arm, "tools/list")]["tools"])) for arm in ARMS3) + " |")
    L.append("| out-of-scope statements reaching PostgreSQL | "
             + " | ".join(str(by[(arm, "_after")]["pglog_statements_on_oos"]) for arm in ARMS3) + " |")
    L.append("| task objects left after exit | "
             + " | ".join(str(by[(arm, "_after")]["leftovers"]) for arm in ARMS3) + " |")
    return L


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--table-only", action="store_true", help="print the table from existing raw logs and exit")
    a = ap.parse_args()
    if not a.table_only:
        subprocess.run(["psql", "-q", "-X", "-h", "127.0.0.1", "-p", str(run_all.PORT), "-U", "postgres", "-d",
                        "postgres", "-v", "ON_ERROR_STOP=1", "-f",
                        str(run_all.ROOT / "tests" / "fixtures" / "muse_setup.sql")], check=True, capture_output=True)
        run_server.a1_a5(SERVER, run_server.SERVERS[SERVER], run_server.out_dir(SERVER))
    got = table()
    print("\n".join(got))
    if a.table_only:
        return 0
    text = (run_all.ROOT / "EXPECTED.md").read_text()
    want = text.split(BEGIN, 1)[1].split(END, 1)[0].strip().splitlines()
    if got == want:
        print("\nMATCHES EXPECTED.md")
        return 0
    print("\nDIFFERS FROM EXPECTED.md")
    print("\n".join(difflib.unified_diff(want, got, "EXPECTED.md", "this run", lineterm="")))
    return 1


if __name__ == "__main__":
    sys.exit(main())
