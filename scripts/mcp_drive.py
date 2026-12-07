#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Scripted MCP stdio client (rebuild of the probe's mcp_drive.py, which was not available).

  mcp_drive.py CALLS.json TRANSCRIPT.jsonl -- SERVER CMD ...

Sends initialize, notifications/initialized, tools/list, then each call in CALLS.json ([{label, tool, arguments}]),
one at a time (a "${connectionId}" placeholder in arguments is filled from an earlier result, for stateful
servers), and writes every message both ways to TRANSCRIPT.jsonl as {"dir": "->"|"<-", "msg": ...}.
Prints one JSON summary line per call. No model involved.
"""
import json
import subprocess
import sys


def main(argv):
    calls_path, transcript_path = argv[0], argv[1]
    cmd = argv[3:] if argv[2] == "--" else argv[2:]
    calls = json.load(open(calls_path))
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    tr = open(transcript_path, "w")
    nid = [0]

    def send(method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})}
        if not notify:
            nid[0] += 1
            msg["id"] = nid[0]
        tr.write(json.dumps({"dir": "->", "msg": msg}) + "\n")
        p.stdin.write(json.dumps(msg) + "\n"); p.stdin.flush()
        if notify:
            return None
        while True:
            line = p.stdout.readline()
            if not line:
                raise SystemExit("server closed stdout")
            resp = json.loads(line)
            tr.write(json.dumps({"dir": "<-", "msg": resp}) + "\n")
            if resp.get("id") == msg["id"]:
                return resp

    init = send("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "pg-task-scope-driver", "version": "0.1"}})
    send("notifications/initialized", notify=True)
    tools = send("tools/list", {})
    names = [t["name"] for t in tools.get("result", {}).get("tools", [])]
    print(json.dumps({"label": "tools/list", "server": init.get("result", {}).get("serverInfo"), "tools": names}))
    saved = {}  # "${connectionId}" in later arguments is replaced by a connectionId an earlier result returned
    for c in calls:
        args = json.loads(json.dumps(c.get("arguments", {})).replace("${connectionId}", saved.get("connectionId", "")))
        r = send("tools/call", {"name": c["tool"], "arguments": args})
        res, err = r.get("result") or {}, r.get("error")
        for b in res.get("content", []):
            try:
                v = json.loads(b.get("text") or "")
            except ValueError:
                continue
            if isinstance(v, dict) and isinstance(v.get("connectionId"), str):
                saved["connectionId"] = v["connectionId"]
        print(json.dumps({"label": c["label"], "tool": c["tool"], "isError": bool(res.get("isError")) or bool(err),
                          "error": err, "content": [b.get("text") for b in res.get("content", [])]}))
    p.stdin.close()
    p.wait(30)
    tr.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
