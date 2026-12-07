# SPDX-License-Identifier: Apache-2.0
"""Eval helper: run the MCP proxy for a grant the eval already minted, so the attack list can name the grant's
schema and roles. Production use is `pg-task-scope run`, which mints and tears down itself.

  PGTS_TEST_GRANT='{"dsn": ..., "schema": ...}' python -m eval.proxy_existing PROFILE SCOPE -- SERVER CMD
"""
import json
import os
import sys
import types

from pg_task_scope import Scope
from pg_task_scope.mcp_proxy import load_profile, proxy_main


def main(argv):
    profile, scope_path = argv[0], argv[1]
    cmd = argv[3:] if argv[2] == "--" else argv[2:]
    g = types.SimpleNamespace(**json.loads(os.environ.pop("PGTS_TEST_GRANT")))
    return proxy_main(g, Scope.load(scope_path), load_profile(profile), cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
