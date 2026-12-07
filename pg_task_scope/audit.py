# SPDX-License-Identifier: Apache-2.0
"""One JSON line per mint, widen, deny, teardown and sweep. Never carries a password or verifier."""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import threading
from typing import IO, Any

FORBIDDEN_KEYS = {"password", "verifier", "dsn"}


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class AuditLog:
    """Append-only JSON-lines sink. ``path=None`` writes to stderr; ``path=False`` disables auditing."""

    def __init__(self, path: str | os.PathLike | None | bool = None, stream: IO[str] | None = None):
        self._lock = threading.Lock()
        self._path, self._stream = path, stream
        self.records: list[dict] = []  # kept in memory too, for tests and callers

    def emit(self, event: str, **fields: Any) -> dict:
        bad = FORBIDDEN_KEYS & set(fields)
        if bad:
            raise ValueError(f"audit record may not contain {sorted(bad)}")
        rec = {"ts": now_iso(), "event": event, **fields}
        line = json.dumps(rec, sort_keys=True, default=str)
        with self._lock:
            self.records.append(rec)
            if self._path is False:
                return rec
            if self._stream is not None:
                self._stream.write(line + "\n"); self._stream.flush()
            elif self._path is None:
                sys.stderr.write(line + "\n"); sys.stderr.flush()
            else:
                with open(self._path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
        return rec
