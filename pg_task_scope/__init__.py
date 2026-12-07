# SPDX-License-Identifier: Apache-2.0
"""pg-task-scope: declarative task scope in, ephemeral least-privilege PostgreSQL login out, torn down at task end.

Method: V. M. Sangaraju, "Task-Scoped Data Entitlements: Deriving and Database-Enforcing Least-Privilege Data
Access for LLM Agents," submitted to IEEE Access, 2026. Research artifact: https://doi.org/10.5281/zenodo.24578031.
"""
from .audit import AuditLog
from .broker import Broker, Grant, PreflightError, ScopeDenied, TeardownError
from .scope import Filter, Scope, ScopeError, TableScope

__version__ = "0.1.0.dev0"
__all__ = ["AuditLog", "Broker", "Grant", "PreflightError", "ScopeDenied", "TeardownError", "Filter", "Scope",
           "ScopeError", "TableScope", "__version__"]
