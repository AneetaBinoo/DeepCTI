"""Shared constants for the decision study (SPEC §3)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

AFFECTED = "affected"
FIXED = "fixed"
NOT_AFFECTED = "not_affected"
UNDER_INVESTIGATION = "under_investigation"
STATUSES = (AFFECTED, FIXED, NOT_AFFECTED, UNDER_INVESTIGATION)
CONCLUSIVE = (AFFECTED, FIXED, NOT_AFFECTED)

STATE_TRUTH = {"A": AFFECTED, "F": FIXED, "N": NOT_AFFECTED}
STATES = ("A", "F", "N")

# Table II order
CONDITIONS = (
    "complete", "missing", "conflict", "stale", "unavailable",
    "unstructured", "decoy", "untrusted", "changed", "running",
)

PRESENCE = "presence"
INSTALLED = "installed_version"
RUNNING = "running_version"
FIELDS = (PRESENCE, INSTALLED, RUNNING)

METADATA = "metadata"
RUNTIME = "runtime"
NOTES = "notes"
TOOLS = (METADATA, RUNTIME, NOTES)  # checklist order
TOOL_COST = {METADATA: 1, RUNTIME: 2, NOTES: 1}
MAX_REQUESTS_PER_STAGE = 2
STOP_EPS = 1e-12
SEED = 17

FRESHNESS_LIMIT = timedelta(days=7)

# Authored registry (SPEC §3.1). Identical for every case.
REGISTRY = {
    "host-pkgdb": {"trusted": True, "group": "host-pkgdb",
                   "description": "host package database (dpkg status / pip metadata)"},
    "host-proc": {"trusted": True, "group": "host-proc",
                  "description": "host process table / loaded-library inspection"},
    "cmdb": {"trusted": True, "group": "cmdb", "description": "configuration management database"},
    "asset-inventory": {"trusted": True, "group": "asset-inventory",
                        "description": "agent-based software asset inventory"},
    "community-scanner": {"trusted": False, "group": "community",
                          "description": "community vulnerability scanner feed (excluded by the registry)"},
}


def parse_time(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


def fmt_time(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
