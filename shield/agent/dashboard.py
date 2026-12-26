"""Counts for the Command Center cards: read-only, bounded, never estimated.

Runs in a worker thread on its own `mode=ro` connection, so it neither holds the
Store lock nor delays detection. A query that does not finish in time returns no
number for that item; the UI then says "not available" instead of guessing.
"""

from __future__ import annotations

import sqlite3
import time
from functools import partial
from pathlib import Path

from shield.evidence.query_service import read_only_connector

QUERY_BUDGET_S = 2.0
QUERIES = {
    "events": ("SELECT COUNT(*) FROM events WHERE ts >= ?", True),
    "alerts": ("SELECT COUNT(*) FROM alerts WHERE ts >= ?", True),
    "incidents_open": ("SELECT COUNT(*) FROM incidents WHERE state NOT IN ('resolved','false_positive')", False),
    "incidents_total": ("SELECT COUNT(*) FROM incidents", False),
}


def bounded_since(raw: object, now: float) -> float:
    """Start of the client's day; at most 25 h back (a DST day), never in the future."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not now - 90000 <= raw <= now:
        return now - 86400
    return float(raw)


def _expired(deadline: float) -> bool:
    return time.monotonic() > deadline


def summary(path: Path, since: float, *, budget_s: float = QUERY_BUDGET_S) -> dict[str, int | None]:
    result: dict[str, int | None] = dict.fromkeys(QUERIES)
    try:
        connection = read_only_connector(path)()
    except sqlite3.Error:
        return result
    try:
        for name, (sql, windowed) in QUERIES.items():
            deadline = time.monotonic() + budget_s
            connection.set_progress_handler(partial(_expired, deadline), 10_000)
            try:
                result[name] = int(connection.execute(sql, (since,) if windowed else ()).fetchone()[0])
            except sqlite3.Error:
                result[name] = None
        return result
    finally:
        connection.close()
