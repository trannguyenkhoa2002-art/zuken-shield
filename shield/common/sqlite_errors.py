"""Classify SQLite failures: CORRUPTION is not the same as BUSY (Task 081, U1).

Live host 2026-10-06: the start-up integrity check met `database is locked`
(the Guardian was holding the database). The old code treated every
`sqlite3.DatabaseError` as corruption, renamed a healthy database to
`.corrupt.*` and restored a two-day-old backup; the recovery record still holds
`"reason": "database is locked"`.

Only two result codes say the FILE is damaged: SQLITE_CORRUPT and SQLITE_NOTADB.
Everything else - busy, locked, out of memory, I/O, cannot open, disk full - is a
transient or environmental condition. The correct reaction is to retry or to
stop loudly, never to quarantine data, and never to report it as healthy.

`classify` uses the SQLite (extended) result code that Python 3.11+ attaches to
`sqlite3.Error` as `sqlite_errorcode`. Only when no code is available does it
fall back to the message text - and that fallback can never turn a lock into a
corruption.
"""

from __future__ import annotations

SQLITE_BUSY = 5
SQLITE_LOCKED = 6
SQLITE_NOMEM = 7
SQLITE_READONLY = 8
SQLITE_IOERR = 10
SQLITE_CORRUPT = 11
SQLITE_FULL = 13
SQLITE_CANTOPEN = 14
SQLITE_PROTOCOL = 15
SQLITE_NOTADB = 26

CORRUPT = "corrupt"
BUSY = "busy"
FULL = "full"
UNAVAILABLE = "unavailable"

_NAMES = {SQLITE_BUSY: "SQLITE_BUSY", SQLITE_LOCKED: "SQLITE_LOCKED", SQLITE_NOMEM: "SQLITE_NOMEM",
          SQLITE_READONLY: "SQLITE_READONLY", SQLITE_IOERR: "SQLITE_IOERR", SQLITE_CORRUPT: "SQLITE_CORRUPT",
          SQLITE_FULL: "SQLITE_FULL", SQLITE_CANTOPEN: "SQLITE_CANTOPEN", SQLITE_PROTOCOL: "SQLITE_PROTOCOL",
          SQLITE_NOTADB: "SQLITE_NOTADB"}


def result_code(exc: BaseException) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return code if isinstance(code, int) and not isinstance(code, bool) else None


def classify(exc: BaseException) -> str:
    """`corrupt` | `busy` | `full` | `unavailable`. ONLY `corrupt` may lead to quarantine."""
    code = result_code(exc)
    if code is not None:
        primary = code & 0xFF                 # extended codes keep the primary code in the low byte
        if primary in (SQLITE_CORRUPT, SQLITE_NOTADB):
            return CORRUPT
        if primary in (SQLITE_BUSY, SQLITE_LOCKED):
            return BUSY
        if primary == SQLITE_FULL:
            return FULL
        return UNAVAILABLE                    # IOERR, CANTOPEN, NOMEM, READONLY, PROTOCOL, ...
    text = str(exc).lower()
    if "locked" in text or "busy" in text:
        return BUSY                           # checked FIRST: a lock is never read as corruption
    if "disk is full" in text or "database or disk is full" in text:
        return FULL
    if isinstance(exc, UnicodeDecodeError):
        return CORRUPT                        # garbage bytes inside a PRAGMA result of a damaged file
    if "malformed" in text or "file is not a database" in text:
        return CORRUPT
    return UNAVAILABLE                        # unknown: never "healthy", never "corrupt"


def describe(exc: BaseException) -> str:
    """Precise, loggable reason: `SQLITE_BUSY(5): database is locked [busy]`."""
    code = result_code(exc)
    if code is None:
        name = "no-code"
    else:
        primary = code & 0xFF
        name = _NAMES.get(primary, f"SQLITE_{primary}") + (f"/ext{code}" if code != primary else "")
        name = f"{name}({code})"
    return f"{name}: {exc} [{classify(exc)}]"


def is_corruption(exc: BaseException) -> bool:
    return classify(exc) == CORRUPT


__all__ = ["classify", "describe", "is_corruption", "result_code", "CORRUPT", "BUSY", "FULL", "UNAVAILABLE"]
