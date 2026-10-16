"""Task 082-B-R1: a failed or incomplete first initialisation is never accepted on restart.

Codex P2 (Task 082-B review §4): a first start that failed after SQLite wrote the header
left a 4 KiB `auto_vacuum=NONE` file; the next start took the existing-file branch,
backed it up, created the full schema and accepted it. Every test here fails a first
start at one point, keeps the EXACT retained file and restarts on it.

All databases are disposable files under `tmp_path`.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import os
import sqlite3
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from shield.agent import store as store_mod
from shield.agent.store import SCHEMA_VERSION, DatabaseUnavailableError, Store
from tests.test_t082b_fresh_init import make_none_database

REAL_EXECUTE = store_mod._ThreadSafeConnection.execute
REAL_SCRIPT = store_mod._ThreadSafeConnection.executescript
INCOMPLETE = "incomplete Shield initialisation"
# A first start's failure, whatever its type (pre-R1: a raw sqlite3 error in the schema
# phase); its TYPE is asserted separately in test_first_start_failure_is_typed.
FIRST_START_FAILURES = (DatabaseUnavailableError, sqlite3.DatabaseError)


def split_sql(script: str) -> list[str]:
    out, buf = [], ""
    for line in script.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip():
                out.append(buf)
            buf = ""
    return out


def inject(monkeypatch, point: str) -> None:
    """Fail the first start at `point` (see the parametrisation below)."""

    def execute(self, sql, params=()):
        s = sql.strip().rstrip(";")
        if point == "auto_vacuum_ignored" and s == "PRAGMA auto_vacuum=INCREMENTAL":
            return store_mod._Result([], 0)                      # the exact Codex counterexample
        if point == "journal_mode_not_wal" and s == "PRAGMA journal_mode=WAL":
            sql = "PRAGMA journal_mode=DELETE"
        if point == "after_header_io_error" and s == "PRAGMA synchronous=NORMAL":
            raise sqlite3.OperationalError("disk I/O error")
        if point == "in_migrations" and s.startswith("UPDATE alerts SET first_seen"):
            raise sqlite3.OperationalError("disk I/O error")
        if point == "before_schema_version" and s == f"PRAGMA user_version={SCHEMA_VERSION}":
            raise sqlite3.OperationalError("database or disk is full")
        return REAL_EXECUTE(self, sql, params)

    def executescript(self, script):
        if point == "mid_schema" and script is store_mod.SCHEMA:
            statements = split_sql(script)
            REAL_SCRIPT(self, "".join(statements[: len(statements) // 2]))
            raise sqlite3.OperationalError("disk I/O error")
        if point == "at_indexes" and script is store_mod.SCHEMA_INDEXES:
            raise sqlite3.OperationalError("database or disk is full")
        return REAL_SCRIPT(self, script)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", execute)
    monkeypatch.setattr(store_mod._ThreadSafeConnection, "executescript", executescript)


def state(path: Path) -> dict:
    """Read-only view of the retained file (never through Store)."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        def q(sql: str):
            return conn.execute(sql).fetchone()[0]

        return {"auto_vacuum": q("PRAGMA auto_vacuum"), "user_version": q("PRAGMA user_version"),
                "objects": q("SELECT COUNT(*) FROM sqlite_master"),
                "has_system_health": q("SELECT COUNT(*) FROM sqlite_master WHERE name='system_health'")}
    finally:
        conn.close()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def assert_untouched_directory(path: Path) -> None:
    names = {p.name for p in path.parent.iterdir()}
    assert path.name in names                                     # never deleted
    assert names <= {path.name, path.name + "-wal", path.name + "-shm"}, names
    assert not any(".corrupt." in n or n == "backups" for n in names)   # no quarantine, no migration backup


def start(path: Path, agent: bool) -> Store:
    return Store(path, recover_corrupt=True, allow_migration=True) if agent else Store(path)


# (failure point, what the retained file looks like)
POINTS = [
    ("auto_vacuum_ignored", {"auto_vacuum": 0, "objects": 0}),       # Codex 4 KiB NONE counterexample
    ("journal_mode_not_wal", {"objects": 0}),
    ("after_header_io_error", {"auto_vacuum": 2, "objects": 0}),     # header written, before verification
    ("mid_schema", {"auto_vacuum": 2}),                              # partway through the schema
    ("in_migrations", {"auto_vacuum": 2}),
    ("at_indexes", {"auto_vacuum": 2}),
    ("before_schema_version", {"auto_vacuum": 2}),                   # all DDL done, version not written
]


# ---------------------------------------------------------------- 1-8, 10, 14


@pytest.mark.parametrize("first_agent", [True, False], ids=["first_agent", "first_non_agent"])
@pytest.mark.parametrize("point,expected", POINTS, ids=[p for p, _ in POINTS])
def test_failed_first_start_is_refused_on_every_restart(tmp_path, monkeypatch, point, expected, first_agent):
    path = tmp_path / "shield.db"
    inject(monkeypatch, point)
    # Any failure of the first start (its TYPE is checked separately below): this test is
    # about what the NEXT starts do with the retained file.
    with pytest.raises(FIRST_START_FAILURES):
        start(path, first_agent)
    monkeypatch.undo()
    retained = state(path)
    assert retained["user_version"] == 0 and path.stat().st_size >= 4096
    assert {k: retained[k] for k in expected} == expected
    if point in ("mid_schema", "in_migrations", "at_indexes", "before_schema_version"):
        assert retained["objects"] > 0                             # part of the schema IS in the file
    main_sha = sha(path)
    # Restart on the exact retained file: agent path five times, then the non-agent path.
    for agent in (True, True, True, True, True, False):
        with pytest.raises(DatabaseUnavailableError, match=INCOMPLETE) as again:
            start(path, agent)
        assert again.value.kind == "unavailable"
        assert state(path) == retained                             # nothing created, versioned or converted
        assert sha(path) == main_sha
    assert_untouched_directory(path)


@pytest.mark.parametrize("point", [p for p, _ in POINTS])
def test_first_start_failure_is_typed(tmp_path, monkeypatch, point):
    """Every failure of a NEW database's initialisation, schema phase included, is a
    `DatabaseUnavailableError` (agent: exit 75), never a raw sqlite3 error or "corrupt"."""
    inject(monkeypatch, point)
    with pytest.raises(DatabaseUnavailableError) as first:
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True)
    assert first.value.kind in ("unavailable", "full")
    assert "left in place" in str(first.value)


def test_codex_counterexample_exact_file(tmp_path, monkeypatch):
    """4096-byte file, auto_vacuum=0, journal_mode=wal, empty sqlite_master (review §4)."""
    path = tmp_path / "shield.db"
    inject(monkeypatch, "auto_vacuum_ignored")
    with pytest.raises(DatabaseUnavailableError, match=r"auto_vacuum=0 \(expected 2"):
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    header = (path.stat().st_size, conn.execute("PRAGMA auto_vacuum").fetchone()[0],
              conn.execute("PRAGMA journal_mode").fetchone()[0],
              conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0])
    conn.close()
    assert header == (4096, 0, "wal", 0)
    with pytest.raises(DatabaseUnavailableError, match="no schema, user_version=0"):
        Store(path, recover_corrupt=True, allow_migration=True)
    assert state(path)["user_version"] == 0 and not (tmp_path / "backups").exists()


def test_hard_crash_during_schema_creation_is_refused_on_restart(tmp_path):
    """The process DIES (os._exit) half-way through the schema: no exception handler runs."""
    path = tmp_path / "shield.db"
    script = textwrap.dedent(f"""
        import os, sqlite3
        from shield.agent import store as m
        real = m._ThreadSafeConnection.executescript
        def crash(self, script):
            if script is m.SCHEMA:
                stmts, buf = [], ""
                for line in script.splitlines(keepends=True):
                    buf += line
                    if sqlite3.complete_statement(buf):
                        stmts.append(buf); buf = ""
                real(self, "".join(stmts[: len(stmts) // 3]))
                os._exit(9)
            return real(self, script)
        m._ThreadSafeConnection.executescript = crash
        m.Store(m.Path({str(path)!r}), recover_corrupt=True, allow_migration=True)
    """)
    proc = subprocess.run([sys.executable, "-c", script], cwd=Path(__file__).resolve().parents[1],
                          env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
                          capture_output=True, timeout=60)
    assert proc.returncode == 9, proc.stderr.decode()[-500:]
    retained = state(path)
    assert retained["user_version"] == 0 and retained["objects"] > 0 and retained["auto_vacuum"] == 2
    for _ in range(3):
        with pytest.raises(DatabaseUnavailableError, match="partial schema"):
            Store(path, recover_corrupt=True, allow_migration=True)
    assert state(path) == retained
    assert_untouched_directory(path)


def test_failure_before_the_header_leaves_a_genuinely_new_file(tmp_path, monkeypatch):
    """Nothing written (zero-length file): the next start is a genuine, verified fresh init."""
    path = tmp_path / "shield.db"

    def fail_first(self, sql, params=()):
        if sql.startswith("PRAGMA page_size="):
            raise sqlite3.OperationalError("disk I/O error")
        return REAL_EXECUTE(self, sql, params)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", fail_first)
    with pytest.raises(DatabaseUnavailableError):
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    assert not path.exists() or path.stat().st_size == 0
    s = Store(path, recover_corrupt=True, allow_migration=True)
    mode = s.auto_vacuum_mode
    s.close()
    assert mode == "incremental" and state(path)["user_version"] == SCHEMA_VERSION


@pytest.mark.parametrize("sidecar", ["-wal", "-journal"])
@pytest.mark.parametrize("main", ["missing", "empty"])
def test_empty_main_file_with_a_nonempty_sidecar_is_refused_unopened(tmp_path, sidecar, main):
    path = tmp_path / "shield.db"
    if main == "empty":
        path.touch()
    side = Path(str(path) + sidecar)
    side.write_bytes(b"\x37\x7f\x06\x82" + b"\0" * 28)               # some WAL/journal bytes
    before = sha(side)
    with pytest.raises(DatabaseUnavailableError, match=f"{sidecar} holds 32 bytes"):
        Store(path, recover_corrupt=True, allow_migration=True)
    assert sha(side) == before                                     # not replayed, reset or removed
    assert path.exists() == (main == "empty")                      # SQLite never opened (or created) it
    if main == "empty":
        assert path.stat().st_size == 0


# ---------------------------------------------------------------- 9 agent exit 75


def test_agent_start_exits_75_on_an_incomplete_database(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    path = tmp_path / "shield.db"
    inject(monkeypatch, "auto_vacuum_ignored")
    with pytest.raises(DatabaseUnavailableError):
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    retained = state(path)
    monkeypatch.setenv("SHIELD_DB", str(path))
    monkeypatch.setattr(agent, "configure_logging", lambda verbose: None)

    class Args(argparse.Namespace):
        def __getattr__(self, name):             # only reached once start-up went PAST the database open
            raise AssertionError(f"agent accepted the database and continued start-up (args.{name})")

    args = Args(verbose=False, interface="t082b-r1-test0")
    for _ in range(2):                                             # restart twice: same outcome
        with pytest.raises(SystemExit) as exited:
            asyncio.run(agent.main_async(args))
        assert exited.value.code == agent.EXIT_DATABASE_UNAVAILABLE == 75
    assert state(path) == retained
    assert_untouched_directory(path)


# ---------------------------------------------------------------- 11-13 valid databases


def test_valid_existing_none_database_is_still_accepted(tmp_path):
    path = tmp_path / "shield.db"
    make_none_database(path)
    for n, agent in enumerate((True, False, True)):
        s = start(path, agent)
        mode = s.auto_vacuum_mode
        with s.conn:
            s.conn.execute("INSERT INTO baseline (key, value, set_ts) VALUES (?, '1', 0)", (f"t082b-r1-{n}",))
        s.close()
        assert mode == "none"
    assert state(path)["auto_vacuum"] == 0 and state(path)["user_version"] == SCHEMA_VERSION


def test_valid_existing_incremental_database_is_still_accepted(tmp_path):
    path = tmp_path / "shield.db"
    Store(path, allow_migration=True).close()
    for agent in (True, False, True):
        s = start(path, agent)
        mode = s.auto_vacuum_mode
        s.close()
        assert mode == "incremental"
    assert state(path)["auto_vacuum"] == 2


def test_genuinely_fresh_creation_still_verified_incremental(tmp_path):
    for agent in (True, False):
        path = tmp_path / f"fresh-{agent}" / "shield.db"
        s = start(path, agent)
        s.close()
        assert state(path) == {"auto_vacuum": 2, "user_version": SCHEMA_VERSION,
                               "objects": state(path)["objects"], "has_system_health": 1}
        assert state(path)["objects"] > 100


def test_legacy_unversioned_none_database_keeps_the_existing_migration_path(tmp_path):
    """Boundary of the detector: `user_version=0` WITH data and auto_vacuum=NONE is a
    pre-versioning / pre-082-B database, not an incomplete 082-B start. It keeps the
    previous behaviour (pre-migration backup, then migration) - nothing is refused."""
    path = tmp_path / "shield.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, "
                 "source TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL)")
    conn.execute("INSERT INTO events (ts, source, kind, data) VALUES (1, 'legacy', 'k', '{}')")
    conn.commit()
    conn.close()
    assert state(path)["user_version"] == 0 and state(path)["auto_vacuum"] == 0
    s = Store(path, recover_corrupt=True, allow_migration=True)
    rows = s.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'legacy'").fetchone()[0]
    s.close()
    assert rows == 1 and state(path)["user_version"] == SCHEMA_VERSION
    assert any(p.name.startswith("shield-pre-migration-v0-") for p in (tmp_path / "backups").iterdir())


# ---------------------------------------------------------------- 15, 16


def test_failed_start_leaves_nothing_a_later_commit_could_publish(tmp_path, monkeypatch):
    """Failure inside the migrations, where Python's sqlite3 holds an implicit transaction
    open: the connection is closed on the error path, so its pending work is discarded and
    no later statement on it can commit anything."""
    path = tmp_path / "shield.db"
    captured: list = []
    real_init = store_mod._ThreadSafeConnection.__init__

    def keep(self, conn):
        captured.append(self)
        real_init(self, conn)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "__init__", keep)
    inject(monkeypatch, "in_migrations")
    with pytest.raises(FIRST_START_FAILURES):
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    with pytest.raises(sqlite3.ProgrammingError):
        captured[0].commit()                                       # closed: cannot publish
    other = Store(tmp_path / "unrelated.db", allow_migration=True)  # unrelated work elsewhere commits
    other.set_baseline("unrelated", "1")
    other.close()
    assert state(path)["user_version"] == 0
    with pytest.raises(DatabaseUnavailableError, match=INCOMPLETE):
        Store(path, recover_corrupt=True, allow_migration=True)


def test_no_reclamation_health_can_be_reported_for_an_incomplete_database(tmp_path, monkeypatch):
    path = tmp_path / "shield.db"
    inject(monkeypatch, "before_schema_version")
    with pytest.raises(FIRST_START_FAILURES):
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    with pytest.raises(DatabaseUnavailableError, match=INCOMPLETE):
        Store(path, recover_corrupt=True, allow_migration=True)  # no Store -> nothing to publish
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    rows = conn.execute("SELECT COUNT(*) FROM system_health").fetchone()[0]
    conn.close()
    assert rows == 0                                               # no healthy row, no row at all


# ---------------------------------------------------------------- 17 corruption entry points


def test_corruption_still_reaches_recovery_and_is_not_called_incomplete(tmp_path):
    from shield.common.models import Event
    from tests.test_health_recovery import _corrupt_region

    path = tmp_path / "shield.db"
    s = Store(path)
    for i in range(3000):
        s.insert_event(Event(1000.0 + i, "journal", "test", {"i": i}))
    s.close()
    _corrupt_region(path, patches=6, start=0.75, stop=1.0)
    recovered = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    recovered.close()
    assert recovered.recovery and any(".corrupt." in p.name for p in tmp_path.iterdir())


def test_incomplete_database_is_never_quarantined_even_with_a_deep_check(tmp_path, monkeypatch):
    path = tmp_path / "shield.db"
    inject(monkeypatch, "mid_schema")
    with pytest.raises(FIRST_START_FAILURES):
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    with pytest.raises(DatabaseUnavailableError, match=INCOMPLETE) as raised:
        Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    assert raised.value.kind == "unavailable"
    assert not Store.corruption_suspected(path)
    assert_untouched_directory(path)
