"""Task 082-B: fresh-database initialisation and existing-file preservation.

C-T1  a new database (agent and non-agent Store paths) is auto_vacuum=INCREMENTAL + WAL;
C-T2  a new database whose settings cannot be verified is refused, never repaired;
C-T3  an existing auto_vacuum=NONE database keeps its mode and is reported truthfully.

Every database is a disposable file under `tmp_path`.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path

import pytest

from shield.agent import store as store_mod
from shield.agent.store import SCHEMA_VERSION, DatabaseUnavailableError, Store

FULL_VACUUM = re.compile(r"^\s*VACUUM\b", re.IGNORECASE)
LIVE_SCAN = re.compile(r"(integrity_check|quick_check)", re.IGNORECASE)


def _pragma(path: Path, name: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(f"PRAGMA {name}").fetchone()[0]
    finally:
        conn.close()


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _listing(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir())


@pytest.fixture
def sql_trace(monkeypatch):
    """Every SQL statement run by ANY sqlite3 connection opened during the test."""
    statements: list[str] = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store_mod.sqlite3, "connect", traced)
    return statements


def make_none_database(path: Path) -> None:
    """An EXISTING Shield database at the current schema with auto_vacuum=NONE.

    Built offline in the test fixture only (a disposable file): a fresh Store, then
    `auto_vacuum=NONE` + VACUUM on a private connection - the state of every
    database created before Task 082-B."""
    Store(path, allow_migration=True).close()
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA auto_vacuum=NONE")
    conn.execute("VACUUM")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    assert _pragma(path, "auto_vacuum") == 0


# ---------------------------------------------------------------- C-T1


@pytest.mark.parametrize("agent_path", [True, False], ids=["agent", "non_agent"])
def test_ct1_a_fresh_store_is_incremental_auto_vacuum_and_wal(tmp_path, agent_path):
    path = tmp_path / "state" / "shield.db"
    if agent_path:
        store = Store(path, recover_corrupt=True, allow_migration=True)
    else:
        store = Store(path)
    pragmas = {name: store.conn.execute(f"PRAGMA {name}").fetchone()[0]
               for name in ("auto_vacuum", "journal_mode", "page_size", "user_version", "foreign_keys")}
    events = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    store.close()
    assert pragmas == {"auto_vacuum": 2, "journal_mode": "wal", "page_size": 4096,
                       "user_version": SCHEMA_VERSION, "foreign_keys": 1}
    assert store.auto_vacuum_mode == "incremental"
    # QA contract ST-16: zero events, no migration backups, read back from the FILE.
    assert events == 0
    assert not (path.parent / "backups").exists()
    assert _pragma(path, "auto_vacuum") == 2 and _pragma(path, "journal_mode") == "wal"


def test_ct1_a_zero_length_file_is_initialised_as_new(tmp_path):
    path = tmp_path / "shield.db"
    path.touch()
    store = Store(path, allow_migration=True)
    store.close()
    assert _pragma(path, "auto_vacuum") == 2


def test_ct1_settings_precede_the_first_page_write(tmp_path, sql_trace):
    """page_size and auto_vacuum are set BEFORE journal_mode=WAL (which writes page 1),
    and verified before the first CREATE TABLE."""
    Store(tmp_path / "shield.db", allow_migration=True).close()
    pragma_or_ddl = [s.strip().rstrip(";") for s in sql_trace
                     if s.strip().upper().startswith(("PRAGMA", "CREATE"))]
    order = [pragma_or_ddl.index(x) for x in (
        "PRAGMA page_size=4096", "PRAGMA auto_vacuum=INCREMENTAL", "PRAGMA journal_mode=WAL",
        "PRAGMA auto_vacuum", "PRAGMA journal_mode")]
    first_create = next(i for i, s in enumerate(pragma_or_ddl) if s.upper().startswith("CREATE"))
    assert order == sorted(order) and order[-1] < first_create


def test_ct1_existing_incremental_database_reopens_unchanged(tmp_path, sql_trace):
    path = tmp_path / "shield.db"
    Store(path, allow_migration=True).close()
    sql_trace.clear()
    store = Store(path, allow_migration=True)
    store.close()
    assert _pragma(path, "auto_vacuum") == 2
    assert not any("auto_vacuum=" in s.replace(" ", "") for s in sql_trace)
    assert not any("page_size=" in s.replace(" ", "") for s in sql_trace)


# ---------------------------------------------------------------- C-T2


def _assert_refused_without_destruction(path: Path, before_listing: list[str], before_sha: str | None):
    listing = _listing(path.parent)
    # Nothing renamed, quarantined, backed up or replaced: only SQLite's own -wal/-shm may appear.
    assert set(listing) - {path.name + "-wal", path.name + "-shm"} == set(before_listing) | {path.name}
    assert not any("corrupt" in n or "quarantine" in n or n == "backups" for n in listing)
    if before_sha is not None:
        assert _sha(path) == before_sha


def test_ct2_toctou_populated_none_file_seen_as_new_is_refused_and_untouched(tmp_path, monkeypatch):
    """The realistic failure: another process creates the database between the
    existence check and the open. The new-file settings cannot apply to it; the
    read-back catches that and the file is left byte-for-byte as it was."""
    path = tmp_path / "shield.db"
    make_none_database(path)
    before_listing, before_sha = _listing(tmp_path), _sha(path)
    monkeypatch.setattr(Store, "_database_has_content", staticmethod(lambda p: False))
    with pytest.raises(DatabaseUnavailableError) as raised:
        Store(path, recover_corrupt=True, allow_migration=True)
    assert raised.value.kind == "unavailable"
    assert "auto_vacuum=0" in str(raised.value) and "not renamed, not deleted" in str(raised.value)
    _assert_refused_without_destruction(path, before_listing, before_sha)
    assert _pragma(path, "auto_vacuum") == 0


def _drop_statement(monkeypatch, statement: str, replacement: str | None = None):
    real = store_mod._ThreadSafeConnection.execute

    def execute(self, sql, params=()):
        if sql.strip().rstrip(";") == statement:
            if replacement is None:
                return store_mod._Result([], 0)
            sql = replacement
        return real(self, sql, params)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", execute)


@pytest.mark.parametrize("agent_path", [True, False], ids=["agent", "non_agent"])
def test_ct2_auto_vacuum_not_applied_refuses_before_any_schema(tmp_path, monkeypatch, agent_path):
    path = tmp_path / "shield.db"
    _drop_statement(monkeypatch, "PRAGMA auto_vacuum=INCREMENTAL")
    with pytest.raises(DatabaseUnavailableError, match=r"auto_vacuum=0 \(expected 2 INCREMENTAL\)"):
        Store(path, recover_corrupt=agent_path, allow_migration=agent_path)
    monkeypatch.undo()
    _assert_refused_without_destruction(path, [], None)
    conn = sqlite3.connect(path)
    tables = conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0]
    conn.close()
    assert tables == 0                          # no schema was written
    assert path.exists()                        # and the file was not deleted


def test_ct2_journal_mode_not_wal_refuses(tmp_path, monkeypatch):
    path = tmp_path / "shield.db"
    _drop_statement(monkeypatch, "PRAGMA journal_mode=WAL", "PRAGMA journal_mode=DELETE")
    with pytest.raises(DatabaseUnavailableError, match="journal_mode=delete"):
        Store(path, allow_migration=True)
    monkeypatch.undo()
    _assert_refused_without_destruction(path, [], None)


@pytest.mark.parametrize("message,kind", [("disk I/O error", "unavailable"),
                                          ("database or disk is full", "full"),
                                          ("database is locked", "busy")])
def test_ct2_sqlite_error_during_initialisation_is_typed(tmp_path, monkeypatch, message, kind):
    path = tmp_path / "shield.db"
    real = store_mod._ThreadSafeConnection.execute

    def execute(self, sql, params=()):
        if sql.startswith("PRAGMA journal_mode=WAL"):
            raise sqlite3.OperationalError(message)
        return real(self, sql, params)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", execute)
    with pytest.raises(DatabaseUnavailableError) as raised:
        Store(path, recover_corrupt=True, allow_migration=True)
    assert raised.value.kind == kind and message in str(raised.value)
    assert isinstance(raised.value.__cause__, sqlite3.OperationalError)
    monkeypatch.undo()
    _assert_refused_without_destruction(path, [], None)


def test_ct2_the_agent_exits_unavailable_instead_of_recovering(tmp_path, monkeypatch):
    """main_async's existing contract: DatabaseUnavailableError -> exit 75, never quarantine."""
    import inspect

    from shield.agent import __main__ as agent

    source = inspect.getsource(agent.main_async)
    guarded = source[source.index("store = Store(db_path"):source.index("log_startup_banner(store")]
    assert "except DatabaseUnavailableError" in guarded and "EXIT_DATABASE_UNAVAILABLE" in guarded


# ---------------------------------------------------------------- C-T3


def test_ct3_existing_none_database_is_not_converted(tmp_path, sql_trace):
    path = tmp_path / "shield.db"
    make_none_database(path)
    sql_trace.clear()
    store = Store(path, recover_corrupt=True, allow_migration=True)
    status = store.storage_reclamation_status()
    stats = store.database_stats()
    reclaim = store.reclaim_free_pages()
    store.close()
    assert store.auto_vacuum_mode == "none" and _pragma(path, "auto_vacuum") == 0
    assert status["auto_vacuum_mode"] == "none" and status["reclamation_supported"] is False
    assert status["reclamation_pending"] is False
    assert stats["auto_vacuum_mode"] == "none"
    assert reclaim["status"] == "unsupported" and reclaim["pending_reason"] == "auto_vacuum=none"
    assert reclaim["calls"] == 0 and reclaim["reclaimed_bytes_last_pass"] == 0
    assert not any(FULL_VACUUM.match(s) for s in sql_trace)
    assert not any("auto_vacuum=" in s.replace(" ", "") for s in sql_trace)
    assert not any("incremental_vacuum" in s for s in sql_trace)
    assert not any(LIVE_SCAN.search(s) for s in sql_trace)
    assert not (tmp_path / "backups").exists()


def test_ct3_existing_none_database_stays_usable_and_keeps_data(tmp_path):
    path = tmp_path / "shield.db"
    make_none_database(path)
    store = Store(path, allow_migration=True)
    with store.conn:
        store.conn.execute("INSERT INTO events (ts, source, kind, data) VALUES (1, 's', 'k', '{}')")
    store.close()
    store = Store(path)                                     # non-agent reopen
    count = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    store.close()
    assert count == 1 and _pragma(path, "auto_vacuum") == 0


def test_ct3_startup_health_reports_none_truthfully(tmp_path):
    from shield.agent import __main__ as agent

    path = tmp_path / "shield.db"
    make_none_database(path)
    store = Store(path, allow_migration=True)
    agent.publish_storage_reclamation(store)
    row = {h["metric"]: h for h in store.system_health()}["storage_reclamation"]
    store.close()
    detail = json.loads(row["detail"])
    assert row["state"] == "degraded"                       # never "healthy" on a NONE file
    assert detail["auto_vacuum_mode"] == "none" and detail["status"] == "not_run"
    assert list(detail)[:7] == list(agent.STORAGE_RECLAMATION_FIELDS)


def test_startup_health_on_a_fresh_database_is_healthy(tmp_path):
    from shield.agent import __main__ as agent

    store = Store(tmp_path / "shield.db", allow_migration=True)
    agent.publish_storage_reclamation(store)
    row = {h["metric"]: h for h in store.system_health()}["storage_reclamation"]
    store.close()
    detail = json.loads(row["detail"])
    assert row["state"] == "healthy" and row["unit"] == "bytes_pending" and row["value"] == 0
    assert detail["auto_vacuum_mode"] == "incremental" and detail["reclamation_pending"] is False
    assert detail["file_bytes"] > 0 and detail["wal_bytes"] is not None
    assert detail["reclaimed_bytes_last_pass"] is None      # nothing ran at start-up


def test_startup_publishes_reclamation_health_once_and_reclaims_nothing():
    import inspect

    from shield.agent import __main__ as agent

    source = inspect.getsource(agent.main_async)
    assert source.count("publish_storage_reclamation(store)") == 1
    assert "reclaim_free_pages" not in source


# ---------------------------------------------------------------- corruption recovery (unchanged path)


def test_recovered_database_is_not_treated_as_a_new_file(tmp_path):
    """Corruption recovery (quarantine is Task 082-C, unchanged here) rebuilds the RESCUED
    rows at the original path. That file is not brand-new, so it is not refused by the
    new-file verification; its real auto_vacuum mode is reported, nothing is converted."""
    from shield.common.models import Event
    from tests.test_health_recovery import _corrupt_region

    path = tmp_path / "shield.db"
    store = Store(path)
    for i in range(5000):
        store.insert_event(Event(1000.0 + i, "journal", "test", {"i": i}))
    store.close()
    _corrupt_region(path, patches=6, start=0.75, stop=1.0)
    recovered = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    status = recovered.storage_reclamation_status()
    rows = recovered.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    recovered.close()
    assert recovered.recovery and rows > 0
    assert recovered.auto_vacuum_mode == AUTO_VACUUM_NAME[_pragma(path, "auto_vacuum")]
    assert status["auto_vacuum_mode"] == recovered.auto_vacuum_mode
    assert status["reclamation_supported"] is (recovered.auto_vacuum_mode == "incremental")
    assert any(".corrupt." in n for n in _listing(tmp_path))      # the original is preserved


AUTO_VACUUM_NAME = {0: "none", 1: "full", 2: "incremental"}
