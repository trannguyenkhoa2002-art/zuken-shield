"""Task 081 — historical storage defect controls (test-first).

Every test here uses ONLY interfaces that exist both in the approved baseline
`7acf8cc` and in the Task 081 branch, so the same file runs unchanged against
both trees:

* against `7acf8cc` the defect controls FAIL (the historical defect reproduces);
* against the Task 081 branch they PASS.

Synthetic, disposable databases only (pytest `tmp_path`). No production path,
socket, service or network is touched.

Root causes (see SHIELD_TASK080_STORAGE_ROOT_CAUSE_ANALYSIS.md):
  C1  Guardian live full scan pins the WAL (S-01)
  C2  a locked healthy database is quarantined at agent start (S-02 / S-11)
  C3  genuine corruption must still be quarantined (control, passes on both)
  C4  the size cap deletes telemetry because of WAL bytes (S-03)
  C5  no convergence guard: deletion continues without measurable progress
  C6  TRUNCATE checkpoint waits on the shared application lock
  C7  checkpoint written through a planted symlink (S-20)
  C8  event consumer dies on SQLITE_FULL (crash loop under disk-full)
  C9  start-up / recovery alerts published before the consumer subscribed (S-18)
  C10 Guardian issues unbounded reads (quick_check / COUNT(*) / audit scan)
  C11 Store() open runs a full integrity scan
  C12 Guardian reports a busy database as corrupt
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import inspect
import os
import sqlite3
import textwrap
import threading
import time
from pathlib import Path

import pytest

from shield.agent import store as store_module
from shield.agent.bus import Bus
from shield.agent.store import Store
from shield.common.models import Event


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _exclusive_holder(path: Path) -> sqlite3.Connection:
    """Another process/connection holding the database exclusively (the 2026-10-06 condition)."""
    holder = sqlite3.connect(path, timeout=0.1)
    holder.execute("PRAGMA locking_mode=EXCLUSIVE")
    holder.execute("BEGIN EXCLUSIVE")
    holder.execute("CREATE TABLE IF NOT EXISTS _hold(x)")
    return holder


def _trace_connect(monkeypatch, module) -> list[str]:
    seen: list[str] = []
    real = sqlite3.connect

    def spy(*args, **kwargs):
        conn = real(*args, **kwargs)
        conn.set_trace_callback(seen.append)
        return conn

    monkeypatch.setattr(module.sqlite3, "connect", spy)
    return seen


def _seed_events(store: Store, n: int, pad: int = 300) -> None:
    base = time.time()
    for i in range(n):
        store.insert_event(Event(base + i * 1e-3, "test", "process_exec", {"pad": "x" * pad, "i": i}))
    store.conn.commit()


# --- C1: Guardian WAL pin ---------------------------------------------------------------------

def _wal_growth(db: Path, reader, seconds: float) -> dict:
    writer = sqlite3.connect(db)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("PRAGMA busy_timeout=200")
    writer.execute("CREATE TABLE IF NOT EXISTS w(x TEXT)")
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            reader(db)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    started, inserts, busy, attempts = time.time(), 0, 0, 0
    next_checkpoint = time.time() + 0.5
    while time.time() - started < seconds:
        writer.execute("INSERT INTO w VALUES (?)", ("w" * 2000,))
        writer.commit()
        inserts += 1
        if time.time() >= next_checkpoint:
            busy += writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
            attempts += 1
            next_checkpoint = time.time() + 0.5
    wal = os.path.getsize(str(db) + "-wal")
    stop.set()
    thread.join(60)
    writer.close()
    return {"busy": busy, "attempts": attempts, "wal_mib": wal / 2**20, "inserts": inserts}


def test_c1_guardian_does_not_pin_the_wal(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    filler = sqlite3.connect(db)
    filler.execute("CREATE TABLE IF NOT EXISTS filler(x BLOB)")
    blob = os.urandom(4096)
    for _ in range(64):                                   # ≈ 256 MiB: a measurable scan
        filler.executemany("INSERT INTO filler VALUES (?)", ((blob,) for _ in range(1024)))
        filler.commit()
    filler.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    filler.close()
    result = _wal_growth(db, lambda path: guardian.check_database(path), 8.0)
    assert result["attempts"] >= 8, result
    # A guardian that never holds a long read leaves TRUNCATE free almost always. The
    # loop runs the Guardian back-to-back (~1000 runs/s, production: once per 60 s), so a
    # rare microsecond overlap with a checkpoint is possible; the DEFECT is persistent
    # pinning (baseline: busy on every attempt). Bound: <= 25 % of attempts (first draft
    # "<= 1" was too strict for this worst-case loop; disclosed in the controls report).
    assert result["busy"] <= 0.25 * result["attempts"], f"guardian pinned the WAL: {result}"
    # Bound = 4x SQLite's default auto-checkpoint steady state (1000 pages x 4 KiB = 3.9 MiB)
    # plus in-flight frames of a ~50k insert/s writer. (First draft used 4.0 MiB - below
    # that steady state; corrected and disclosed in SHIELD_TASK081_HISTORICAL_DEFECT_CONTROLS.md.)
    assert result["wal_mib"] < 16.0, result


# --- C2/C3: busy is not corruption ---------------------------------------------------------------

def test_c2_locked_healthy_database_is_never_quarantined(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module.time, "sleep", lambda s: None)
    for name, value in (("STARTUP_BUSY_RETRIES", 2), ("STARTUP_BUSY_TIMEOUT_S", 0.2)):
        if hasattr(store_module, name):
            monkeypatch.setattr(store_module, name, value)
    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    before = _sha(db)
    holder = _exclusive_holder(db)
    opened = None
    try:
        try:
            opened = Store(db, recover_corrupt=True, allow_migration=True)   # exactly the agent's call
        except Exception:   # noqa: BLE001 - refusing to open is acceptable; quarantining is not
            opened = None
    finally:
        holder.rollback()
        holder.close()
    recovery = getattr(opened, "recovery", None) if opened is not None else None
    if opened is not None:
        opened.close()
    assert not list(tmp_path.glob("shield.db.corrupt*")), f"healthy locked DB quarantined: {recovery}"
    assert recovery is None
    assert _sha(db) == before


def test_c3_genuinely_corrupt_database_is_still_quarantined(tmp_path):
    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    with open(db, "r+b") as fh:
        fh.write(b"this is not an sqlite database!")          # SQLITE_NOTADB
    store = Store(db, recover_corrupt=True, allow_migration=True)
    try:
        assert store.recovery is not None
        assert store.recovery.get("reason")
    finally:
        store.close()
    assert list(tmp_path.glob("shield.db.corrupt.*"))


# --- C4/C5: size cap --------------------------------------------------------------------------------

def _data_page_bytes(store: Store) -> int:
    pc = store.conn.execute("PRAGMA page_count").fetchone()[0]
    fl = store.conn.execute("PRAGMA freelist_count").fetchone()[0]
    ps = store.conn.execute("PRAGMA page_size").fetchone()[0]
    return (pc - fl) * ps


def test_c4_size_cap_never_deletes_telemetry_because_of_wal(tmp_path):
    db = tmp_path / "shield.db"
    store = Store(db, allow_migration=True)
    _seed_events(store, 3000)
    data = _data_page_bytes(store)
    pin = sqlite3.connect(db)
    pin.execute("BEGIN")
    pin.execute("SELECT COUNT(*) FROM events").fetchone()
    try:
        for i in range(2000):
            store.set_baseline(f"k{i}", "v" * 500)
        wal = os.path.getsize(str(db) + "-wal")
        cap = data + 8 * 2**20                                 # data is UNDER the cap; only data+WAL is over
        assert wal > 8 * 2**20
        before = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        result = store.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=cap)
        after = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        pin.rollback()
        pin.close()
        store.close()
    assert result["events_trimmed_for_size"] == 0 and after == before


def test_c5_size_cap_stops_when_deletion_makes_no_progress(tmp_path, monkeypatch):
    db = tmp_path / "shield.db"
    store = Store(db, allow_migration=True)
    _seed_events(store, 3000)
    # Non-reclaimable storage: the enforcement metric never moves, whatever is deleted.
    for name in ("database_page_bytes", "database_used_bytes"):
        if hasattr(store, name):
            monkeypatch.setattr(store, name, lambda: 10**12)
    try:
        before = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        result = store.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=2**20)
        after = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        store.close()
    # At most one probe chunk may be spent discovering that deletion does not converge,
    # and the pass must stop, report it, and NOT ask the loop to come back for more.
    assert before - after <= store_module.SIZE_CAP_DELETE_CHUNK, (before, after)
    assert result.get("size_cap_stalled") is True, result
    assert result["more_work"] is False, result


# --- C6: checkpoint never waits under the shared application lock -------------------------------------

def test_c6_checkpoint_does_not_hold_the_shared_lock_while_a_reader_pins_the_wal(tmp_path):
    db = tmp_path / "shield.db"
    store = Store(db, allow_migration=True)
    store.set_baseline("x", "y")
    pin = sqlite3.connect(db)
    pin.execute("BEGIN")
    pin.execute("SELECT 1 FROM baseline").fetchall()
    try:
        for i in range(200):
            store.set_baseline(f"k{i}", "v" * 200)
        store.conn.drain_lock_stats()
        started = time.monotonic()
        store._compact("TRUNCATE", vacuum=False)
        took = time.monotonic() - started
        held = store.conn.drain_lock_stats()["max_hold_s"]
    finally:
        pin.rollback()
        pin.close()
        store.close()
    assert took < 1.5, f"checkpoint waited {took:.2f}s for the reader"
    assert held < 0.5, f"shared lock held {held:.2f}s during checkpoint"


# --- C7: checkpoint publication does not follow symlinks -----------------------------------------------

@pytest.mark.parametrize("plant", ["fixed-temp-name", "final-name"])
def test_c7_checkpoint_is_not_written_through_a_planted_symlink(tmp_path, plant):
    db = tmp_path / "state" / "shield.db"
    db.parent.mkdir()
    store = Store(db, allow_migration=True)
    store.add_forensic_record("test", {"x": 1})
    outside = tmp_path / "outside-victim.txt"
    outside.write_text("UNCHANGED")
    outside_mode = outside.stat().st_mode
    checkpoint = db.parent / "forensic-checkpoint.json"
    if plant == "fixed-temp-name":
        (db.parent / "forensic-checkpoint.json.tmp").symlink_to(outside)
    else:
        checkpoint.symlink_to(outside)
    try:
        store.create_forensic_checkpoint(checkpoint)
    except OSError:
        pass                                                 # refusing is acceptable; writing through is not
    finally:
        store.close()
    assert outside.read_text() == "UNCHANGED"
    assert outside.stat().st_mode == outside_mode, "permissions of the external file were changed"
    if checkpoint.exists() and not checkpoint.is_symlink():
        assert '"record_id"' in checkpoint.read_text()


# --- C8: event consumer survives SQLITE_FULL ----------------------------------------------------------

class _FullStore:
    """Fails like a full disk for the first `failures` writes, then recovers."""

    def __init__(self, failures: int):
        self.failures = failures
        self.persisted: list = []
        self.path = Path("/nonexistent/shield.db")

    def ingest_event(self, ev):
        if self.failures > 0:
            self.failures -= 1
            exc = sqlite3.OperationalError("database or disk is full")
            exc.sqlite_errorcode = 13
            raise exc
        self.persisted.append(ev)

    def ingest_events(self, events):                          # all or none, like the real one
        for ev in events:
            self.ingest_event(ev)

    def __getattr__(self, name):                              # any best-effort health write: ignore
        return lambda *a, **k: None


class _Ipc:
    async def broadcast(self, *a, **k):
        return 0


def test_c8_event_consumer_survives_disk_full(monkeypatch):
    from shield.agent import __main__ as agent

    monkeypatch.setattr(agent.asyncio, "sleep", _fast_sleep)

    async def scenario():
        event_bus: Bus = Bus(max_queue_size=64)
        alert_bus: Bus = Bus(max_queue_size=64)
        store = _FullStore(failures=3)
        task = asyncio.create_task(agent.run_event_consumer(event_bus, alert_bus, store, [], _Ipc()))
        await _real_sleep(0)
        for i in range(6):
            await event_bus.publish(Event(time.time(), "endpoint", "process_started", {"i": i}))
        for _ in range(200):
            await _real_sleep(0.005)
            if len(store.persisted) >= 3:
                break
        alive = not task.done()
        crashed = task.exception() if task.done() else None
        task.cancel()
        return alive, crashed, len(store.persisted)

    alive, crashed, persisted = asyncio.run(scenario())
    assert alive, f"event consumer died on SQLITE_FULL: {crashed!r}"
    assert persisted >= 3


_real_sleep = asyncio.sleep


async def _fast_sleep(delay, result=None):
    return await _real_sleep(0, result)


# --- C9: consumers subscribe before start-up alerts are published ---------------------------------------

def test_c9_alert_consumer_subscribes_before_startup_alerts_are_published():
    from shield.agent import __main__ as agent

    source = textwrap.dedent(inspect.getsource(agent.main_async))
    tree = ast.parse(source)
    subscribe_line = publish_line = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            target = ast.unparse(node.func)
            if target == "alert_bus.subscribe" and subscribe_line is None:
                subscribe_line = node.lineno
            if target in ("alert_bus.publish",) and "problem" in ast.unparse(node):
                publish_line = node.lineno if publish_line is None else min(publish_line, node.lineno)
    assert publish_line is not None, "start-up problem publication not found"
    assert subscribe_line is not None and subscribe_line < publish_line, (
        "the alert consumer subscribes inside its task, AFTER main_async publishes start-up alerts")


# --- C10/C11/C12: no unbounded live reads -----------------------------------------------------------------

_UNBOUNDED = ("quick_check", "integrity_check", "COUNT(*)")


def test_c10_guardian_issues_no_unbounded_live_reads(tmp_path, monkeypatch):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    seen = _trace_connect(monkeypatch, guardian)
    guardian.check_database(db)
    guardian.authorized_shutdown(db)
    offending = [s for s in seen if any(token in s for token in _UNBOUNDED)]
    offending += [s for s in seen if "FROM audit_log" in s and "id >" not in s and "id >=" not in s]
    assert not offending, offending


def test_c11_store_open_does_not_scan_the_database(tmp_path, monkeypatch):
    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    seen = _trace_connect(monkeypatch, store_module)
    Store(db, recover_corrupt=True, allow_migration=True).close()
    assert not [s for s in seen if "quick_check" in s or "integrity_check" in s], seen


def test_c12_guardian_reports_a_busy_database_as_busy_not_corrupt(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    holder = _exclusive_holder(db)
    try:
        findings, _state = guardian.check_database(db)
    finally:
        holder.rollback()
        holder.close()
    rules = {f["rule_id"] for f in findings}
    assert "GUARDIAN_DATABASE_CORRUPT" not in rules, findings
