"""Task 082-B: bounded incremental reclamation, checkpoint shrink and truthful reporting.

C-T4 bounded passes shrink the file only after a checkpoint, within the lock-hold target;
C-T5 a pinned reader / busy writer / busy lock makes reclamation pending, never a wait loop;
C-T6 a WAL at or above the warning level (or unmeasurable) skips reclamation;
C-T7 logical size-cap compliance and a larger physical file are reported independently;
C-T8 no full VACUUM and no live integrity scan anywhere on the reclamation path;
plus multiple passes, convergence, concurrent writers, injected BUSY / IO / FULL /
CORRUPT errors, caller-owned transactions and incident-evidence preservation.

All databases are bounded disposable files under `tmp_path` (at most ~50 MB).
"""
from __future__ import annotations

import asyncio
import functools
import inspect
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from shield.agent import store as store_mod
from shield.agent.store import Store
from shield.common.models import Event
from tests.test_t082b_fresh_init import FULL_VACUUM, LIVE_SCAN, make_none_database

DAY = 86400.0
PAD = "x" * 2000
LOCK_HOLD_TARGET_S = 0.05


@pytest.fixture
def sql_trace(monkeypatch):
    statements: list[str] = []
    real_connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(store_mod.sqlite3, "connect", traced)
    return statements


def fill(store: Store, n: int, *, age_days: float = 400, start: int = 0) -> None:
    ts0 = time.time() - age_days * DAY
    for base in range(start, start + n, 2000):
        rows = [(ts0 + i, "qa", "synthetic", json.dumps({"i": i, "pad": PAD}), f"ev-{i}")
                for i in range(base, min(base + 2000, start + n))]
        with store.conn:
            store.conn.executemany(
                "INSERT INTO events (ts, source, kind, data, event_id) VALUES (?, ?, ?, ?, ?)", rows)
    store.checkpoint_wal("TRUNCATE")


def delete_where(store: Store, where: str) -> None:
    while True:
        with store.conn:
            n = store.conn.execute(
                f"DELETE FROM events WHERE id IN (SELECT id FROM events WHERE {where} LIMIT 2000)").rowcount
        if not n:
            return


def fragmented(store: Store, n: int = 12_000) -> None:
    """~50 MB of events, then every other block of 200 rows deleted: the live pages
    are interleaved with free ones, so `incremental_vacuum` must RELOCATE pages."""
    fill(store, n)
    delete_where(store, "(id / 200) % 2 = 0")


def incremental_store(tmp_path: Path) -> Store:
    store = Store(tmp_path / "shield.db", allow_migration=True)
    # The file itself, not the Store's own report: the 082-A defect shows here as 0.
    assert store.conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    return store


def file_bytes(store: Store) -> int:
    return store.path.stat().st_size


# ---------------------------------------------------------------- C-T4


def test_ct4_bounded_pass_returns_space_after_the_checkpoint(tmp_path):
    store = incremental_store(tmp_path)
    fragmented(store)
    store.checkpoint_wal("TRUNCATE")
    before = store.storage_reclamation_status()
    rows = store.conn.execute("SELECT COUNT(*), SUM(LENGTH(data)) FROM events").fetchone()
    assert before["freelist_count"] > 5_000 and before["reclamation_pending"]
    result = store.reclaim_free_pages()
    after = store.storage_reclamation_status()
    rows_after = store.conn.execute("SELECT COUNT(*), SUM(LENGTH(data)) FROM events").fetchone()
    store.close()
    assert result["status"] == "complete" and result["pending_reason"] is None
    assert 1 <= result["calls"] <= store_mod.RECLAIM_MAX_CALLS
    assert result["pages_per_call"] == store_mod.RECLAIM_PAGES_PER_CALL <= store_mod.INCREMENTAL_VACUUM_PAGES
    assert result["freelist_pages_released"] <= result["calls"] * result["pages_per_call"]
    assert after["freelist_count"] == 0 and after["shrink_pending_bytes"] == 0
    # Physical reclamation = the measured stat() decrease, nothing else.
    assert result["reclaimed_bytes_last_pass"] == before["file_bytes"] - after["file_bytes"] > 20_000_000
    assert after["file_bytes"] == after["page_count"] * after["page_size"]
    # No row was touched. Live pages may fall slightly: an incremental-vacuum file keeps
    # pointer-map pages, and the ones beyond the new end of file go with the shrink.
    assert rows_after == rows
    assert 0 <= before["live_data_bytes"] - result["live_data_bytes"] <= 64 * after["page_size"]
    assert result["checkpoint"]["busy"] == 0 and result["checkpoint"]["mode"] == "TRUNCATE"
    assert result["lock_hold_max_s"] <= LOCK_HOLD_TARGET_S, result


def test_ct4_shrink_is_invisible_until_the_checkpoint(tmp_path):
    store = incremental_store(tmp_path)
    fragmented(store, 6_000)
    store.checkpoint_wal("TRUNCATE")
    size = file_bytes(store)
    # wal_autocheckpoint would otherwise copy the shrink back during the calls.
    store.conn.execute("PRAGMA wal_autocheckpoint=0")
    no_ck = store.reclaim_free_pages(checkpoint=False)
    mid = store.storage_reclamation_status()
    ck = store.reclaim_free_pages()
    store.close()
    assert no_ck["status"] == "pending" and no_ck["pending_reason"] == "checkpoint_not_attempted"
    assert no_ck["reclaimed_bytes_last_pass"] == 0 and mid["file_bytes"] == size
    assert mid["freelist_count"] == 0 and mid["shrink_pending_bytes"] > 0 and mid["reclamation_pending"]
    assert ck["calls"] == 0 and ck["status"] == "complete"
    assert ck["reclaimed_bytes_last_pass"] == mid["shrink_pending_bytes"] > 0


def test_ct4_maintain_reclaims_after_retention(tmp_path):
    store = incremental_store(tmp_path)
    fill(store, 6_000, age_days=400)              # all beyond 30-day retention
    fill(store, 200, age_days=1, start=10_000)    # recent: kept
    size = file_bytes(store)
    result = store.maintain(event_days=30, alert_days=90, snapshot_days=30)
    reclamation = result["storage_reclamation"]
    kept = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    store.close()
    assert result["events_deleted"] == 6_000 and kept == 200
    assert reclamation["status"] == "complete"
    assert reclamation["reclaimed_bytes_last_pass"] == size - reclamation["file_bytes"] > 20_000_000
    assert reclamation["lock_hold_max_s"] <= LOCK_HOLD_TARGET_S
    assert result["more_work"] is False


def test_lock_hold_per_call_measured_by_the_connection_lock(tmp_path):
    """Independent of the result's own timing: the TrackedRLock's max hold during a pass."""
    store = incremental_store(tmp_path)
    fragmented(store)
    store.conn.drain_lock_stats()
    result = store.reclaim_free_pages()
    stats = store.conn.drain_lock_stats()
    store.close()
    assert result["calls"] >= 2
    assert stats["max_hold_s"] <= LOCK_HOLD_TARGET_S, stats


def test_pages_per_call_is_capped_at_the_approved_ceiling(tmp_path, sql_trace):
    store = incremental_store(tmp_path)
    fill(store, 3_000)
    delete_where(store, "1 = 1")
    sql_trace.clear()
    result = store.reclaim_free_pages(pages_per_call=100_000)
    store.close()
    vacuums = [s for s in sql_trace if "incremental_vacuum" in s]
    assert result["pages_per_call"] == store_mod.INCREMENTAL_VACUUM_PAGES == 2048
    assert vacuums and set(vacuums) == {"PRAGMA incremental_vacuum(2048)"}


def test_a_call_over_the_hold_target_halves_the_remaining_calls(tmp_path, monkeypatch, sql_trace):
    """Slow storage: each call is made to exceed the 50 ms target. The pass does not
    keep issuing full-size calls; it halves down to the floor and reports every one."""
    store = incremental_store(tmp_path)
    fill(store, 3_000)
    delete_where(store, "1 = 1")
    real = store_mod._ThreadSafeConnection.execute

    def slow(self, sql, params=()):
        result = real(self, sql, params)
        if sql.startswith("PRAGMA incremental_vacuum"):
            time.sleep(store_mod.RECLAIM_LOCK_HOLD_TARGET_S + 0.01)
        return result

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", slow)
    sql_trace.clear()
    result = store.reclaim_free_pages(max_calls=6)
    monkeypatch.undo()
    store.close()
    sizes = [int(re.findall(r"\d+", s)[0]) for s in sql_trace if "incremental_vacuum" in s]
    assert sizes == [256, 128, 64, 32, 32, 32]
    assert result["calls_over_hold_target"] == 6 and result["pages_per_call_final"] == 32
    assert result["lock_hold_max_s"] > store_mod.RECLAIM_LOCK_HOLD_TARGET_S      # reported, not hidden


def test_multiple_passes_respect_the_call_budget(tmp_path):
    store = incremental_store(tmp_path)
    fill(store, 3_000)
    delete_where(store, "1 = 1")
    store.checkpoint_wal("TRUNCATE")
    free = store.storage_reclamation_status()["freelist_count"]
    sizes, passes = [file_bytes(store)], []
    for _ in range(50):
        result = store.reclaim_free_pages(max_calls=2, pages_per_call=128)
        passes.append(result)
        sizes.append(result["file_bytes"])
        assert result["calls"] <= 2
        assert result["freelist_pages_released"] <= 2 * 128
        if result["status"] == "complete":
            break
    store.close()
    assert all(p["pending_reason"] == "call_budget_exhausted" for p in passes[:-1])
    assert passes[-1]["status"] == "complete"
    assert len(passes) >= free // 256
    assert sizes == sorted(sizes, reverse=True) and sizes[-1] < sizes[0]
    assert sum(p["reclaimed_bytes_last_pass"] for p in passes) == sizes[0] - sizes[-1]


def test_maintain_comes_back_only_for_an_exhausted_budget(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 2_000)
    monkeypatch.setattr(store, "reclaim_free_pages",
                        functools.partial(store.reclaim_free_pages, max_calls=1, pages_per_call=64))
    first = store.maintain()
    rounds = 0
    while store.storage_reclamation_status()["freelist_count"] and rounds < 200:
        last = store.maintain()
        rounds += 1
    store.close()
    assert first["storage_reclamation"]["pending_reason"] == "call_budget_exhausted"
    assert first["more_work"] is True
    assert last["storage_reclamation"]["status"] == "complete" and last["more_work"] is False


def test_empty_freelist_runs_no_vacuum_and_no_checkpoint(tmp_path, sql_trace, monkeypatch):
    store = incremental_store(tmp_path)
    calls = []
    monkeypatch.setattr(store, "checkpoint_wal", lambda mode="PASSIVE": calls.append(mode) or {})
    sql_trace.clear()
    result = store.reclaim_free_pages()
    store.close()
    assert result["status"] == "complete" and result["calls"] == 0 and result["checkpoint"] is None
    assert result["reclaimed_bytes_last_pass"] == 0 and calls == []
    assert not any("incremental_vacuum" in s for s in sql_trace)


def test_repeated_calls_after_convergence_do_nothing(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")
    assert store.reclaim_free_pages()["status"] == "complete"
    calls = []
    real = store.checkpoint_wal
    monkeypatch.setattr(store, "checkpoint_wal", lambda mode="PASSIVE": calls.append(mode) or real(mode))
    again = [store.reclaim_free_pages() for _ in range(3)]
    store.close()
    assert [(r["status"], r["calls"], r["reclaimed_bytes_last_pass"]) for r in again] == [("complete", 0, 0)] * 3
    assert calls == []


# ---------------------------------------------------------------- C-T5


def test_ct5_pinned_reader_leaves_reclamation_pending_without_waiting(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fragmented(store, 6_000)
    store.checkpoint_wal("TRUNCATE")
    size = file_bytes(store)
    reader = sqlite3.connect(store.path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM events").fetchone()         # snapshot held
    checkpoints = []
    real = store.checkpoint_wal
    monkeypatch.setattr(store, "checkpoint_wal", lambda mode="PASSIVE": checkpoints.append(mode) or real(mode))
    started = time.monotonic()
    pinned = store.reclaim_free_pages()
    took = time.monotonic() - started
    status = store.storage_reclamation_status()
    reader.execute("COMMIT")
    reader.close()
    released = store.reclaim_free_pages()
    store.close()
    assert pinned["status"] == "pending" and pinned["pending_reason"] == "checkpoint_busy"
    assert checkpoints == ["TRUNCATE", "TRUNCATE"]                     # once per pass, no retry loop
    assert pinned["checkpoint"]["busy"] == 1
    assert pinned["reclaimed_bytes_last_pass"] == 0 and status["file_bytes"] == size
    assert status["reclamation_pending"] and status["shrink_pending_bytes"] > 0
    assert took < 2.0
    assert released["calls"] == 0 and released["status"] == "complete"
    assert released["reclaimed_bytes_last_pass"] > 0


def test_ct5_busy_writer_ends_the_pass_within_the_short_timeout(tmp_path):
    store = incremental_store(tmp_path)
    fill(store, 2_000)
    delete_where(store, "1 = 1")
    writer = sqlite3.connect(store.path, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    started = time.monotonic()
    result = store.reclaim_free_pages()
    took = time.monotonic() - started
    timeout = store.conn.execute("PRAGMA busy_timeout").fetchone()[0]
    writer.execute("ROLLBACK")
    writer.close()
    after = store.reclaim_free_pages()
    store.close()
    assert result["status"] == "pending" and result["pending_reason"] == "writer_busy"
    assert result["calls"] == 0 and "SQLITE_BUSY" in result["error"]
    assert result["lock_hold_max_s"] < 0.5 and took < 1.0
    assert timeout == 5000                                             # restored
    assert after["status"] == "complete"


def test_ct5_busy_connection_lock_yields(tmp_path, sql_trace, monkeypatch):
    """Another thread holds the shared connection lock longer than RECLAIM_LOCK_WAIT_S:
    the pass yields after ONE bounded wait instead of queueing behind it."""
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")
    held, release, done = threading.Event(), threading.Event(), {}
    real_acquire = store.conn.acquire_lock
    waits: list[float] = []

    def acquire(timeout_s):
        # Start holding only when the vacuum loop asks (the status reads before it
        # need the lock too); the holder keeps it for 2 s.
        if not held.is_set():
            threading.Thread(target=holder).start()
            held.wait(5)
        waits.append(timeout_s)
        return real_acquire(timeout_s)

    def holder():
        with store.conn.locked():
            held.set()
            release.wait(5)

    monkeypatch.setattr(store.conn, "acquire_lock", acquire)
    sql_trace.clear()

    def run():
        done["r"] = store.reclaim_free_pages()
        release.set()

    started = time.monotonic()
    runner = threading.Thread(target=run)
    runner.start()
    time.sleep(0.6)                       # past the bounded wait, then let the status read finish
    release.set()
    runner.join(10)
    took = time.monotonic() - started
    store.close()
    result = done["r"]
    assert waits == [store_mod.RECLAIM_LOCK_WAIT_S]
    assert result["status"] == "pending" and result["pending_reason"] == "connection_lock_busy"
    assert result["calls"] == 0 and took < 5
    assert not any("incremental_vacuum" in s for s in sql_trace)


# ---------------------------------------------------------------- C-T6


def test_ct6_wal_at_or_above_warning_skips_reclamation(tmp_path, sql_trace, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")                      # leaves WAL frames
    wal = store.storage_reclamation_status()["wal_bytes"]
    assert wal > 0
    calls = []
    monkeypatch.setattr(store, "checkpoint_wal", lambda mode="PASSIVE": calls.append(mode) or {})
    sql_trace.clear()
    at = store.reclaim_free_pages(wal_warning_bytes=wal)
    above = store.maintain(wal_warning_bytes=wal - 1)["storage_reclamation"]
    store.close()
    for result in (at, above):
        assert result["status"] == "skipped" and result["pending_reason"] == "wal_at_or_above_warning"
        assert result["calls"] == 0 and result["reclaimed_bytes_last_pass"] == 0
        assert result["reclamation_pending"] is True
    assert not any("incremental_vacuum" in s for s in sql_trace)
    assert "TRUNCATE" not in calls


def test_ct6_unmeasurable_wal_skips_reclamation(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 500)
    delete_where(store, "1 = 1")
    monkeypatch.setattr(store, "_wal_file_bytes", lambda: None)
    result = store.reclaim_free_pages()
    store.close()
    assert result["status"] == "skipped" and result["pending_reason"] == "wal_unknown"
    assert result["calls"] == 0 and result["wal_bytes"] is None


def test_ct6_wal_crossing_warning_mid_pass_stops_further_calls(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 3_000)
    delete_where(store, "1 = 1")
    store.checkpoint_wal("TRUNCATE")
    readings = iter([0, 0, 10**12])                   # status, gate, then above warning
    monkeypatch.setattr(store, "_wal_file_bytes", lambda: next(readings, None))
    result = store.reclaim_free_pages(pages_per_call=128, wal_warning_bytes=10**9)
    store.close()
    assert result["calls"] == 1 and result["pending_reason"] == "wal_at_or_above_warning"
    assert result["status"] == "pending"


def test_ct6_the_agent_passes_the_monitor_warning_threshold():
    from shield.agent import __main__ as agent

    source = inspect.getsource(agent.maintenance_loop)
    assert "wal_warning_bytes=(monitor.thresholds.wal_warning_mib * storage_health.MIB" in source


# ---------------------------------------------------------------- C-T7


def test_ct7_none_database_cap_met_while_file_stays_large(tmp_path):
    from shield.agent import __main__ as agent

    path = tmp_path / "shield.db"
    make_none_database(path)
    store = Store(path, allow_migration=True)
    fill(store, 3_000)
    delete_where(store, "1 = 1")
    store.checkpoint_wal("TRUNCATE")
    live = store.database_page_bytes()
    cap = live + 1_000_000
    result = store.maintain(database_max_bytes=cap)
    agent.publish_storage_reclamation(store, result["storage_reclamation"])
    row = {h["metric"]: h for h in store.system_health()}["storage_reclamation"]
    store.close()
    reclamation = result["storage_reclamation"]
    assert result["size_cap"] == {"cap_bytes": cap, "live_data_bytes": result["size_cap"]["live_data_bytes"],
                                  "met": True}
    assert result["size_cap_stalled"] is False and result["events_trimmed_for_size"] == 0
    assert reclamation["status"] == "unsupported" and reclamation["auto_vacuum_mode"] == "none"
    assert reclamation["file_bytes"] > cap > reclamation["live_data_bytes"]
    assert reclamation["reclaimed_bytes_last_pass"] == 0
    assert row["state"] == "degraded" and json.loads(row["detail"])["auto_vacuum_mode"] == "none"


def test_ct7_incremental_cap_met_reclamation_pending(tmp_path):
    from shield.agent import __main__ as agent

    store = incremental_store(tmp_path)
    fill(store, 3_000)
    delete_where(store, "1 = 1")
    store.checkpoint_wal("TRUNCATE")
    cap = store.database_page_bytes() + 1_000_000
    reader = sqlite3.connect(store.path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM events").fetchone()
    result = store.maintain(database_max_bytes=cap)
    agent.publish_storage_reclamation(store, result["storage_reclamation"])
    row = {h["metric"]: h for h in store.system_health()}["storage_reclamation"]
    reader.execute("COMMIT")
    reader.close()
    store.close()
    reclamation = result["storage_reclamation"]
    assert result["size_cap"]["met"] is True
    assert reclamation["status"] == "pending" and reclamation["pending_reason"] == "checkpoint_busy"
    assert reclamation["file_bytes"] > cap and reclamation["reclamation_pending"] is True
    assert row["state"] == "draining"
    assert row["value"] == json.loads(row["detail"])["freelist_bytes"] + reclamation["shrink_pending_bytes"]


def test_ct7_maintenance_loop_publishes_reclamation_health(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent
    from shield.agent import storage_health as sh
    from shield.agent.bus import Bus

    store = incremental_store(tmp_path)
    fill(store, 2_000)
    monkeypatch.setattr(store, "integrity_status", lambda **k: ("ok", "ok"))
    store.set_baseline("database_last_backup", str(time.time()))     # backup not due this pass
    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))

    async def stop(delay, result=None):
        raise asyncio.CancelledError

    monkeypatch.setattr(agent.asyncio, "sleep", stop)

    async def scenario():
        try:
            await agent.maintenance_loop(store, Bus(max_queue_size=8), sh.StorageMonitor(sh.StorageThresholds()))
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    health = {h["metric"]: h for h in store.system_health()}
    store.close()
    detail = json.loads(health["storage_reclamation"]["detail"])
    assert health["maintenance"]["state"] == "healthy"
    assert health["storage_reclamation"]["state"] == "healthy"
    assert detail["status"] == "complete" and detail["reclaimed_bytes_last_pass"] > 0
    assert set(agent.STORAGE_RECLAMATION_FIELDS) <= set(detail)


# ---------------------------------------------------------------- C-T8


def test_ct8_maintenance_never_runs_full_vacuum_or_live_scans(tmp_path, sql_trace):
    none_path = tmp_path / "none" / "shield.db"
    none_path.parent.mkdir()
    make_none_database(none_path)
    stores = [incremental_store(tmp_path), Store(none_path, allow_migration=True)]
    sql_trace.clear()
    for store in stores:
        fill(store, 2_000)
        store.maintain(database_max_bytes=1)              # retention + size cap + reclamation
        store._compact("TRUNCATE", vacuum=True)
        store._enforce_size_cap(1, batch=100)
        store.reclaim_free_pages()
        store.close()
    assert sql_trace, "trace captured nothing"
    assert not [s for s in sql_trace if FULL_VACUUM.match(s)]
    assert not [s for s in sql_trace if LIVE_SCAN.search(s)]
    vacuums = [s for s in sql_trace if "incremental_vacuum" in s]
    assert vacuums and all(re.fullmatch(r"PRAGMA incremental_vacuum\((\d+)\)", s) for s in vacuums)
    assert all(int(re.findall(r"\d+", s)[0]) <= store_mod.INCREMENTAL_VACUUM_PAGES for s in vacuums)


def test_ct8_source_of_the_reclamation_path_has_no_full_vacuum():
    for function in (Store.reclaim_free_pages, Store._compact, Store.maintain, Store._enforce_size_cap,
                     Store.storage_reclamation_status, Store._initialize_new_database):
        source = inspect.getsource(function)
        code = "\n".join(line for line in source.splitlines() if not line.strip().startswith("#"))
        assert not re.search(r"[\"']\s*VACUUM\b", code), function.__name__
        assert "integrity_check" not in code and "quick_check" not in code, function.__name__


# ---------------------------------------------------------------- concurrency


def test_concurrent_writer_and_watchdog_stay_responsive(tmp_path):
    store = incremental_store(tmp_path)
    fragmented(store)
    other = Store(store.path)                          # a second connection (UI / CLI writer)
    stop = threading.Event()
    waits: list[float] = []
    written = {"same": 0, "other": 0, "errors": []}

    def ping():                                        # the watchdog's "store alive" probe
        while not stop.is_set():
            t0 = time.monotonic()
            store.conn.execute("SELECT 1")
            waits.append(time.monotonic() - t0)
            time.sleep(0.002)

    def writer(target: Store, key: str):
        i = 0
        while not stop.is_set():
            try:
                with target.conn:
                    target.conn.execute(
                        "INSERT INTO events (ts, source, kind, data, event_id) VALUES (?, 'w', 'k', ?, ?)",
                        (time.time(), PAD, f"{key}-{i}"))
                written[key] += 1
                i += 1
            except sqlite3.OperationalError as exc:
                written["errors"].append(str(exc))
            time.sleep(0.001)

    threads = [threading.Thread(target=ping), threading.Thread(target=writer, args=(store, "same")),
               threading.Thread(target=writer, args=(other, "other"))]
    for t in threads:
        t.start()
    results = []
    try:
        for _ in range(20):
            results.append(store.reclaim_free_pages())
            if results[-1]["status"] == "complete":
                break
    finally:
        stop.set()
        for t in threads:
            t.join(10)
    rows = store.conn.execute("SELECT COUNT(*) FROM events WHERE source = 'w'").fetchone()[0]
    check = store.conn.execute("PRAGMA quick_check").fetchone()[0]    # test-side, disposable DB
    other.close()
    store.close()
    assert rows == written["same"] + written["other"] > 0
    assert check == "ok"
    assert max(r["lock_hold_max_s"] for r in results) <= LOCK_HOLD_TARGET_S
    assert max(waits) < 0.25, max(waits)
    assert sum(r["calls"] for r in results) >= 1
    assert all(r["status"] in ("complete", "pending") for r in results)


# ---------------------------------------------------------------- injected failures


def test_injected_checkpoint_busy_is_pending_and_not_retried(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")
    calls = []
    monkeypatch.setattr(store, "checkpoint_wal", lambda mode="PASSIVE": calls.append(mode) or
                        {"mode": mode, "busy": 1, "log_frames": 10, "checkpointed_frames": 3, "took_s": 0.25})
    result = store.reclaim_free_pages()
    store.close()
    assert calls == ["TRUNCATE"]
    assert result["status"] == "pending" and result["pending_reason"] == "checkpoint_busy"
    assert result["reclamation_pending"] is True


def test_injected_checkpoint_error_is_pending(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")
    monkeypatch.setattr(store, "checkpoint_wal", lambda mode="PASSIVE":
                        {"mode": mode, "error": "SQLITE_IOERR(10): disk I/O error [unavailable]",
                         "kind": "unavailable", "took_s": 0.0})
    result = store.reclaim_free_pages()
    store.close()
    assert result["status"] == "pending" and result["pending_reason"] == "checkpoint_error"


def _failing_vacuum(monkeypatch, exc: Exception):
    real = store_mod._ThreadSafeConnection.execute

    def execute(self, sql, params=()):
        if sql.startswith("PRAGMA incremental_vacuum"):
            raise exc
        return real(self, sql, params)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", execute)


@pytest.mark.parametrize("message,reason", [("disk I/O error", "error_unavailable"),
                                            ("database or disk is full", "error_full")])
def test_injected_io_and_full_errors_are_reported_not_raised(tmp_path, monkeypatch, message, reason):
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")
    _failing_vacuum(monkeypatch, sqlite3.OperationalError(message))
    result = store.reclaim_free_pages()
    monkeypatch.undo()
    timeout = store.conn.execute("PRAGMA busy_timeout").fetchone()[0]
    free = threading.Event()
    threading.Thread(target=lambda: store.conn.acquire_lock(1) and (free.set(), store.conn.release_lock())).start()
    assert free.wait(2), "connection lock leaked"
    marker = Store.corruption_suspected(store.path)
    store.close()
    assert result["status"] == "error" and result["pending_reason"] == reason
    assert message in result["error"] and result["calls"] == 0
    assert timeout == 5000 and not marker


def test_injected_corruption_raises_and_marks_for_deep_check(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 500)
    delete_where(store, "1 = 1")
    _failing_vacuum(monkeypatch, sqlite3.DatabaseError("database disk image is malformed"))
    with pytest.raises(sqlite3.DatabaseError, match="malformed"):
        store.reclaim_free_pages()
    monkeypatch.undo()
    marker = Store.corruption_suspected(store.path)
    store.close()
    assert marker
    assert store.path.exists()                         # nothing renamed or quarantined here


def test_a_failing_corruption_marker_never_masks_the_corruption(tmp_path, monkeypatch):
    store = incremental_store(tmp_path)
    fill(store, 500)
    delete_where(store, "1 = 1")
    _failing_vacuum(monkeypatch, sqlite3.DatabaseError("database disk image is malformed"))
    monkeypatch.setattr(store, "mark_corruption_suspected",
                        lambda reason: (_ for _ in ()).throw(PermissionError("marker refused")))
    with pytest.raises(sqlite3.DatabaseError, match="malformed"):
        store.reclaim_free_pages()
    monkeypatch.undo()
    store.close()


def test_caller_owned_transaction_is_never_joined_committed_or_rolled_back(tmp_path, sql_trace):
    store = incremental_store(tmp_path)
    fill(store, 1_000)
    delete_where(store, "1 = 1")
    with store.conn.locked():
        store.conn.execute("BEGIN")
        store.conn.execute("INSERT INTO baseline (key, value, set_ts) VALUES ('t082b-marker', '1', 0)")
        sql_trace.clear()
        result = store.reclaim_free_pages()
        still_open = store.conn.in_transaction
        during = list(sql_trace)
        store.conn.execute("ROLLBACK")
    marker = store.conn.execute("SELECT COUNT(*) FROM baseline WHERE key = 't082b-marker'").fetchone()[0]
    store.close()
    assert result["status"] == "skipped" and result["pending_reason"] == "caller_transaction_open"
    assert still_open and marker == 0
    assert during and not any("incremental_vacuum" in s or s.upper().startswith(("COMMIT", "ROLLBACK", "BEGIN"))
                              for s in during)


# ---------------------------------------------------------------- evidence preservation


def test_incident_referenced_evidence_survives_retention_and_reclamation(tmp_path):
    store = incremental_store(tmp_path)
    fill(store, 4_000, age_days=400)
    old = Event(time.time() - 400 * DAY, "qa", "process_exec", {"i": "kept"}, event_id="evidence-1")
    store.insert_event(old)
    store.conn.commit()
    incident = store.open_or_update_incident(
        correlation_id="t082b", subject="h", title="t082b", severity="warning",
        contributing=[], evidence_refs=["evidence-1"], asset_refs=[])["incident_id"]
    size = file_bytes(store)
    result = store.maintain()
    kept = store.conn.execute("SELECT COUNT(*) FROM events WHERE event_id = 'evidence-1'").fetchone()[0]
    refs = store.conn.execute(
        "SELECT COUNT(*) FROM incident_refs WHERE incident_id = ? AND ref_id = 'evidence-1'",
        (incident,)).fetchone()[0]
    store.close()
    assert result["events_deleted"] == 4_000 and result["events_retention_protected"] == 1
    assert kept == 1 and refs == 1
    assert result["storage_reclamation"]["status"] == "complete"
    assert result["storage_reclamation"]["reclaimed_bytes_last_pass"] == size - result["storage_reclamation"]["file_bytes"] > 0
