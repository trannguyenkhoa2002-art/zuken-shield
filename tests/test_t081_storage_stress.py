"""Task 081 — bounded stress measurements (opt-in: SHIELD_T081_STRESS=1).

Disposable synthetic databases under `tmp_path`; every scenario is time-bounded and
size-bounded (≈ 0.6 GB peak). Results are appended as JSON lines to
$SHIELD_T081_STRESS_OUT (allocated bytes, WAL sizes, checkpoint progress, timings).
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from shield.agent.store import Store
from shield.common.models import Alert

pytestmark = pytest.mark.skipif(os.environ.get("SHIELD_T081_STRESS") != "1",
                                reason="opt-in stress measurements (SHIELD_T081_STRESS=1)")


def _record(name: str, data: dict) -> None:
    out = os.environ.get("SHIELD_T081_STRESS_OUT")
    if out:
        with open(out, "a") as fh:
            fh.write(json.dumps({"scenario": name, **data}, default=str) + "\n")


def _allocated(path: Path) -> int:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += os.stat(str(path) + suffix).st_blocks * 512
        except FileNotFoundError:
            pass
    return total


def _bulk_events(db: Path, n: int, pad: int = 300) -> None:
    conn = sqlite3.connect(db)
    base = time.time() - 7 * 86400
    rows = ((f"ev-{i}", base + i * 0.5, "endpoint", "process_started", json.dumps({"pad": "x" * pad, "i": i}))
            for i in range(n))
    conn.executemany("INSERT INTO events(event_id, ts, source, kind, data) VALUES (?,?,?,?,?)", rows)
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()


def test_large_population_size_cap_converges_in_bounded_passes(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    for i in range(50):
        s.insert_alert(Alert(time.time(), f"STRESS_RULE_{i}", "critical", "t", "d", f"h{i}"))
        s.add_forensic_record("stress", {"i": i})
    s.close()
    _bulk_events(db, 600_000)
    s = Store(db, allow_migration=True)
    start_pages = s.database_page_bytes()
    cap = start_pages // 2
    protected_before = {t: s.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                        for t in ("alerts", "forensic_ledger")}
    passes, deadline = [], time.monotonic() + 240
    while time.monotonic() < deadline:
        s.conn.drain_lock_stats()
        started = time.monotonic()
        r = s.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=cap)
        passes.append({"took_s": round(time.monotonic() - started, 3), "trimmed": r["events_trimmed_for_size"],
                       "page_mib": round(s.database_page_bytes() / 2**20, 2),
                       "wal_mib": round(os.path.getsize(str(db) + "-wal") / 2**20, 2),
                       "max_lock_hold_s": round(s.conn.drain_lock_stats()["max_hold_s"], 3),
                       "stalled": r["size_cap_stalled"], "more_work": r["more_work"]})
        if not r["more_work"]:
            break
    protected_after = {t: s.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in protected_before}
    final_pages = s.database_page_bytes()
    events_left = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    alloc = _allocated(db)
    s.close()
    _record("large_population_size_cap", {
        "events_initial": 600_000, "events_left": events_left, "start_page_mib": round(start_pages / 2**20, 1),
        "cap_mib": round(cap / 2**20, 1), "final_page_mib": round(final_pages / 2**20, 1),
        "allocated_mib_end": round(alloc / 2**20, 1), "passes": len(passes), "pass_detail": passes,
        "protected_before": protected_before, "protected_after": protected_after})
    assert final_pages <= cap
    assert protected_after == protected_before
    assert all(p["trimmed"] <= 50_000 for p in passes)
    assert not any(p["stalled"] for p in passes)


def test_guardian_cycles_with_writer_and_maintenance(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    _bulk_events(db, 150_000)
    s = Store(db, allow_migration=True)
    stop = threading.Event()
    stats = {"guardian_runs": 0, "max_guardian_s": 0.0}

    def guardian_loop():
        while not stop.is_set():
            t = time.monotonic()
            guardian.check_database(db)
            guardian.authorized_shutdown(db)
            stats["max_guardian_s"] = max(stats["max_guardian_s"], time.monotonic() - t)
            stats["guardian_runs"] += 1
            time.sleep(0.01)

    thread = threading.Thread(target=guardian_loop, daemon=True)
    thread.start()
    wal_series, checkpoints, deadline = [], [], time.monotonic() + 60
    writes = 0
    try:
        while time.monotonic() < deadline:
            for _ in range(200):
                s.add_audit_log("stress", {"pad": "y" * 500}, "OK")
                writes += 1
            r = s.checkpoint_wal("TRUNCATE")
            checkpoints.append(r)
            wal_series.append(os.path.getsize(str(db) + "-wal"))
    finally:
        stop.set()
        thread.join(30)
        s.close()
    busy = sum(1 for c in checkpoints if c.get("busy"))
    _record("guardian_cycles_writer", {
        "seconds": 60, "writes": writes, "guardian_runs": stats["guardian_runs"],
        "max_guardian_run_s": round(stats["max_guardian_s"], 4), "checkpoints": len(checkpoints),
        "checkpoints_busy": busy, "wal_max_mib": round(max(wal_series) / 2**20, 2),
        "wal_last_mib": round(wal_series[-1] / 2**20, 2)})
    assert busy <= 0.25 * len(checkpoints)
    assert max(wal_series) < 64 * 2**20
    assert stats["max_guardian_s"] < 1.5


def test_concurrent_short_readers_do_not_starve_checkpoints(tmp_path):
    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    _bulk_events(db, 100_000)
    s = Store(db, allow_migration=True)
    stop = threading.Event()

    def reader():
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=0.2)
        while not stop.is_set():
            conn.execute("SELECT ts, kind FROM events ORDER BY id DESC LIMIT 50").fetchall()
            time.sleep(0.005)
        conn.close()

    readers = [threading.Thread(target=reader, daemon=True) for _ in range(4)]
    for t in readers:
        t.start()
    wal_series, results, deadline = [], [], time.monotonic() + 45
    try:
        while time.monotonic() < deadline:
            for _ in range(100):
                s.set_baseline(f"k{time.monotonic_ns()}", "v" * 400)
            results.append(s.checkpoint_wal("PASSIVE"))
            wal_series.append(os.path.getsize(str(db) + "-wal"))
    finally:
        stop.set()
        for t in readers:
            t.join(10)
        final = s.checkpoint_wal("TRUNCATE")
        s.close()
    _record("concurrent_short_readers", {
        "readers": 4, "seconds": 45, "checkpoints": len(results),
        "progress_ratio_min": min((r["checkpointed_frames"] / r["log_frames"]) if r.get("log_frames") else 1.0
                                  for r in results),
        "wal_max_mib": round(max(wal_series) / 2**20, 2), "final_truncate": final})
    assert final["busy"] == 0
    assert max(wal_series) < 64 * 2**20
