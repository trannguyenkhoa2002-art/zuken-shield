"""Task 082-C-R1: P-11 - the SCHEDULED daily backup runs only when the system is idle.

The activity signal is the agent's ingestion count (`LiveStats`). Low WAL is never taken as
evidence of inactivity; unknown idle state postpones; manual backups are exempt from the idle
rule but not from any safety bound.

Task 082-C-R2: idleness needs a complete 60-second observation, so the "idle" statistics here
have observed 61 quiet seconds (`quiet_live`) and a steady rate is spread over 60 seconds
(`steady_live`); a fresh tracker - which R1 treated as idle - is now UNKNOWN.
"""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

from shield.agent.livestats import LiveStats
from shield.agent.store import Store
from tests.test_t082c_quarantine_recovery import quiet_live, run_one_maintenance_pass


def busy_live(rate_per_s: int = 50) -> LiveStats:
    live = LiveStats()
    for _ in range(rate_per_s * 60):
        live.record(SimpleNamespace(source="journal", kind="process_exec", ts=time.time(), data={}))
    return live


def steady_live(rate_per_s: int, seconds: int = 60) -> LiveStats:
    """`rate_per_s` events in every one of the last `seconds` seconds (injected clock)."""
    clock = {"t": float(int(time.time()) - seconds) + 0.1}       # whole seconds, so exactly
    live = LiveStats(clock=lambda: clock["t"])                    # `seconds` buckets are filled
    for _ in range(seconds):
        clock["t"] += 1.0
        for _ in range(rate_per_s):
            live.record(SimpleNamespace(source="journal", kind="process_exec", ts=clock["t"], data={}))
    clock["t"] += 0.2
    return live


def health(store: Store) -> dict:
    return {h["metric"]: h for h in store.system_health()}


def counting(store: Store, monkeypatch) -> dict:
    calls = {"n": 0}
    real = store.create_backup

    def create(*a, **k):
        calls["n"] += 1
        return real(*a, **k)

    monkeypatch.setattr(store, "create_backup", create)
    return calls


def test_due_low_wal_and_idle_runs(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = counting(store, monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch, live=quiet_live())
    h = health(store)
    store.close()
    assert calls["n"] == 1 and h["last_backup"]["state"] == "healthy"


def test_due_low_wal_and_active_ingestion_postpones(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = counting(store, monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch, live=steady_live(50))
    h = health(store)
    attempt = store.get_baseline("database_last_backup_attempt")
    store.close()
    assert calls["n"] == 0
    assert "postponed: active ingestion: 50.00 events/s" in h["last_backup"]["detail"]
    assert not attempt                                          # postponement is not an attempt


def test_wal_warning_postpones_even_when_idle(tmp_path, monkeypatch):
    from shield.agent import storage_health as sh

    store = Store(tmp_path / "shield.db", allow_migration=True)
    monitor = sh.StorageMonitor(sh.StorageThresholds())
    monitor.observe(sh.StorageSample(time.time(), 600 * 2**20, 10**12, 2 * 10**12))
    calls = counting(store, monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch, monitor, live=quiet_live())
    h = health(store)
    store.close()
    assert calls["n"] == 0 and "postponed: WAL level warning" in h["last_backup"]["detail"]


def test_unknown_idle_state_postpones(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = counting(store, monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch, live=None)
    h = health(store)
    store.close()
    assert calls["n"] == 0 and "idle state unknown" in h["last_backup"]["detail"]


def test_low_wal_is_not_taken_as_idleness():
    from shield.agent import __main__ as agent

    idle, detail = agent.backup_idle_state(busy_live(20))
    assert idle is False and "active ingestion" in detail
    assert agent.backup_idle_state(None)[0] is None


def test_threshold_is_configurable_and_reported(monkeypatch):
    from shield.agent import __main__ as agent

    monkeypatch.setenv("SHIELD_BACKUP_IDLE_MAX_EVENTS_PER_S", "100")
    idle, detail = agent.backup_idle_state(steady_live(50))
    assert idle is True and "<= 100" in detail


def test_postponed_backup_is_retried_at_the_next_eligible_pass(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = counting(store, monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch, live=steady_live(50))
    run_one_maintenance_pass(store, tmp_path, monkeypatch, live=quiet_live())
    h = health(store)
    store.close()
    assert calls["n"] == 1 and h["last_backup"]["state"] == "healthy"


def test_manual_backup_is_exempt_from_the_idle_rule_but_bounded(tmp_path):
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    store = Store(tmp_path / "shield.db", allow_migration=True)
    sent = []

    class Ipc:
        async def send_to(self, client, kind, payload):
            sent.append(payload)

        async def broadcast(self, *a):
            pass

    msg = {"cmd": "backup_now", "request_id": "r", "_peer": {"client_id": "c", "uid": 0, "pid": 1}}
    asyncio.run(agent.handle_command(msg, store, None, None, Bus(), Ipc(), None, None, None, {}, None, None,
                                     None, {}, live=busy_live(50)))
    worker = store.last_backup_report.get("worker") or {}
    store.close()
    assert sent[-1]["ok"] is True
    assert worker.get("reaped") is True                       # same supervised, bounded worker


def test_no_duplicate_backup_while_one_is_active(tmp_path):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    acquired = store._backup_lock.acquire(blocking=False)
    try:
        outcome = store.create_backup("daily")
    finally:
        store._backup_lock.release()
    store.close()
    assert acquired and outcome["status"] == "skipped_busy"
