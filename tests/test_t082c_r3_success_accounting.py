"""Task 082-C-R3 (Codex R2F F1): only a completed successful attempt is a success.

Invariant: only `published` (verified, durable and registered inside the deadline) advances
`database_last_backup` (the time the daily schedule is computed from) and
`database_last_verified_copy`, clears `backup_consecutive_failures` and runs the
post-publication count prune. `published_late_registration`, `published_unregistered` and
`indeterminate` keep the file and its record, record `database_last_backup_copy`
(telemetry only) and count as unsuccessful attempts, so the approved retry interval
(`BACKUP_RETRY_INTERVAL_S`) applies instead of the 24 h cadence, and the approved alert after
3 consecutive unsuccessful attempts is unchanged.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent import __main__ as agent
from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.bus import Bus
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_t082c_backup_copy import limits, make_store
from tests.test_t082c_quarantine_recovery import run_one_maintenance_pass

DEADLINE = 3.0
LATE = """
import time as _t
import shield.agent.backup as _b
_real = _b.record_verified_at
def _slow(*a, **k):
    _t.sleep(3.0)
    return _real(*a, **k)
_b.record_verified_at = _slow
"""
FAIL = """
import errno
import shield.agent.backup as _b
def _f(*a, **k):
    raise OSError(errno.EIO, "Input/output error")
_b.record_verified_at = _f
"""
STALL_DIR_FSYNC = """
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == "dir_fsync":
        _t.sleep(4.5)
_b._stage = _stage
"""
ABORT = """
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == "before_file_fsync":
        _t.sleep(4.5)
_b._stage = _stage
"""
KIND = {"late": (LATE, 3.0), "unregistered": (FAIL, 0.3), "indeterminate": (STALL_DIR_FSYNC, 0.3),
        "aborted": (ABORT, 0.3), "success": ("", 0.3)}


def run(store: Store, monkeypatch, kind: str, family: str = "daily") -> dict:
    preamble, grace = KIND[kind]
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", preamble)
    try:
        return store.create_backup(family, limits=limits(max_seconds=DEADLINE, grace_seconds=grace))
    finally:
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")


def bl(store: Store, key: str) -> str | None:
    return store.get_baseline(key)


def seeded(tmp_path: Path, streak: int = 2) -> tuple[Store, float]:
    store = make_store(tmp_path)
    earlier = time.time() - 2 * 86400
    store.set_baseline("database_last_backup", str(earlier))
    store.set_baseline("database_last_verified_copy", str(earlier))
    store.set_baseline("backup_consecutive_failures", str(streak))
    return store, earlier


def daily_is_due(store: Store, tmp_path: Path, monkeypatch, *, attempt_age_s: float) -> bool:
    """One real maintenance pass (idle, low WAL) after the last attempt aged `attempt_age_s`."""
    store.set_baseline("database_last_backup_attempt", str(time.time() - attempt_age_s))
    calls = {"n": 0}
    real = store.create_backup
    monkeypatch.setattr(store, "create_backup", lambda *a, **k: calls.__setitem__("n", calls["n"] + 1)
                        or {"family": "daily", "status": "skipped_busy", "report": {}})
    try:
        run_one_maintenance_pass(store, tmp_path, monkeypatch)
    finally:
        monkeypatch.setattr(store, "create_backup", real)
    return calls["n"] == 1


def health_state(store: Store, outcome: dict) -> str:
    asyncio.run(agent.publish_backup_outcome(store, Bus(max_queue_size=8), outcome))
    return {h["metric"]: h for h in store.system_health()}["last_backup"]["state"]


def entry(tmp_path: Path, outcome: dict) -> dict:
    path = tmp_path / "backups" / backup_mod.MANIFEST_NAME
    return json.loads(path.read_text())["entries"].get(Path(outcome["path"]).name) or {}


def test_a_fully_successful_backup_advances_success_and_clears_the_streak(tmp_path, monkeypatch):
    store, earlier = seeded(tmp_path)
    outcome = run(store, monkeypatch, "success")
    last = float(bl(store, "database_last_backup"))
    verified = float(bl(store, "database_last_verified_copy"))
    streak = bl(store, "backup_consecutive_failures")
    state = health_state(store, outcome)
    due_after_retry_interval = daily_is_due(store, tmp_path, monkeypatch,
                                            attempt_age_s=agent.BACKUP_RETRY_INTERVAL_S + 60)
    store.close()
    assert outcome["status"] == "published" and last > earlier and verified > earlier
    assert streak == "0"
    assert state == "healthy"
    assert not due_after_retry_interval                                 # normal 24 h cadence


@pytest.mark.parametrize("kind", ["late", "unregistered", "indeterminate"])
def test_an_incomplete_attempt_never_advances_success_or_clears_the_streak(tmp_path, monkeypatch, kind):
    store, earlier = seeded(tmp_path)
    outcome = run(store, monkeypatch, kind)
    after = {k: bl(store, k) for k in ("database_last_backup", "database_last_verified_copy",
                                         "backup_consecutive_failures", "database_last_backup_copy")}
    state = health_state(store, outcome)
    store.close()
    assert outcome["status"] == {"late": "published_late_registration", "unregistered": "published_unregistered",
                                 "indeterminate": "indeterminate"}[kind]
    assert float(after["database_last_backup"]) == pytest.approx(earlier, abs=1e-3)       # unchanged
    assert float(after["database_last_verified_copy"]) == pytest.approx(earlier, abs=1e-3)
    assert after["backup_consecutive_failures"] == "3"                # 2 -> 3, never reset
    assert float(after["database_last_backup_copy"]) > earlier         # the file is recorded apart
    assert state in ("degraded", "unknown") and Path(outcome["path"]).exists()


def test_late_registration_keeps_its_truthful_verified_identity(tmp_path, monkeypatch):
    """The FILE is verified (identity recorded); the ATTEMPT was late: separate facts."""
    store, earlier = seeded(tmp_path)
    outcome = run(store, monkeypatch, "late")
    verified_copy = float(bl(store, "database_last_verified_copy"))
    store.close()
    record = entry(tmp_path, outcome)
    assert record["state"] == "verified" and record["integrity"] == "ok"
    assert verified_copy == pytest.approx(earlier, abs=1e-3)           # no verified ATTEMPT recorded


def test_registration_failure_keeps_the_file_pending_protected_and_counted(tmp_path, monkeypatch):
    store, _ = seeded(tmp_path)
    outcome = run(store, monkeypatch, "unregistered")
    store.close()
    store = Store(tmp_path / "shield.db", allow_migration=True)        # restart
    for _ in range(2):
        time.sleep(1.05)
        run(store, monkeypatch, "success")
    pruned = store.prune_backups(1, budget_bytes=None)
    store.close()
    kept = Path(outcome["path"])
    assert entry(tmp_path, outcome)["state"] == "pending" and kept.exists()
    assert pruned["unresolved"][kept.name] == "pending" and pruned["managed_bytes"] >= kept.stat().st_size


def test_several_degraded_attempts_keep_retry_eligibility(tmp_path, monkeypatch):
    store, _ = seeded(tmp_path, streak=0)
    due = []
    for kind in ("late", "unregistered", "indeterminate"):
        run(store, monkeypatch, kind)
        due.append(daily_is_due(store, tmp_path, monkeypatch, attempt_age_s=agent.BACKUP_RETRY_INTERVAL_S + 60))
        time.sleep(1.05)
    streak = bl(store, "backup_consecutive_failures")
    store.close()
    assert due == [True, True, True]                                  # retry interval, not 24 h
    assert streak == "3"


def test_the_retry_interval_still_applies_before_it_has_elapsed(tmp_path, monkeypatch):
    store, _ = seeded(tmp_path)
    run(store, monkeypatch, "unregistered")
    too_soon = daily_is_due(store, tmp_path, monkeypatch, attempt_age_s=60)
    store.close()
    assert not too_soon                                               # no new cadence invented


def test_a_mixed_sequence_and_a_genuine_success_restores_health(tmp_path, monkeypatch):
    store, _ = seeded(tmp_path, streak=0)
    streaks, states = [], []
    for kind in ("aborted", "unregistered", "late", "success"):
        outcome = run(store, monkeypatch, kind)
        streaks.append(bl(store, "backup_consecutive_failures"))
        states.append(health_state(store, outcome))
        time.sleep(1.05)
    store.close()
    assert streaks == ["1", "2", "3", "0"]                             # degraded never resets
    assert states[:3] != ["healthy"] * 3 and "healthy" not in states[:3] and states[3] == "healthy"


def test_the_approved_three_attempt_alert_counts_degraded_attempts(tmp_path, monkeypatch):
    store, _ = seeded(tmp_path, streak=2)
    outcome = run(store, monkeypatch, "unregistered")
    bus = Bus(max_queue_size=8)
    queue = bus.subscribe()
    asyncio.run(agent.publish_backup_outcome(store, bus, outcome))
    store.close()
    assert outcome["consecutive_failures"] == agent.BACKUP_FAILURE_ALERT_AFTER == 3
    alert = queue.get_nowait()
    assert alert.rule_id == "SHIELD_STORAGE_BACKUP_FAILING"


def test_a_degraded_manual_backup_creates_no_daily_success(tmp_path, monkeypatch):
    store, earlier = seeded(tmp_path)
    outcome = run(store, monkeypatch, "unregistered", family="manual")
    last = float(bl(store, "database_last_backup"))
    due = daily_is_due(store, tmp_path, monkeypatch, attempt_age_s=agent.BACKUP_RETRY_INTERVAL_S + 60)
    store.close()
    assert outcome["status"] == "published_unregistered"
    assert last == pytest.approx(earlier, abs=1e-3) and due


@pytest.mark.parametrize("kind", ["late", "unregistered"])
def test_a_degraded_pre_migration_backup_never_authorises_the_migration(tmp_path, monkeypatch, kind):
    store = make_store(tmp_path, 1000)
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    preamble, grace = KIND[kind]
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", preamble)
    monkeypatch.setenv("SHIELD_BACKUP_MAX_SECONDS", str(DEADLINE))
    monkeypatch.setenv("SHIELD_BACKUP_GRACE_SECONDS", str(grace))
    with pytest.raises(DatabaseUnavailableError, match="schema was NOT changed"):
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True)
    conn = sqlite3.connect(tmp_path / "shield.db")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    assert version == store_mod.SCHEMA_VERSION - 1
