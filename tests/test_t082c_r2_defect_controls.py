"""Task 082-C-R2 defect controls for Codex R1-QA-01/02/03.

Only interfaces present before AND after R2 are used (`create_backup`, `Store(...)`,
`backup_idle_state`, `maintenance_loop`, `run_worker`, environment variables). Each stall
is injected into both designs at once - parent side (pre-R2 publishes in the parent) and
worker side (R2: the worker's `backup._stage` hook) - so on the pre-R2 candidate each test
fails on the defect itself and on R2 it passes.
"""
from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path
from types import SimpleNamespace

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.backup import BackupLimits
from shield.agent.livestats import LiveStats
from shield.agent.store import Store
from tests.test_t082c_backup_copy import make_store

STALL = 1.6
LIMITS = BackupLimits(max_seconds=1.0, grace_seconds=0.3, poll_seconds=0.01, reserve_check_seconds=0.05)


def fd_kind(fd: int) -> str:
    try:
        target = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return "?"
    return "file" if target.endswith(".partial") else "dir" if target.endswith("/backups") else "other"


def stall_publication(monkeypatch, stage: str) -> None:
    """stage: file_fsync | before_rename | dir_fsync - in the parent AND in the worker."""
    real_fsync, real_rename = os.fsync, backup_mod.rename_noreplace

    def fsync(fd):
        if (stage, fd_kind(fd)) in (("file_fsync", "file"), ("dir_fsync", "dir")):
            time.sleep(STALL)
        return real_fsync(fd)

    def rename(src_dfd, src, dst_dfd, dst):
        if stage == "before_rename" and src.endswith(".partial"):
            time.sleep(STALL)
        return real_rename(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(store_mod.os, "fsync", fsync)
    monkeypatch.setattr(backup_mod, "rename_noreplace", rename)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", f"""
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == {stage!r}:
        _t.sleep({STALL!r})
_b._stage = _stage
""")


def run_stalled(tmp_path: Path, monkeypatch, stage: str) -> tuple[dict, float]:
    store = make_store(tmp_path)
    stall_publication(monkeypatch, stage)
    started = time.monotonic()
    outcome = store.create_backup("manual", limits=LIMITS)
    took = time.monotonic() - started
    monkeypatch.undo()
    store.close()
    return outcome, took


def test_r2dc1_a_stalled_file_fsync_past_the_deadline_is_not_a_success(tmp_path, monkeypatch):
    """R1-QA-01. Pre-R2: the parent's file fsync ran after the last deadline check -> success."""
    outcome, took = run_stalled(tmp_path, monkeypatch, "file_fsync")
    assert outcome["status"] != "published", f"success reported after {took:.2f} s (deadline 1.0 s)"


def test_r2dc2_a_stalled_rename_past_the_deadline_is_not_a_success(tmp_path, monkeypatch):
    outcome, took = run_stalled(tmp_path, monkeypatch, "before_rename")
    assert outcome["status"] != "published", f"success reported after {took:.2f} s (deadline 1.0 s)"


def test_r2dc3_a_stalled_directory_fsync_past_the_deadline_is_not_a_success(tmp_path, monkeypatch):
    outcome, took = run_stalled(tmp_path, monkeypatch, "dir_fsync")
    assert outcome["status"] != "published", f"success reported after {took:.2f} s (deadline 1.0 s)"
    assert Path(outcome["path"]).exists() or outcome["status"].startswith("aborted_")


def test_r2dc4_a_start_up_burst_is_not_idle():
    """R1-QA-02. Pre-R2: 200 events at uptime 0 s -> 200/60 = 3.33 events/s -> idle."""
    from shield.agent import __main__ as agent

    live = LiveStats()
    for _ in range(200):
        live.record(SimpleNamespace(source="journal", kind="k", data={}))
    assert agent.backup_idle_state(live)[0] is not True
    assert agent.backup_idle_state(LiveStats())[0] is not True       # nothing observed yet either


def test_r2dc5_the_scheduled_backup_is_not_admitted_during_a_start_up_burst(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = {"n": 0}
    monkeypatch.setattr(store, "create_backup", lambda *a, **k: calls.__setitem__("n", calls["n"] + 1) or
                        {"family": "daily", "status": "published", "report": {}})
    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))
    live = LiveStats()
    for _ in range(200):
        live.record(SimpleNamespace(source="journal", kind="k", data={}))

    async def stop(delay, result=None):
        raise asyncio.CancelledError

    monkeypatch.setattr(agent.asyncio, "sleep", stop)

    async def scenario():
        try:
            await agent.maintenance_loop(store, Bus(max_queue_size=8), None, live)
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    store.close()
    assert calls["n"] == 0


def offered_deadlines(monkeypatch) -> list[tuple[str, float]]:
    seen: list[tuple[str, float]] = []
    real = backup_mod.run_worker

    def capture(spec, **kw):
        seen.append((spec["op"], kw["deadline"] - time.monotonic()))
        return real(spec, **kw)

    monkeypatch.setattr(backup_mod, "run_worker", capture)
    return seen


def test_r2dc6_the_pre_migration_backup_does_not_get_the_whole_service_start_timeout(tmp_path, monkeypatch):
    """R1-QA-03. Pre-R2: SHIELD_BACKUP_MAX_SECONDS=300 = TimeoutStartSec=300."""
    store = make_store(tmp_path, 500)
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    seen = offered_deadlines(monkeypatch)
    Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True).close()
    assert seen and seen[0][0] == "backup"
    assert seen[0][1] <= 240.0, f"pre-migration backup offered {seen[0][1]:.1f} s inside a 300 s start"


def test_r2dc7_recovery_draws_on_the_shared_start_up_budget(tmp_path, monkeypatch):
    """R1-QA-03. Pre-R2: recovery always got its own 240 s whatever the start-up had used."""
    from tests.test_t082c_quarantine_recovery import corrupt_db

    path = corrupt_db(tmp_path)
    monkeypatch.setenv("SHIELD_STARTUP_STORAGE_BUDGET_SECONDS", "20")
    seen = offered_deadlines(monkeypatch)
    Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False).close()
    assert seen and seen[0][0] == "salvage"
    assert seen[0][1] <= 20.0, f"salvage offered {seen[0][1]:.1f} s with a 20 s start-up budget"
