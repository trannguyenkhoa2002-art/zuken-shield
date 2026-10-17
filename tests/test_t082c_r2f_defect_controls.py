"""Task 082-C-R2F defect controls (coordinator F1, F2).

Only interfaces present before AND after R2F: `create_backup`, `prune_backups`,
`integrity_health`, the maintenance health row, a new `Store` on the same files (an agent
restart), and the R2 worker hook `backup._stage` (via `WORKER_PREAMBLE`). On the pre-R2F
candidate every test fails on the unwanted behaviour itself:

F1 - a backup whose verification record is late or missing is reported as a fully
     successful, healthy, verified backup;
F2 - an indeterminate / unregistered published backup loses its protection when the agent
     restarts and is then pruned.
"""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

from shield.agent import backup as backup_mod
from shield.agent.store import Store
from tests.test_t082c_backup_copy import limits, make_store

DEADLINE = 3.0


def stall(stage: str, seconds: float = DEADLINE + 1.5) -> str:
    return f"""
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == {stage!r}:
        _t.sleep({seconds!r})
_b._stage = _stage
"""


RECORD_FAILS = """
import errno
import shield.agent.backup as _b
def _fail(*a, **k):
    raise OSError(errno.EIO, "Input/output error")
_b.record_verified_at = _fail
"""


def health_row(store: Store, outcome: dict) -> dict:
    """The `last_backup` health row the agent publishes for this attempt."""
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    asyncio.run(agent.publish_backup_outcome(store, Bus(max_queue_size=8), outcome))
    return {h["metric"]: h for h in store.system_health()}["last_backup"]


def attempt(tmp_path: Path, monkeypatch, preamble: str, family: str = "daily") -> tuple[Store, dict]:
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", preamble)
    outcome = store.create_backup(family, limits=limits(max_seconds=DEADLINE, grace_seconds=0.3))
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    return store, outcome


def test_f1dc1_a_late_verification_record_is_not_a_healthy_success(tmp_path, monkeypatch):
    store, outcome = attempt(tmp_path, monkeypatch, stall("manifest"))
    row = health_row(store, outcome)
    integrity = store.integrity_health()
    store.close()
    assert Path(outcome["path"]).exists()                          # durably published (kept)
    assert outcome["status"] != "published", "late registration reported as a full success"
    assert row["state"] != "healthy" and integrity[0] != "healthy"


def test_f1dc2_a_failed_verification_record_is_not_a_healthy_success(tmp_path, monkeypatch):
    store, outcome = attempt(tmp_path, monkeypatch, RECORD_FAILS)
    row = health_row(store, outcome)
    integrity = store.integrity_health()
    store.close()
    assert Path(outcome["path"]).exists()
    assert outcome["status"] != "published", "unregistered backup reported as a full success"
    assert row["state"] != "healthy" and integrity[0] != "healthy"


def restart_and_prune(tmp_path: Path, kept: Path, *, restarts: int = 1, budget: int | None = None) -> dict:
    """New Store(s) on the same files (agent restarts), newer published backups, then the
    most aggressive retention the agent applies."""
    pruned: dict = {}
    for _ in range(restarts):
        store = Store(tmp_path / "shield.db", allow_migration=True)
        for _ in range(2):
            time.sleep(1.05)                                          # a new timestamped name
            store.create_backup("daily", limits=limits())
        pruned = store.prune_backups(1, budget_bytes=budget)
        store.close()
    return pruned


def test_f2dc1_an_indeterminate_backup_survives_an_agent_restart(tmp_path, monkeypatch):
    store, outcome = attempt(tmp_path, monkeypatch, stall("dir_fsync"))
    store.close()
    kept = Path(outcome["path"])
    assert outcome["status"] == "indeterminate" and kept.exists()
    inode = kept.stat().st_ino
    restart_and_prune(tmp_path, kept)
    assert kept.exists() and kept.stat().st_ino == inode, "indeterminate backup pruned after restart"


def test_f2dc2_a_published_unregistered_backup_survives_an_agent_restart(tmp_path, monkeypatch):
    store, outcome = attempt(tmp_path, monkeypatch, RECORD_FAILS)
    store.close()
    kept = Path(outcome["path"])
    assert kept.exists()
    restart_and_prune(tmp_path, kept)
    assert kept.exists(), "unregistered backup pruned after restart"


def test_f2dc3_repeated_restarts_and_budget_pressure_never_delete_it(tmp_path, monkeypatch):
    store, outcome = attempt(tmp_path, monkeypatch, stall("dir_fsync"))
    store.close()
    kept = Path(outcome["path"])
    restart_and_prune(tmp_path, kept, restarts=2, budget=1)
    assert kept.exists(), "unresolved backup deleted under repeated restarts / budget pressure"
