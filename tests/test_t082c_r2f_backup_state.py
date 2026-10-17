"""Task 082-C-R2F: backup completion states and persistent protection of unresolved files.

F1 - SUCCESS needs every stage inside the deadline, including the verification record
     (identity). Durable in time but registered late -> `published_late_registration`;
     never registered -> `published_unregistered`; both degraded, never healthy.
F2 - the worker durably records a PENDING entry (the copy's identity) BEFORE the rename.
     A file whose record is pending or no longer matches stays UNRESOLVED across agent
     restarts: never verified by name or by integrity_check alone, never pruned, still
     counted for the budget (pressure -> skipped backup + warning, never deletion).
Every "restart" is a new Store on the same files. Stalls use the worker's `_stage` hook.
"""
from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError
from shield.agent.store import Store
from tests.test_t082c_backup_copy import limits, make_store, publication_fault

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


def slow_record(seconds: float) -> str:
    """The verification record STARTS in time and completes `seconds` later."""
    return f"""
import time as _t
import shield.agent.backup as _b
_real = _b.record_verified_at
def _slow(*a, **k):
    _t.sleep({seconds!r})
    return _real(*a, **k)
_b.record_verified_at = _slow
"""


RECORD_FAILS = """
import errno
import shield.agent.backup as _b
def _fail(*a, **k):
    raise OSError(errno.EIO, "Input/output error")
_b.record_verified_at = _fail
"""


def manifest(backups: Path) -> dict:
    path = backups / backup_mod.MANIFEST_NAME
    return json.loads(path.read_text())["entries"] if path.exists() else {}


def health(store: Store, outcome: dict) -> tuple[str, str]:
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    asyncio.run(agent.publish_backup_outcome(store, Bus(max_queue_size=8), outcome))
    row = {h["metric"]: h for h in store.system_health()}["last_backup"]
    return row["state"], store.integrity_health()[0]


def attempt(store: Store, monkeypatch, preamble: str, family: str = "daily", grace: float = 0.3) -> dict:
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", preamble)
    try:
        return store.create_backup(family, limits=limits(max_seconds=DEADLINE, grace_seconds=grace))
    finally:
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")


def restart(tmp_path: Path) -> Store:
    return Store(tmp_path / "shield.db", allow_migration=True)


def newer_backups(store: Store, n: int = 2) -> None:
    for _ in range(n):
        time.sleep(1.05)                                              # a new timestamped name
        assert store.create_backup("daily", limits=limits())["status"] == "published"


# ------------------------------------------------------------------------------ F1


def test_01_registration_inside_the_deadline_is_a_healthy_success(tmp_path):
    store = make_store(tmp_path)
    outcome = store.create_backup("daily", limits=limits(max_seconds=30))
    state, integrity = health(store, outcome)
    report = outcome["report"]
    store.close()
    entry = manifest(tmp_path / "backups")[Path(outcome["path"]).name]
    assert outcome["status"] == "published" and report["registration"] == "recorded"
    assert entry["state"] == "verified" and entry["integrity"] == "ok"
    assert report["publication_timeline"]["recorded"] <= report["deadline_s"]
    assert state == "healthy" and integrity == "healthy"


def test_02_registration_completing_just_after_the_deadline_is_degraded(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    outcome = attempt(store, monkeypatch, slow_record(DEADLINE), grace=3.0)   # starts in time
    report = outcome["report"]
    state, integrity = health(store, outcome)
    verified_baseline = store.get_baseline("database_last_verified_copy")
    store.close()
    timeline = report["publication_timeline"]
    assert timeline["durable"] <= report["deadline_s"] < timeline["recorded"]   # not backdated
    assert outcome["status"] == "published_late_registration"
    assert report["registration"] == "recorded after the deadline" and not report["worker"]["killed"]
    assert state == "degraded" and integrity != "healthy" and not verified_baseline
    assert Path(outcome["path"]).exists()                              # the durable file is kept


def test_03_a_failed_registration_after_a_durable_publication_is_unregistered(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    outcome = attempt(store, monkeypatch, RECORD_FAILS)
    state, integrity = health(store, outcome)
    store.close()
    name = Path(outcome["path"]).name
    assert outcome["status"] == "published_unregistered" and outcome["report"]["durable"] is True
    assert state == "degraded" and integrity != "healthy"
    assert manifest(tmp_path / "backups")[name]["state"] == "pending"   # unresolved, not verified
    assert Path(outcome["path"]).exists()


def test_04_a_directory_fsync_failure_is_indeterminate_and_pending(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    outcome = attempt(store, monkeypatch, publication_fault(fsync_fails="dir"))
    state, integrity = health(store, outcome)
    store.close()
    name = Path(outcome["path"]).name
    assert outcome["status"] == "indeterminate" and state == "unknown" and integrity != "healthy"
    assert manifest(tmp_path / "backups")[name]["state"] == "pending"
    assert Path(outcome["path"]).exists()


# ------------------------------------------------------------------------------ F2


@pytest.mark.parametrize("cause", ["indeterminate", "unregistered"])
def test_05_06_a_restart_keeps_the_file_unresolved_and_protected(tmp_path, monkeypatch, cause):
    store = make_store(tmp_path)
    outcome = attempt(store, monkeypatch, stall("dir_fsync") if cause == "indeterminate" else RECORD_FAILS)
    store.close()
    kept = Path(outcome["path"])
    inode = kept.stat().st_ino
    store = restart(tmp_path)
    newer_backups(store)
    pruned = store.prune_backups(1)                                    # keep only one per family
    store.close()
    assert kept.exists() and kept.stat().st_ino == inode
    assert pruned["unresolved"] == {kept.name: "pending"}
    assert pruned["protected"][kept.name] == "unresolved_pending"
    assert kept.name not in [d["name"] for d in pruned["deletions"]]


def test_07_repeated_restarts_never_turn_it_into_a_pruning_candidate(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    kept = Path(attempt(store, monkeypatch, stall("dir_fsync"))["path"])
    store.close()
    for _ in range(3):
        store = restart(tmp_path)
        newer_backups(store, 1)
        pruned = store.prune_backups(1)
        store.close()
        assert kept.exists() and pruned["unresolved"].get(kept.name) == "pending"
    # integrity_check of later backups never resolved it: still pending, never verified
    assert manifest(tmp_path / "backups")[kept.name]["state"] == "pending"


def test_08_budget_pressure_skips_the_backup_and_keeps_unresolved_evidence(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    kept = Path(attempt(store, monkeypatch, stall("dir_fsync"))["path"])
    store.close()
    store = restart(tmp_path)
    budget = kept.stat().st_size + 1024                                # the unresolved file alone fills it
    pruned = store.prune_backups(3, budget_bytes=budget)
    time.sleep(1.05)
    outcome = store.create_backup("daily", limits=limits(budget_bytes=budget))
    store.close()
    assert kept.exists()
    assert pruned["budget_ok"] is True and pruned["managed_bytes"] >= kept.stat().st_size   # counted
    assert outcome["status"] == "skipped_budget"                      # skipped, not deleted
    assert outcome["report"]["unresolved"] == {kept.name: "pending"}


def test_09_a_colliding_final_name_is_refused_and_leaves_no_pending_claim(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    side = tmp_path / "planted.json"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(plant="sentinel", side_file=side))
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-60.db", limits=limits())
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    with pytest.raises(BackupError) as again:                          # the same name once more
        store.backup_database(tmp_path / "backups" / "shield-60.db", limits=limits())
    store.close()
    assert raised.value.outcome == again.value.outcome == "failed_destination_exists"
    assert (tmp_path / "backups" / "shield-60.db").read_bytes() == b"LAST-KNOWN-GOOD-SENTINEL"
    assert "shield-60.db" not in manifest(tmp_path / "backups")      # our pending claim withdrawn


@pytest.mark.parametrize("failure", ["record_fails", "killed_in_pending_record", "unreadable_manifest"])
def test_10_a_verified_backup_keeps_its_identity_through_another_backups_failure(tmp_path, monkeypatch, failure):
    store = make_store(tmp_path)
    first = store.create_backup("daily", limits=limits())
    good = Path(first["path"])
    before = manifest(tmp_path / "backups")[good.name]
    time.sleep(1.05)
    if failure == "unreadable_manifest":
        mpath = tmp_path / "backups" / backup_mod.MANIFEST_NAME
        corrupt = b"{ not json"
        mpath.write_bytes(corrupt)
        outcome = store.create_backup("daily", limits=limits())
        pruned = store.prune_backups(1, budget_bytes=1)
        store.close()
        assert outcome["status"] == "refused_unsafe" and mpath.read_bytes() == corrupt   # never replaced
        assert good.exists() and pruned["deleted"] == 0
        assert pruned["unresolved"] == {good.name: "manifest_unreadable"}
        return
    preamble = RECORD_FAILS if failure == "record_fails" else stall("pending_record")
    second = attempt(store, monkeypatch, preamble)
    store.close()
    store = restart(tmp_path)
    pruned = store.prune_backups(1)
    store.close()
    entries = manifest(tmp_path / "backups")
    assert second["status"] in ("published_unregistered", "aborted_deadline")
    assert good.exists() and entries[good.name] == before             # identity record intact
    assert good.name not in (pruned.get("unresolved") or {})


def test_11_an_externally_replaced_backup_is_neither_verified_nor_pruned(tmp_path):
    store = make_store(tmp_path)
    good = Path(store.create_backup("daily", limits=limits())["path"])
    good.unlink()
    good.write_bytes(b"replaced by someone else")                       # same name, other file
    entries = backup_mod.inventory(os.open(good.parent, os.O_RDONLY | os.O_DIRECTORY),
                                   json.loads((good.parent / backup_mod.MANIFEST_NAME).read_text()))
    time.sleep(1.05)
    store.create_backup("daily", limits=limits())
    time.sleep(1.05)
    store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1, budget_bytes=1)
    store.close()
    entry = next(e for e in entries if e.name == good.name)
    assert not entry.verified and entry.unresolved == "identity_mismatch"
    assert good.read_bytes() == b"replaced by someone else"
    assert pruned["unresolved"].get(good.name) == "identity_mismatch"


def test_12_13_no_false_healthy_state_and_no_deletion_of_unresolved_evidence(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    outcomes = [attempt(store, monkeypatch, p) for p in (RECORD_FAILS, stall("dir_fsync"))]
    states = [health(store, o)[0] for o in outcomes]
    kept = [Path(o["path"]) for o in outcomes]
    pruned = store.prune_backups(1, budget_bytes=1)
    storage_row = None
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus
    asyncio.run(agent.publish_backup_outcome(store, Bus(max_queue_size=8),
                                             {**outcomes[-1], "retention": pruned}))
    storage_row = {h["metric"]: h for h in store.system_health()}["backup_storage"]
    integrity = store.integrity_health()[0]
    store.close()
    assert "healthy" not in states and integrity != "healthy"
    assert all(p.exists() for p in kept) and pruned["deleted"] == 0
    assert storage_row["state"] == "degraded" and "unresolved" in storage_row["detail"]


def test_14_reconciliation_does_no_filesystem_writes_in_the_agent(tmp_path, monkeypatch):
    """Restart reconciliation is inventory only: no fsync, rename or write of the record by
    the agent process (the pending record is written by the killable worker)."""
    store = make_store(tmp_path)
    attempt(store, monkeypatch, stall("dir_fsync"))
    store.close()
    store = restart(tmp_path)
    calls = []
    for name in ("fsync", "rename", "replace"):
        real = getattr(os, name)
        monkeypatch.setattr(os, name, lambda *a, _n=name, _r=real, **k: (calls.append(_n), _r(*a, **k))[1])
    before = (tmp_path / "backups" / backup_mod.MANIFEST_NAME).read_bytes()
    pruned = store.prune_backups(1, budget_bytes=1)
    monkeypatch.undo()
    store.close()
    assert pruned["unresolved"] and calls == []
    assert (tmp_path / "backups" / backup_mod.MANIFEST_NAME).read_bytes() == before


def test_15_the_pending_record_is_inside_the_deadline(tmp_path, monkeypatch):
    """A worker stalled while writing the pending record is stopped at the deadline: nothing
    is published, the caller is bounded, and a later backup drops the stale claim."""
    store = make_store(tmp_path)
    started = time.monotonic()
    outcome = attempt(store, monkeypatch, stall("pending_record"))
    took = time.monotonic() - started
    report = outcome["report"]
    time.sleep(1.05)
    later = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "aborted_deadline" and report["worker"]["killed"] and report["worker"]["reaped"]
    assert took < DEADLINE + 2 * 0.3 + 1.0
    assert not Path(outcome["path"]).exists()
    assert later["status"] == "published"
    assert Path(outcome["path"]).name not in manifest(tmp_path / "backups")
