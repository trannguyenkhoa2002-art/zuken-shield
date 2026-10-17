"""Task 082-C-R2 (Codex R1-QA-01): the backup deadline covers the publication too.

The fsync of the verified copy, the no-replace rename, the directory fsync and the
verification record run in the supervised worker under the operation's absolute deadline.
A stall is injected at each publication step through the worker's `backup._stage` hook (a
sleep that ignores the graceful cancel, so the worker has to be killed). For every step:
success is reported only for a publication confirmed durable before the deadline; the
destination is never overwritten; the worker is reaped; a possibly published file is kept,
protected and never recorded as verified; nothing is cleaned up that might be published.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError
from tests.test_t082c_backup_copy import limits, make_store

# 3 s: the worker must REACH the stalled step before the deadline even when its start-up
# stalls under load (~0.8 s seen); every test asserts that it did (the stage marker).
DEADLINE = 3.0
GRACE = 0.3
STALL = DEADLINE + 1.5
MARKER: Path | None = None


def stall_at(stage: str, seconds: float = STALL) -> str:
    """Worker preamble: at one step, write the stage marker, then sleep (uninterruptibly by
    the graceful cancel)."""
    return f"""
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == {stage!r}:
        if {str(MARKER) if MARKER else None!r}:
            open({str(MARKER) if MARKER else None!r}, "w").write(name)
        _t.sleep({seconds!r})
_b._stage = _stage
"""


@pytest.fixture(autouse=True)
def stage_marker(tmp_path):
    global MARKER
    MARKER = tmp_path / "stage.reached"
    yield MARKER
    MARKER = None


def pending_not_verified(backups: Path, name: str) -> bool:
    """Task 082-C-R2F: a published-but-unconfirmed file has a durable PENDING record (written
    before the rename) - never a verification (`integrity: ok`)."""
    record = manifest_entries(backups).get(name) or {}
    return record.get("state") == "pending" and "integrity" not in record


def manifest_entries(backups: Path) -> dict:
    path = backups / backup_mod.MANIFEST_NAME
    return json.loads(path.read_text())["entries"] if path.exists() else {}


def run_stalled(tmp_path: Path, monkeypatch, stage: str, family: str = "manual") -> tuple:
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", stall_at(stage))
    started = time.monotonic()
    outcome = store.create_backup(family, limits=limits(max_seconds=DEADLINE, grace_seconds=GRACE))
    took = time.monotonic() - started
    assert MARKER is not None and MARKER.read_text() == stage       # the stalled step was reached
    return store, outcome, took


NOT_PUBLISHED = ["before_file_fsync", "file_fsync", "before_rename"]
PUBLISHED_UNCONFIRMED = ["after_rename", "dir_fsync", "after_dir_fsync"]


@pytest.mark.parametrize("stage", NOT_PUBLISHED)
def test_a_stall_before_the_rename_publishes_nothing(tmp_path, monkeypatch, stage):
    store, outcome, took = run_stalled(tmp_path, monkeypatch, stage)
    report = outcome["report"]
    backups = tmp_path / "backups"
    names = {p.name for p in backups.iterdir()}
    health = store.integrity_health()
    verified_baseline = store.get_baseline("database_last_verified_copy")
    store.close()
    assert outcome["status"] == "aborted_deadline"                       # never a success
    assert took < DEADLINE + 2 * GRACE + 1.0                             # the caller is bounded
    assert report["worker"]["killed"] and report["worker"]["reaped"]     # lifecycle controlled
    assert not Path(outcome["path"]).exists() and not report.get("published")
    assert not any(n.endswith((".partial", ".partial-journal")) for n in names)   # ours, worker dead
    assert manifest_entries(backups) == {}                               # no false verification
    assert health[0] != "healthy" and not verified_baseline


@pytest.mark.parametrize("stage", PUBLISHED_UNCONFIRMED)
def test_a_stall_after_the_rename_is_indeterminate_and_the_file_is_kept(tmp_path, monkeypatch, stage):
    store, outcome, took = run_stalled(tmp_path, monkeypatch, stage)
    report = outcome["report"]
    backups = tmp_path / "backups"
    published = Path(outcome["path"])
    protected = dict(store._indeterminate_publications)
    verified_baseline = store.get_baseline("database_last_verified_copy")
    store.close()
    assert outcome["status"] == "indeterminate"                          # not a timely success
    assert "not confirmed" in outcome["detail"]
    assert took < DEADLINE + 2 * GRACE + 1.0
    assert report["worker"]["killed"] and report["worker"]["reaped"]
    assert published.exists() and report["published"] is True and report["durable"] is False
    assert pending_not_verified(backups, published.name)                 # never recorded as verified
    assert published.name in protected and not verified_baseline


def test_a_stall_in_the_verification_record_after_a_timely_durable_publication(tmp_path, monkeypatch):
    """Durable before the deadline, but its verification RECORD did not complete: Task
    082-C-R2F - not a success (`published_unregistered`, degraded); the copy stays
    unresolved (pending record) and is never listed as verified."""
    store, outcome, _took = run_stalled(tmp_path, monkeypatch, "manifest")
    report = outcome["report"]
    store.close()
    durable_at = report["publication_timeline"]["durable"]
    assert outcome["status"] == "published_unregistered" and report["durable"] is True
    assert durable_at <= report["deadline_s"]
    assert report["manifest"].startswith("not recorded")
    assert pending_not_verified(tmp_path / "backups", Path(outcome["path"]).name)


def test_a_durable_confirmation_after_the_deadline_is_not_success(tmp_path, monkeypatch):
    """The worker honours the cancel only after the rename: it completes the directory fsync
    inside the grace period, i.e. after the deadline. Late = indeterminate, never success."""
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", stall_at("after_rename", DEADLINE + 0.2))
    outcome = store.create_backup("manual", limits=limits(max_seconds=DEADLINE, grace_seconds=3.0))
    report = outcome["report"]
    store.close()
    assert report["publication_timeline"]["durable"] > report["deadline_s"]
    assert not report["worker"]["killed"] and report["worker"]["reaped"]
    assert outcome["status"] == "indeterminate" and "only after the deadline" in outcome["detail"]
    assert Path(outcome["path"]).exists()
    assert pending_not_verified(tmp_path / "backups", Path(outcome["path"]).name)


def test_the_worker_refuses_to_publish_once_its_deadline_has_passed(tmp_path):
    """The worker's own gate: even a worker its parent would let run (parent deadline far
    away) does not rename after the operation deadline it was given."""
    store = make_store(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    root_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    partial, pfd = backup_mod.create_partial(dfd, "shield-9.db")
    held = os.fstat(pfd)
    try:
        import threading
        result, _proc = backup_mod.run_worker(
            {"op": "backup", "src_dirfd": root_fd, "src_name": "shield.db", "dst_dirfd": dfd, "partial": partial,
             "final": "shield-9.db", "partial_id": [held.st_dev, held.st_ino], "deadline": time.monotonic() - 1},
            pass_fds=(root_fd, dfd), deadline=time.monotonic() + 60, cancel=threading.Event(), grace_seconds=2)
        names = set(os.listdir(dfd))
    finally:
        os.close(pfd)
        os.close(dfd)
        os.close(root_fd)
        store.close()
    assert result.outcome == "aborted_deadline" and "not published" in result.detail
    assert "shield-9.db" not in names and partial in names


def test_a_late_publication_is_protected_and_a_later_attempt_does_not_destroy_it(tmp_path, monkeypatch):
    store, first, _took = run_stalled(tmp_path, monkeypatch, "dir_fsync", family="daily")
    kept = Path(first["path"])
    inode = kept.stat().st_ino
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    time.sleep(1.1)                                                      # a new timestamped name
    second = store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1, budget_bytes=1)                      # as aggressive as possible
    report = store.last_backup_report
    store.close()
    assert first["status"] == "indeterminate" and second["status"] == "published"
    assert kept.exists() and kept.stat().st_ino == inode                 # never deleted
    assert kept.name in report.get("indeterminate_protected", [])
    assert kept.name not in [d["name"] for d in pruned["deletions"]]


def test_an_unreapable_worker_after_the_rename_keeps_the_file_and_disables_backups(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", stall_at("dir_fsync", 30))
    monkeypatch.setattr(backup_mod, "_reap", lambda proc, result, wait_s: None)
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-31.db",
                              limits=limits(max_seconds=DEADLINE, grace_seconds=0.2))
    report = store.last_backup_report
    kept_workers = list(store._stuck_workers)
    protected = dict(store._indeterminate_publications)
    for proc in kept_workers:                                            # test cleanup only
        proc.kill()
        proc.wait(10)
    store.close()
    assert raised.value.outcome == "worker_unkillable"
    assert report["publication"].startswith("indeterminate")
    assert (tmp_path / "backups" / "shield-31.db").exists() and "shield-31.db" in protected
    assert pending_not_verified(tmp_path / "backups", "shield-31.db")


def test_no_parent_side_fsync_or_rename_after_the_worker(tmp_path, monkeypatch):
    """The parent never blocks on the publication: no fsync and no rename of OUR copy happen
    in the controlling process during a successful backup. (The very first backup creates
    `backups/` through the Task 081 trusted traversal, which fsyncs the new directory entry
    once, before any worker exists; that preparation is outside this check.)"""
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-39.db", limits=limits())
    calls = []
    real_fsync, real_rename = os.fsync, backup_mod.rename_noreplace

    def fsync(fd):
        if store._backup_lock.locked():
            calls.append("fsync")
        return real_fsync(fd)

    def rename(*a):
        calls.append("rename")
        return real_rename(*a)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(backup_mod, "rename_noreplace", rename)
    path = store.backup_database(tmp_path / "backups" / "shield-40.db", limits=limits())
    monkeypatch.undo()
    report = store.last_backup_report
    store.close()
    assert path.exists() and report["durable"] is True and report["manifest"] == "recorded"
    assert calls == []


def test_successful_publication_timeline_is_inside_the_deadline(tmp_path):
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-41.db", limits=limits(max_seconds=30))
    report = store.last_backup_report
    store.close()
    timeline = report["publication_timeline"]
    order = ["copying", "verifying", "verified", "syncing", "publishing", "renamed", "durable", "recorded"]
    assert [p for p in order if p in timeline] == order
    assert all(timeline[a] <= timeline[b] for a, b in zip(order, order[1:], strict=False))
    assert timeline["durable"] <= report["deadline_s"]
