"""Task 082-C-R1: bounded, cancellable start-up salvage and restore; truthful, resumable
quarantine relocation.

Recovery workers run under SHIELD_RECOVERY_MAX_SECONDS (provisional 240 s; short here).
A stage is blocked by a worker-side SQLite callback that `interrupt()` cannot break, on
connections whose path matches a substring (the salvage source or a backup candidate).
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_health_recovery import _corrupt_region
from tests.test_t082c_quarantine_recovery import corrupt_db, mode, recover, sha


def block_reads(match: str, *, delay: float | None = None) -> str:
    action = f"time.sleep({delay!r})" if delay is not None else "time.sleep(3600)"
    return f"""
import sqlite3, time
_real = sqlite3.connect
def _c(t, *a, **k):
    c = _real(t, *a, **k)
    if "mode=ro" in str(t) and {match!r} in str(t):
        c.set_progress_handler(lambda: ({action}, 0)[1], 500)
    return c
sqlite3.connect = _c
"""


def block_restore_copy(*, step_delay: float | None = None) -> str:
    """The SQLite backup API runs no VDBE code, so a progress handler never fires during a
    restore copy: block (or slow) it in the backup's own progress callback instead."""
    action = f"time.sleep({step_delay!r})" if step_delay is not None else "time.sleep(3600)"
    return f"""
import sqlite3, time
_real = sqlite3.connect
class _C(sqlite3.Connection):
    def backup(self, target, **kw):
        return super().backup(target, pages=16, progress=lambda *a: {action})
def _c(t, *a, **k):
    k["factory"] = _C
    return _real(t, *a, **k)
sqlite3.connect = _c
"""


@pytest.fixture
def short_recovery(monkeypatch):
    monkeypatch.setenv("SHIELD_RECOVERY_MAX_SECONDS", "1")
    monkeypatch.setenv("SHIELD_BACKUP_GRACE_SECONDS", "0.3")


def names(directory: Path) -> set[str]:
    return {p.name for p in directory.iterdir()}


def test_salvage_timeout_is_pending_preserves_evidence_and_publishes_nothing(tmp_path, monkeypatch, short_recovery):
    path = corrupt_db(tmp_path)
    corrupt = sha(path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", block_reads(".corrupt."))
    started = time.monotonic()
    with pytest.raises(DatabaseUnavailableError, match="recovery pending: salvage aborted_deadline") as raised:
        recover(path)
    took = time.monotonic() - started
    left = names(tmp_path)
    quarantined = next(n for n in left if n.startswith("shield.db.corrupt.") and not n.endswith(("-wal", "-shm")))
    assert took < 1 + 0.3 + 0.3 + 3                                    # start-up never hangs
    assert not path.exists()                                           # nothing incomplete published
    assert sha(tmp_path / quarantined) == corrupt                       # evidence byte for byte
    assert not any(n.startswith(".shield.db.salvage.") for n in left)   # our killed temp removed
    assert "shield.db.recovery-pending.json" in left
    assert "next agent start retries" in str(raised.value)


def test_retry_after_an_interrupted_salvage_completes(tmp_path, monkeypatch, short_recovery):
    path = corrupt_db(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", block_reads(".corrupt."))
    with pytest.raises(DatabaseUnavailableError):
        recover(path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    monkeypatch.setenv("SHIELD_RECOVERY_MAX_SECONDS", "60")
    store = recover(path)
    rec = store.recovery
    rows = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    store.close()
    assert rec["outcome"] == "salvaged" and rows > 0 and mode(path) == 2
    assert not Store.recovery_marker_path(path).exists()
    assert len([n for n in names(tmp_path) if n.startswith("shield.db.corrupt.")
                and not n.endswith(("-wal", "-shm"))]) == 1               # resumed, not re-quarantined


@pytest.mark.parametrize("stage", ["candidate_integrity_check", "restore_copy"])
def test_restore_timeout_keeps_the_salvaged_database(tmp_path, monkeypatch, short_recovery, stage):
    monkeypatch.setenv("SHIELD_RECOVERY_MAX_SECONDS", "3")          # salvage itself must fit under load
    path = corrupt_db(tmp_path, rows=4000, backup=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)
    if stage == "candidate_integrity_check":
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", block_reads("/shield-1.db"))
    else:
        # The integrity check of the candidate passes quickly; the copy is then blocked.
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", block_restore_copy())
    started = time.monotonic()
    store = recover(path)
    took = time.monotonic() - started
    rec = store.recovery
    workers = list(store.last_recovery_workers)
    store.close()
    assert rec["outcome"] == "salvaged" and "aborted_deadline" in rec["restore_skipped"]
    assert all(w["reaped"] for w in workers)                          # every worker verified gone
    assert any(w["outcome"].startswith("aborted_") for w in workers)
    assert took < 3 + 0.3 + 0.3 + 3
    assert (tmp_path / "backups" / "shield-1.db").exists()
    assert not any(n.startswith(".shield.db.restore.") for n in names(tmp_path))


def test_concurrent_disk_space_reduction_during_restore(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path, rows=4000, backup=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", block_restore_copy(step_delay=0.05))
    state = {"restoring": False}
    real_temp = Store._create_recovery_temp

    def temp(self, root_fd, kind):
        if kind == "restore":
            state["restoring"] = True
        return real_temp(self, root_fd, kind)

    class Vfs:
        def __init__(self, free):
            self.f_frsize, self.f_blocks, self.f_bavail = 4096, (100 * 2**30) // 4096, free // 4096

    monkeypatch.setattr(Store, "_create_recovery_temp", temp)
    monkeypatch.setattr(os, "fstatvfs", lambda fd: Vfs(1 * 2**30 if state["restoring"] else 100 * 2**30))
    store = recover(path)
    rec = store.recovery
    store.close()
    assert rec["outcome"] == "salvaged" and "aborted_reserve" in rec["restore_skipped"]
    assert not any(n.startswith(".shield.db.restore.") for n in names(tmp_path))


def test_partial_quarantine_move_is_reported_truthfully_and_resumes(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    real_recover = Store._recover_corrupt_database

    def with_sidecars(self, reason):
        # Sidecars of the corrupt database (as an open that detected corruption can leave).
        for suffix in ("-wal", "-shm"):
            Path(str(path) + suffix).write_bytes(b"\0" * 64)
        return real_recover(self, reason)

    monkeypatch.setattr(Store, "_recover_corrupt_database", with_sidecars)
    real = backup_mod.rename_noreplace

    def fail_on_wal(src_dfd, src, dst_dfd, dst):
        if src == "shield.db-wal":
            raise OSError(5, "Input/output error")
        return real(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(backup_mod, "rename_noreplace", fail_on_wal)
    with pytest.raises(DatabaseUnavailableError) as raised:
        recover(path)
    monkeypatch.undo()
    message = str(raised.value)
    assert "partially: moved ['shield.db']" in message
    assert "NOT moved ['shield.db-wal', 'shield.db-shm']" in message
    assert "Nothing was deleted" in message
    left = names(tmp_path)
    assert "shield.db" not in left and "shield.db-wal" in left and "shield.db-shm" in left
    assert "shield.db.recovery-pending.json" in left
    # Without the agent's resume rights the state is refused, never re-initialised.
    with pytest.raises(DatabaseUnavailableError, match="recovery is pending"):
        Store(path)
    store = recover(path)                                     # resumes: completes the moves
    rec = store.recovery
    store.close()
    quarantined = Path(rec["quarantined_path"])
    assert Path(str(quarantined) + "-wal").exists() and Path(str(quarantined) + "-shm").exists()
    assert not Store.recovery_marker_path(path).exists()


def test_a_foreign_file_at_the_live_path_while_pending_is_refused(tmp_path, monkeypatch, short_recovery):
    path = corrupt_db(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", block_reads(".corrupt."))
    with pytest.raises(DatabaseUnavailableError):
        recover(path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    path.write_bytes(b"something an operator put here")
    with pytest.raises(DatabaseUnavailableError, match="appeared .* while a recovery is pending"):
        recover(path)
    assert path.read_bytes() == b"something an operator put here"


def test_failure_before_any_rename_changes_nothing(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    before = sha(path)

    def refuse(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store_mod, "_write_private_file", refuse)   # the record cannot be written
    with pytest.raises(DatabaseUnavailableError, match="could not be recorded durably"):
        recover(path)
    monkeypatch.undo()
    assert sha(path) == before and not any(".corrupt." in n for n in names(tmp_path))


def test_fresh_recovery_database_stays_incremental_and_legacy_restore_stays_none(tmp_path):
    path = corrupt_db(tmp_path / "a")
    store = recover(path)
    fresh_mode = mode(path)
    store.close()
    legacy = corrupt_db(tmp_path / "b", rows=4000, backup=True, mode_none=True)
    _corrupt_region(legacy, seed=9, patches=200, start=0.0, stop=1.0)
    store = recover(legacy)
    rec = store.recovery
    store.close()
    assert fresh_mode == 2
    assert rec["outcome"] == "restored_from_backup" and mode(legacy) == 0 and rec["auto_vacuum_mode"] == "none"
