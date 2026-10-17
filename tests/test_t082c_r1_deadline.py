"""Task 082-C-R1: one end-to-end deadline for copy + verification + handoff.

The deadline origin is taken once, before the worker starts. Verification gets no extra
time (the 082-C `max(deadline, now + 1.0)` is gone); the grace period only bounds
cancellation and reaping; a backup that completes after its deadline is not published.
"""
from __future__ import annotations

import inspect
import os
import time

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError
from shield.agent.store import Store
from tests.test_t082c_backup_copy import limits, make_store, worker_preamble


def verify_slow_preamble(delay: float, *, ignore_interrupt: bool = False, block: bool = False) -> str:
    """Slow (or block) only the VERIFICATION connection (the `.partial` read) in the worker."""
    base = worker_preamble(ignore_interrupt=ignore_interrupt)
    action = "time.sleep(3600)" if block else f"time.sleep({delay!r})"
    return base + f"""
_inner = sqlite3.connect
def _v(t, *a, **k):
    c = _inner(t, *a, **k)
    if str(t).endswith(".partial?mode=ro"):
        c.set_progress_handler(lambda: ({action}, 0)[1], 200)
    return c
sqlite3.connect = _v
"""


def test_the_verification_cannot_extend_the_deadline():
    source = inspect.getsource(Store._bounded_backup)
    assert "max(deadline" not in source
    # Task 082-C-R2: one origin; the start-up budget (`not_after`) can only LOWER it.
    assert source.count("deadline = origin + limits.max_seconds") == 1
    assert source.count("deadline = min(deadline, not_after)") == 1
    assert source.count("deadline =") == 2


def test_copy_uses_nearly_all_the_time_then_verification_exceeds_it(tmp_path, monkeypatch):
    # 2.5 s: verification must be reached before the deadline even with a slow spawn under load.
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", verify_slow_preamble(0.01))
    started = time.monotonic()
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits(max_seconds=2.5, grace_seconds=0.5))
    took = time.monotonic() - started
    worker = store.last_backup_report["worker"]
    store.close()
    assert raised.value.outcome == "aborted_deadline" and "verifying" in raised.value.detail
    assert "copied" not in worker["phase_times"] or worker["phase_times"].get("verifying") is not None
    assert worker["reaped"] and not os.path.exists(f"/proc/{worker['pid']}")
    assert took < 2.5 + 0.5 + 0.5 + 1.0
    assert not (tmp_path / "backups" / "shield-1.db").exists()


def test_verification_that_refuses_interruption_is_killed(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", verify_slow_preamble(0, block=True))
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-2.db", limits=limits(max_seconds=2.5, grace_seconds=0.3))
    worker = store.last_backup_report["worker"]
    store.close()
    assert raised.value.outcome == "aborted_deadline"
    assert worker["killed"] and worker["reaped"] and not os.path.exists(f"/proc/{worker['pid']}")
    names = {p.name for p in (tmp_path / "backups").iterdir()}
    assert "shield-2.db" not in names and not any(n.endswith(".partial") for n in names)


def test_completion_just_after_the_deadline_is_not_a_success(tmp_path, monkeypatch):
    """The worker ignores the graceful cancel and finishes its verification inside the
    grace period, i.e. AFTER the deadline: aborted, nothing published."""
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", verify_slow_preamble(0.002, ignore_interrupt=True))
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-3.db", limits=limits(max_seconds=0.4, grace_seconds=5.0))
    worker = store.last_backup_report["worker"]
    store.close()
    assert raised.value.outcome == "aborted_deadline"
    assert worker["reaped"]
    assert not (tmp_path / "backups" / "shield-3.db").exists()


def test_worker_termination_during_verification_leaves_nothing(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", verify_slow_preamble(0, block=True))
    import threading
    threading.Timer(0.5, store.cancel_backups).start()
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-4.db", limits=limits(grace_seconds=0.3))
    worker = store.last_backup_report["worker"]
    store.close()
    assert raised.value.outcome == "aborted_shutdown" and "verifying" in raised.value.detail
    assert worker["reaped"] and not os.path.exists(f"/proc/{worker['pid']}")
    names = {p.name for p in (tmp_path / "backups").iterdir()}
    assert not any(n.endswith((".partial", ".partial-journal")) for n in names)


def test_the_live_source_is_closed_before_verification(tmp_path, monkeypatch):
    """Verification of the copy never holds the live database's read snapshot."""
    from tests.test_t082c_r1_worker import pin_frames

    store = make_store(tmp_path)
    pin_frames(store.path, 20).close()                           # frames a held live reader would pin
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", verify_slow_preamble(0, block=True))
    import threading
    observed = {}

    def watch():
        for _ in range(500):
            report = store.last_backup_report.get("partial")
            if report:
                time.sleep(0.4)                                  # well into verification
                observed["ck"] = store.checkpoint_wal("TRUNCATE")
                return
            time.sleep(0.01)

    t = threading.Thread(target=watch)
    t.start()
    with pytest.raises(BackupError):
        store.backup_database(tmp_path / "backups" / "shield-5.db", limits=limits(max_seconds=1.5, grace_seconds=0.2))
    t.join(5)
    store.close()
    assert observed["ck"]["busy"] == 0                           # the live WAL is not pinned by verification
