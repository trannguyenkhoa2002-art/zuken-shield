"""Task 082-C-R1: killable backup worker - termination, reaping and WAL-snapshot release.

Every test runs the real supervised child process (`backup.run_worker` via
`Store.backup_database`). Reader release is proven by the reaped worker (`waitpid`
collected, `/proc/<pid>` gone) and a TRUNCATE checkpoint that completes, never by the
controller returning. Unresponsiveness is a SQLite progress handler in the WORKER that
blocks for an hour (`interrupt()` cannot break it), never a sleep in the controller.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError
from tests.test_t082c_backup_copy import PAD, REAL_CONNECT, Writer, limits, make_store, slow_source, worker_preamble

ROOT = Path(__file__).resolve().parents[1]


def pin_frames(path: Path, n: int = 30):
    """WAL frames that a held source snapshot would keep from being checkpointed."""
    conn = REAL_CONNECT(path)
    for _ in range(n):
        conn.execute("INSERT INTO events (ts, source, kind, data) VALUES (?, 'w', 'k', ?)", (time.time(), PAD))
        conn.commit()
    return conn


def gone(pid: int) -> bool:
    return not os.path.exists(f"/proc/{pid}")


def test_normal_copy_worker_exits_cleanly_and_is_reaped(tmp_path):
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits())
    worker = store.last_backup_report["worker"]
    store.close()
    assert worker["returncode"] == 0 and worker["reaped"] and not worker["killed"]
    assert gone(worker["pid"])
    assert worker["spawn_to_first_message_s"] is not None and worker["spawn_to_first_message_s"] < 5
    assert {"copying", "verifying", "verified", "done"} <= set(worker["phase_times"])


@pytest.mark.parametrize("case", ["deadline", "wal_ceiling", "reserve", "shutdown"])
def test_every_bound_ends_with_a_reaped_worker_and_a_free_wal(tmp_path, monkeypatch, case):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005)
    kwargs = {}
    if case == "deadline":
        kwargs = {"max_seconds": 0.3}
    elif case == "wal_ceiling":
        kwargs = {"wal_ceiling_bytes": 256 * 1024}
    elif case == "reserve":
        calls = {"n": 0}

        class Vfs:
            def __init__(self, free):
                self.f_bavail, self.f_frsize, self.f_blocks = free // 4096, 4096, (200 * 2**30) // 4096

        def fake(fd):
            calls["n"] += 1
            return Vfs(100 * 2**30 if calls["n"] == 1 else 1 * 2**30)

        monkeypatch.setattr(os, "fstatvfs", fake)
    elif case == "shutdown":
        threading.Timer(0.2, store.cancel_backups).start()
    with Writer(store.path):
        with pytest.raises(BackupError) as raised:
            store.backup_database(tmp_path / "backups" / "shield-2.db", limits=limits(**kwargs))
    monkeypatch.undo()
    worker = store.last_backup_report["worker"]
    copy = store.last_backup_report["copy"]
    ck = store.checkpoint_wal("TRUNCATE")
    wal_after = Path(str(tmp_path / "shield.db") + "-wal").stat().st_size
    store.close()
    expected = {"deadline": "aborted_deadline", "wal_ceiling": "aborted_wal_ceiling",
                "reserve": "aborted_reserve", "shutdown": "aborted_shutdown"}[case]
    assert raised.value.outcome == expected
    assert worker["reaped"] and gone(worker["pid"]) and copy["reader_released"] is True
    assert worker["cancel_to_exit_s"] is not None and worker["cancel_to_exit_s"] < 2.0
    assert ck["busy"] == 0 and wal_after == 0
    assert not (tmp_path / "backups" / "shield-2.db").exists()
    assert not any(p.name.endswith((".partial", ".partial-journal")) for p in (tmp_path / "backups").iterdir())


def test_unresponsive_callback_holding_the_reader_is_killed_and_the_snapshot_released(tmp_path, monkeypatch):
    """The Codex counterexample, without releasing anything: the worker's source reader is
    held by a callback that blocks for an hour. Grace expires, SIGKILL, reap; TRUNCATE
    then completes with (0, 0, 0)."""
    store = make_store(tmp_path)
    writer = pin_frames(store.path)
    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(block=True, pid_file=pid_file))
    observed = {}

    def watch():                                     # while the worker blocks: TRUNCATE is BUSY
        blocked = Path(str(pid_file) + ".blocked")
        for _ in range(500):
            if blocked.exists():                     # the worker is inside its read transaction
                pin_frames(store.path, 5).close()    # new frames after the worker's snapshot
                own = REAL_CONNECT(store.path, timeout=0)   # no busy wait: report BUSY now
                observed["busy_while_blocked"] = own.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                own.close()
                return
            time.sleep(0.01)

    watcher = threading.Thread(target=watch)
    watcher.start()
    started = time.monotonic()
    with pytest.raises(BackupError) as raised:
        # 3 s: the worker must reach its block before the deadline even when spawning is slow.
        store.backup_database(tmp_path / "backups" / "shield-3.db", limits=limits(max_seconds=3, grace_seconds=0.5))
    took = time.monotonic() - started
    watcher.join(10)
    worker = store.last_backup_report["worker"]
    ck = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    writer.close()
    store.close()
    assert raised.value.outcome == "aborted_deadline"
    assert observed["busy_while_blocked"][0] == 1                     # the reader was really held
    assert worker["killed"] and worker["reaped"] and worker["returncode"] == -signal.SIGKILL
    assert int(pid_file.read_text()) == worker["pid"] and gone(worker["pid"])
    assert tuple(ck) == (0, 0, 0)
    assert took < 3 + 0.5 + 0.5 + 1.5


def test_grace_timeout_then_force_termination_is_measured(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(block=True, pid_file=pid_file))
    # The deadline leaves room for a slow spawn under load: a cancel that arrives before the
    # block is honoured gracefully (no kill), which is not the case under test here.
    with pytest.raises(BackupError):
        store.backup_database(tmp_path / "backups" / "shield-4.db", limits=limits(max_seconds=3, grace_seconds=0.4))
    worker = store.last_backup_report["worker"]
    store.close()
    assert Path(str(pid_file) + ".blocked").exists()                   # the worker really was stuck
    assert worker["killed"] is True
    assert 0.4 <= worker["cancel_to_exit_s"] < 1.5                     # graceful wait, then SIGKILL


def test_repeated_attempts_after_a_failed_copy(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, block=True)
    pids = []
    for i in range(3):
        with pytest.raises(BackupError):
            store.backup_database(tmp_path / "backups" / f"shield-{10 + i}.db",
                                  limits=limits(max_seconds=0.15, grace_seconds=0.15))
        pids.append(store.last_backup_report["worker"]["pid"])
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    published = store.backup_database(tmp_path / "backups" / "shield-20.db", limits=limits())
    ck = store.checkpoint_wal("TRUNCATE")
    store.close()
    assert all(gone(pid) for pid in pids) and len(set(pids)) == 3
    assert published.exists() and ck["busy"] == 0
    assert not store._stuck_workers and store._backup_disabled is None


def test_the_worker_dies_when_its_parent_dies_unexpectedly(tmp_path):
    """A separate agent-like parent starts a backup whose worker blocks; the parent is
    SIGKILLed. PR_SET_PDEATHSIG kills the worker; its reader and the directory lock go."""
    store = make_store(tmp_path)
    store.close()
    pid_file = tmp_path / "worker.pid"
    preamble = worker_preamble(block=True, pid_file=pid_file)
    script = textwrap.dedent(f"""
        from pathlib import Path
        from shield.agent import backup as b
        from shield.agent.store import Store
        from shield.agent.backup import BackupLimits
        b.WORKER_PREAMBLE = {preamble!r}
        s = Store(Path({str(tmp_path / 'shield.db')!r}))
        s.backup_database(Path({str(tmp_path / 'backups' / 'shield-5.db')!r}),
                          limits=BackupLimits(max_seconds=3600, grace_seconds=5))
    """)
    parent = subprocess.Popen([sys.executable, "-c", script], cwd=ROOT,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
    for _ in range(1000):
        if Path(str(pid_file) + ".blocked").exists():                 # reader held from here
            break
        time.sleep(0.01)
    worker_pid = int(pid_file.read_text())
    writer = pin_frames(tmp_path / "shield.db", 5)
    busy = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    parent.send_signal(signal.SIGKILL)
    parent.wait(10)
    for _ in range(500):
        if gone(worker_pid):
            break
        time.sleep(0.01)
    ck = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    writer.close()
    dfd = os.open(tmp_path / "backups", os.O_RDONLY | os.O_DIRECTORY)
    try:
        lock = backup_mod.acquire_directory_lock(dfd)
        backup_mod.release_directory_lock(lock)
    finally:
        os.close(dfd)
    assert busy[0] == 1                                                # pinned while the worker lived
    assert gone(worker_pid)
    assert tuple(ck) == (0, 0, 0)
    assert lock is not None                                            # the lock died with both


def test_the_worker_inherits_nothing_but_its_descriptors(tmp_path, monkeypatch):
    """The worker is exec'd (no SQLite state, no Store lock inherited), isolated (-I), with a
    minimal environment and only the directory/lock descriptors it needs."""
    store = make_store(tmp_path)
    probe = tmp_path / "fds.txt"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", textwrap.dedent(f"""
        import json, os, sys
        open({str(probe)!r}, "w").write(json.dumps([sorted(int(f) for f in os.listdir('/proc/self/fd')),
                                                    sorted(os.environ), sys.flags.isolated]))
    """))
    monkeypatch.setenv("SHIELD_SECRET_FOR_TEST", "must-not-leak")
    store.backup_database(tmp_path / "backups" / "shield-6.db", limits=limits())
    store.close()
    fds, env, isolated = json.loads(probe.read_text())
    assert isolated == 1 and "SHIELD_SECRET_FOR_TEST" not in env and set(env) <= {"PATH", "LANG", "LC_CTYPE"}
    assert len([f for f in fds if f > 2]) <= 6                         # pipes are 0-2; a few dir/lock fds


def test_no_shared_store_lock_is_held_by_the_worker_path(tmp_path):
    store = make_store(tmp_path)
    store.conn.drain_lock_stats()
    held, release, finished = threading.Event(), threading.Event(), threading.Event()

    def holder():
        with store.conn.locked():
            held.set()
            release.wait(10)

    t = threading.Thread(target=holder)
    t.start()
    held.wait(5)
    threading.Thread(target=lambda: (store.backup_database(tmp_path / "backups" / "shield-7.db",
                                                           limits=limits()), finished.set())).start()
    done = finished.wait(15)
    release.set()
    t.join(5)
    store.close()
    assert done


def test_a_cancel_during_worker_start_up_is_not_lost(tmp_path, monkeypatch):
    """Shutdown arrives before the worker opened its connection: the worker must still stop
    at once (graceful), not run the copy until the grace period expires."""
    store = make_store(tmp_path)
    # Slow start-up (the cancel arrives before any connection exists) and a ~3 s copy.
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE",
                        "import time\ntime.sleep(0.5)\n" + worker_preamble(delay=0.02))
    threading.Timer(0.1, store.cancel_backups).start()
    started = time.monotonic()
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-30.db", limits=limits(grace_seconds=5.0))
    took = time.monotonic() - started
    worker = store.last_backup_report["worker"]
    store.close()
    assert raised.value.outcome == "aborted_shutdown"
    assert worker["killed"] is False and worker["reaped"] and took < 3.0
