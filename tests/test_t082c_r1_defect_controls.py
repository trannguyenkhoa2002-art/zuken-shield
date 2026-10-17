"""Task 082-C-R1 defect controls: behaviour-level tests using only interfaces present before
and after R1 (`Store.backup_database`, `create_backup`, `prune_backups`, recovery, the
maintenance loop). Every injection is applied to both designs - the pre-R1 in-process copy
thread (patched `sqlite3.connect` / `os.rename`) and the R1 worker (`WORKER_PREAMBLE` /
`rename_noreplace`) - so on the pre-R1 candidate each test fails on the defect itself.
"""
from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.backup import BackupError, BackupLimits
from shield.agent.store import Store
from tests.test_t082c_backup_copy import limits, make_store

ROOT = Path(__file__).resolve().parents[1]
REAL_CONNECT = sqlite3.connect
PAD = "x" * 2000
BLOCK_WORKER = """
import sqlite3, time
_real = sqlite3.connect
def _c(t, *a, **k):
    c = _real(t, *a, **k)
    if "mode=ro" in str(t) and ".partial" not in str(t):
        c.set_progress_handler(lambda: (time.sleep(3600), 0)[1], 1000)
    return c
sqlite3.connect = _c
"""
R1 = hasattr(backup_mod, "WORKER_PREAMBLE")


def block_source_reads(monkeypatch, gate: threading.Event) -> None:
    if R1:
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", BLOCK_WORKER)

    def connect(target, *a, **k):
        conn = REAL_CONNECT(target, *a, **k)
        if isinstance(target, str) and "mode=ro" in target and ".partial" not in target:
            conn.set_progress_handler(lambda: (gate.wait(3600), 0)[1], 1000)
        return conn

    monkeypatch.setattr(store_mod.sqlite3, "connect", connect)


def test_rdc1_an_unresponsive_copy_never_leaves_the_wal_pinned(tmp_path, monkeypatch):
    """Codex §5. Pre-R1: the copy thread stays alive with its snapshot; TRUNCATE is BUSY."""
    store = make_store(tmp_path)
    gate = threading.Event()
    block_source_reads(monkeypatch, gate)
    writer = REAL_CONNECT(store.path, timeout=0)
    for _ in range(20):
        writer.execute("INSERT INTO events (ts, source, kind, data) VALUES (?, 'w', 'k', ?)", (time.time(), PAD))
        writer.commit()
    try:
        with pytest.raises(BackupError):
            store.backup_database(tmp_path / "backups" / "shield-1.db",
                                  limits=BackupLimits(max_seconds=0.3, grace_seconds=0.3))
        ck = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        alive = [t.name for t in threading.enumerate() if t.name == "shield-backup-copy"]
    finally:
        gate.set()                                          # cleanup for the pre-R1 thread only
        for t in threading.enumerate():
            if t.name == "shield-backup-copy":
                t.join(10)
        writer.close()
        store.close()
    assert alive == []
    assert tuple(ck) == (0, 0, 0)


def test_rdc2_publication_never_replaces_a_file_that_appears_at_the_last_moment(tmp_path, monkeypatch):
    """Codex §7. Pre-R1: check-then-os.rename replaced the sentinel and reported success."""
    store = make_store(tmp_path)
    sentinel = b"LAST-KNOWN-GOOD-SENTINEL"

    def plant(dfd, name):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
        os.write(fd, sentinel)
        os.close(fd)

    real_rename = os.rename

    def os_rename(src, dst, *a, src_dir_fd=None, dst_dir_fd=None, **k):
        if str(src).endswith(".partial") and dst_dir_fd is not None:
            plant(dst_dir_fd, dst)
        return real_rename(src, dst, *a, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, **k)

    monkeypatch.setattr(store_mod.os, "rename", os_rename)
    if hasattr(backup_mod, "rename_noreplace"):
        real_nr = backup_mod.rename_noreplace

        def nr(src_dfd, src, dst_dfd, dst):
            if src.endswith(".partial"):
                plant(dst_dfd, dst)
            return real_nr(src_dfd, src, dst_dfd, dst)

        monkeypatch.setattr(backup_mod, "rename_noreplace", nr)
    if hasattr(backup_mod, "_publish"):
        # Task 082-C-R2: the backup is published by its worker; plant the sentinel there.
        from tests.test_t082c_backup_copy import publication_fault
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(plant="sentinel"))
    target = tmp_path / "backups" / "shield-2.db"
    try:
        store.backup_database(target, limits=limits())
        published = True
    except BackupError:
        published = False
    monkeypatch.undo()
    store.close()
    assert target.read_bytes() == sentinel
    assert not published


def test_rdc3_verification_gets_no_time_beyond_the_deadline():
    """Codex §6. Pre-R1: `max(deadline, time.monotonic() + 1.0)` extended verification."""
    import inspect
    source = inspect.getsource(Store)
    assert "max(deadline" not in source


def test_rdc4_the_scheduled_backup_waits_for_idleness(tmp_path, monkeypatch):
    """Codex §10. Without an idle signal the scheduled backup must not run. Pre-R1: it runs."""
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = {"n": 0}
    monkeypatch.setattr(store, "create_backup", lambda *a, **k: calls.__setitem__("n", calls["n"] + 1) or
                        {"family": "daily", "status": "published", "report": {}})
    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))

    async def stop(delay, result=None):
        raise asyncio.CancelledError

    monkeypatch.setattr(agent.asyncio, "sleep", stop)

    async def scenario():
        try:
            await agent.maintenance_loop(store, Bus(max_queue_size=8))
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    store.close()
    assert calls["n"] == 0


def test_rdc5_a_blocked_restore_cannot_hang_start_up(tmp_path):
    """Codex §11. Pre-R1: the candidate integrity_check ran in-process with no bound."""
    from tests.test_health_recovery import _corrupt_region
    from tests.test_t082c_quarantine_recovery import corrupt_db

    path = corrupt_db(tmp_path, rows=4000, backup=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)
    script = textwrap.dedent(f"""
        import sqlite3, time
        from pathlib import Path
        from shield.agent import backup as b
        from shield.agent import store as m
        if hasattr(b, "WORKER_PREAMBLE"):
            b.WORKER_PREAMBLE = {BLOCK_WORKER.replace('".partial" not in str(t)', '"shield-1.db" in str(t)')!r}
        real = sqlite3.connect
        def c(t, *a, **k):
            conn = real(t, *a, **k)
            if "mode=ro" in str(t) and "shield-1.db" in str(t):
                conn.set_progress_handler(lambda: (time.sleep(3600), 0)[1], 1000)
            return conn
        m.sqlite3.connect = c
        s = m.Store(Path({str(path)!r}), recover_corrupt=True, allow_migration=True, defer_integrity=False)
        print("STARTED", s.recovery.get("outcome"))
    """)
    env = {**os.environ, "PYTHONPATH": str(ROOT), "SHIELD_RECOVERY_MAX_SECONDS": "2",
           "SHIELD_BACKUP_GRACE_SECONDS": "0.5"}
    try:
        proc = subprocess.run([sys.executable, "-c", script], cwd=ROOT, env=env, capture_output=True, timeout=30)
        hung = False
    except subprocess.TimeoutExpired:
        hung = True
    assert not hung, "start-up recovery did not finish within 30 s"
    assert b"STARTED salvaged" in proc.stdout, proc.stderr.decode()[-500:]


def test_rdc6_a_partial_quarantine_move_is_reported_truthfully(tmp_path, monkeypatch):
    """Codex §12. Pre-R1: after the main file moved, the error claimed nothing was renamed."""
    from tests.test_t082c_quarantine_recovery import corrupt_db

    path = corrupt_db(tmp_path)
    real_recover = Store._recover_corrupt_database

    def with_sidecars(self, reason):
        for suffix in ("-wal", "-shm"):
            Path(str(path) + suffix).write_bytes(b"\0" * 64)
        return real_recover(self, reason)

    monkeypatch.setattr(Store, "_recover_corrupt_database", with_sidecars)
    real_rename = os.rename

    def os_rename(src, dst, *a, **k):
        if str(src) == "shield.db-wal" or str(src).endswith("/shield.db-wal"):
            raise OSError(5, "Input/output error")
        return real_rename(src, dst, *a, **k)

    monkeypatch.setattr(store_mod.os, "rename", os_rename)
    if hasattr(backup_mod, "rename_noreplace"):
        real_nr = backup_mod.rename_noreplace

        def nr(src_dfd, src, dst_dfd, dst):
            if src == "shield.db-wal":
                raise OSError(5, "Input/output error")
            return real_nr(src_dfd, src, dst_dfd, dst)

        monkeypatch.setattr(backup_mod, "rename_noreplace", nr)
    with pytest.raises(store_mod.DatabaseUnavailableError) as raised:
        Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    monkeypatch.undo()
    assert not path.exists()                                          # the main file DID move
    assert "moved ['shield.db']" in str(raised.value)


def test_rdc7_a_live_partial_of_another_process_is_never_deleted(tmp_path):
    """Codex §9. Another process created a partial BEFORE this Store opened and still owns
    it (holding the directory lock, as every R1 operation does). Pre-R1: age decided."""
    backups = tmp_path / "backups"
    backups.mkdir(parents=True)
    partial = backups / "shield-50.db.0123456789abcdef.partial"
    script = textwrap.dedent(f"""
        import fcntl, os, sys, time
        lock = os.open({str(backups / '.shield-backup.lock')!r}, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        f = open({str(partial)!r}, "wb"); f.write(b"live copy in progress"); f.flush()
        print("READY", flush=True)
        sys.stdin.read()
    """)
    owner = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    owner.stdout.readline()
    time.sleep(1.1)
    store = make_store(tmp_path)                                      # opened AFTER the partial
    try:
        try:
            store.backup_database(backups / "shield-51.db", limits=limits())
        except BackupError:
            pass
        store.prune_backups(3)
    finally:
        owner.stdin.close()
        owner.wait(10)
        store.close()
    assert partial.exists() and partial.read_bytes() == b"live copy in progress"
