"""Task 082-C defect controls: behaviour-level tests that use ONLY interfaces present before
and after Task 082-C (`Store`, `backup_database(destination)`, `prune_backups(keep)`, the
maintenance loop and corruption recovery). On the pre-082-C tree (Task 082-B commit
91f822b) each one fails on the defect itself, not on a missing API.
"""
from __future__ import annotations

import asyncio
import os
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from shield.agent import store as store_mod
from shield.agent.store import Store
from shield.common.models import Event

PAD = "x" * 2000
REAL_CONNECT = sqlite3.connect
NOT_PUBLISHED = (RuntimeError, OSError)        # BackupError is a RuntimeError


def make_store(tmp_path: Path, n: int = 3000) -> Store:
    store = Store(tmp_path / "shield.db", allow_migration=True)
    for base in range(0, n, 1000):
        with store.conn:
            store.conn.executemany("INSERT INTO events (ts, source, kind, data) VALUES (?, 'qa', 'k', ?)",
                                   [(time.time(), PAD) for _ in range(base, min(base + 1000, n))])
    store.checkpoint_wal("TRUNCATE")
    return store


def slow_reads(monkeypatch, delay: float) -> None:
    from shield.agent import backup as backup_mod_or_none

    if hasattr(backup_mod_or_none, "WORKER_PREAMBLE"):
        # Task 082-C-R1 tree: the copy runs in a worker process; slow it there.
        from tests.test_t082c_backup_copy import worker_preamble
        monkeypatch.setattr(backup_mod_or_none, "WORKER_PREAMBLE", worker_preamble(delay=delay))

    def connect(target, *args, **kwargs):
        conn = REAL_CONNECT(target, *args, **kwargs)
        if isinstance(target, str) and target.startswith("file:") and "mode=ro" in target \
                and "/proc/self/fd/" not in target:
            conn.set_progress_handler(lambda: (time.sleep(delay), 0)[1], 500)
        return conn

    monkeypatch.setattr(store_mod.sqlite3, "connect", connect)


def test_dc1_a_slow_copy_is_stopped_at_its_deadline(tmp_path, monkeypatch):
    """Pre-082-C: a single-step copy with no deadline runs as long as it takes (~3 s here)."""
    store = make_store(tmp_path)
    monkeypatch.setenv("SHIELD_BACKUP_MAX_SECONDS", "1")
    slow_reads(monkeypatch, 0.02)
    started = time.monotonic()
    with pytest.raises(NOT_PUBLISHED):
        store.backup_database(tmp_path / "backups" / "shield-1.db")
    took = time.monotonic() - started
    store.close()
    assert took < 2.5
    assert not (tmp_path / "backups" / "shield-1.db").exists()


def test_dc2_a_copy_is_stopped_when_the_wal_reaches_the_ceiling(tmp_path, monkeypatch):
    """Pre-082-C: the copy holds its snapshot while the WAL grows without limit."""
    store = make_store(tmp_path)
    monkeypatch.setenv("SHIELD_WAL_WARN_MB", "1")
    slow_reads(monkeypatch, 0.01)
    stop = threading.Event()

    def writer():
        conn = REAL_CONNECT(store.path, timeout=5)
        while not stop.is_set():
            conn.execute("INSERT INTO events (ts, source, kind, data) VALUES (?, 'w', 'k', ?)", (time.time(), PAD))
            conn.commit()
        conn.close()

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    try:
        with pytest.raises(NOT_PUBLISHED):
            store.backup_database(tmp_path / "backups" / "shield-2.db")
    finally:
        stop.set()
        thread.join(10)
    store.close()


def test_dc3_manual_and_pre_migration_families_are_bounded(tmp_path):
    """Pre-082-C: `shield-manual-*` and `shield-pre-migration-*` were never pruned."""
    store = Store(tmp_path / "shield.db", allow_migration=True)
    backups = tmp_path / "backups"
    backups.mkdir()
    for ts in range(1, 11):
        (backups / f"shield-manual-{ts}.db").write_bytes(b"\0" * 1000)
        (backups / f"shield-pre-migration-v9-{ts}.db").write_bytes(b"\0" * 1000)
    _register_backups(backups)                    # Task 082-C-R5: registered (managed) copies
    store.prune_backups(3)
    names = [p.name for p in backups.iterdir()]
    store.close()
    assert sum(n.startswith("shield-manual-") for n in names) == 3
    assert sum(n.startswith("shield-pre-migration-") for n in names) == 2


def test_dc4_maintenance_never_reads_the_whole_live_database(tmp_path, monkeypatch):
    """Pre-082-C: a daily full `integrity_check` of the LIVE database ran in maintenance."""
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    store = Store(tmp_path / "shield.db", allow_migration=True)
    live_reads = []
    monkeypatch.setattr(store, "integrity_status", lambda **k: live_reads.append(k) or ("ok", "ok"))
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
    assert live_reads == []


def _corrupt(tmp_path: Path) -> Path:
    from tests.test_health_recovery import _corrupt_region

    path = tmp_path / "shield.db"
    store = Store(path, allow_migration=True)
    for i in range(3000):
        store.insert_event(Event(1000.0 + i, "journal", "test", {"i": i, "pad": "p" * 200}))
    store.conn.commit()
    store.close()
    _corrupt_region(path, seed=3, patches=12, start=0.6, stop=1.0)
    return path


def test_dc5_a_salvaged_recovery_database_is_incremental(tmp_path):
    """Pre-082-C: the salvage destination was a plain new file -> auto_vacuum=NONE."""
    path = _corrupt(tmp_path)
    store = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    store.close()
    conn = REAL_CONNECT(path)
    mode = conn.execute("PRAGMA auto_vacuum").fetchone()[0]
    conn.close()
    assert mode == 2


def test_dc6_recovery_checks_the_free_space_reserve_first(tmp_path, monkeypatch):
    """Pre-082-C: salvage and restore allocated new bytes without any reserve check."""
    path = _corrupt(tmp_path)

    class Vfs:
        f_frsize, f_blocks, f_bavail = 4096, (100 * 2**30) // 4096, (1 * 2**30) // 4096

    monkeypatch.setattr(os, "fstatvfs", lambda fd: Vfs())
    monkeypatch.setattr(os, "statvfs", lambda p: Vfs())
    with pytest.raises(store_mod.DatabaseUnavailableError):
        Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    assert path.exists() and not any(".corrupt." in p.name for p in tmp_path.iterdir())


def test_dc7_a_symlinked_backup_directory_is_never_written_through(tmp_path):
    """Pre-082-C: `destination.parent.resolve()` followed the symlink and wrote outside."""
    store = make_store(tmp_path, n=200)
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    os.symlink(outside, tmp_path / "backups")
    try:
        store.backup_database(tmp_path / "backups" / "shield-3.db")
    except NOT_PUBLISHED:
        pass
    store.close()
    assert list(outside.iterdir()) == []


def _register_backups(backups):
    """Task 082-C-R5 fixture: a verified identity record (dev, inode, size, mtime) for every
    recognized backup present - copies that really were registered. An empty or partial
    record over existing backups is NOT provenance (they would be unresolved: `unmatched`)."""
    import json
    import re as _re
    entries = {}
    for p in backups.iterdir():
        if _re.fullmatch(r"shield-(?:manual-|pre-upgrade-|pre-migration-v\d+-)?\d+\.db", p.name) and p.is_file():
            st = p.stat()
            entries[p.name] = {"state": "verified", "integrity": "ok", "dev": st.st_dev, "ino": st.st_ino,
                               "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    record = backups / ".shield-backup-verified.json"
    record.write_text(json.dumps({"version": 1, "entries": entries}))
    os.chmod(record, 0o600)
