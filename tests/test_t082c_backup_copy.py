"""Task 082-C: bounded backup copy, reader release, atomic publication, filesystem safety.

Design: SHIELD_TASK082_BACKUP_QUARANTINE_DESIGN.md §2. Every database is a bounded
disposable file under `tmp_path` (about 12 MB). A slow copy is produced deterministically
with a SQLite progress handler on the read-only source connection (no large fixture).

Task 082-C-R1: the copy runs in a supervised CHILD PROCESS, so behaviour is injected into
the worker through `backup.WORKER_PREAMBLE` (a module constant executed by the worker
before its operation; empty in production), no longer by patching sqlite3 in the parent.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError, BackupLimits
from shield.agent.store import PublicationIndeterminateError, Store

PAD = "x" * 2000
REAL_CONNECT = sqlite3.connect


def make_store(tmp_path: Path, n: int = 3000) -> Store:
    store = Store(tmp_path / "shield.db", allow_migration=True)
    ts0 = time.time() - 3600
    for base in range(0, n, 1000):
        with store.conn:
            store.conn.executemany(
                "INSERT INTO events (ts, source, kind, data, event_id) VALUES (?, 'qa', 'k', ?, ?)",
                [(ts0 + i, PAD, f"ev-{i}") for i in range(base, min(base + 1000, n))])
    store.checkpoint_wal("TRUNCATE")
    return store


def limits(**overrides) -> BackupLimits:
    base: dict = {"max_seconds": 60.0, "grace_seconds": 2.0, "wal_ceiling_bytes": 512 * 2**20,
                  "poll_seconds": 0.01, "reserve_check_seconds": 0.05}
    base.update(overrides)
    return BackupLimits(**base)


def worker_preamble(*, delay: float = 0.0, every: int = 500, block: bool = False,
                    ignore_interrupt: bool = False, disk_full: bool = False, corrupt_copy: bool = False,
                    swap_copy: bool = False, trace: Path | None = None, pid_file: Path | None = None) -> str:
    """Worker-side test behaviour (runs in the child before the operation).

    delay/block: a progress handler on READ-ONLY SOURCE connections (the live DB or a
    recovery source) - `block` sleeps an hour, which `interrupt()` cannot break;
    ignore_interrupt: `Connection.interrupt()` does nothing; disk_full: VACUUM INTO raises
    SQLITE_FULL; corrupt_copy/swap_copy: damage or replace the partial just before it is
    verified; trace: every SQL statement of every worker connection -> JSON lines."""
    return f"""
import json, os, sqlite3, time, urllib.parse
_real = sqlite3.connect
if {str(pid_file) if pid_file else ''!r}:
    open({str(pid_file) if pid_file else ''!r}, "w").write(str(os.getpid()))
class _C(sqlite3.Connection):
    def interrupt(self):
        if not {ignore_interrupt!r}:
            super().interrupt()
    def execute(self, sql, *args):
        if {disk_full!r} and sql.startswith("VACUUM INTO"):
            raise sqlite3.OperationalError("database or disk is full")
        return super().execute(sql, *args)
def _path(t):
    s = str(t)
    return urllib.parse.unquote(s[5:].split("?")[0]) if s.startswith("file:") else s
def _c(t, *a, **k):
    s = str(t)
    if s.endswith(".partial?mode=ro") and {corrupt_copy!r}:
        fd = os.open(_path(t), os.O_RDWR); os.pwrite(fd, b"\\xff" * 4096 * 8, 4096 * 2); os.close(fd)
    if s.endswith(".partial?mode=ro") and {swap_copy!r}:
        p = _path(t); os.rename(p, p + ".moved")
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, b"attacker"); os.close(fd)
    k["factory"] = _C
    c = _real(t, *a, **k)
    if {str(trace) if trace else ''!r}:
        c.set_trace_callback(lambda q, s=s: open({str(trace) if trace else ''!r}, "a").write(json.dumps([s, q]) + "\\n"))
    if "mode=ro" in s and ".partial" not in s:
        if {block!r}:
            def _block():
                if {str(pid_file) if pid_file else ''!r}:
                    open({str(pid_file) if pid_file else ''!r} + ".blocked", "w").write("1")
                time.sleep(3600)
                return 0
            c.set_progress_handler(_block, 1000)
        elif {delay!r}:
            c.set_progress_handler(lambda: (time.sleep({delay!r}), 0)[1], {every!r})
    return c
sqlite3.connect = _c
"""


def managed_backups_dir(backups: Path) -> Path:
    """Task 082-C-R4: an ESTABLISHED, managed backup directory - created with a valid (empty)
    verification record. Files placed in it without a record are the approved legacy
    boundary inside managed storage. A directory holding recognized backups but NO record
    (and no baseline) has undetermined provenance and is never pruned or written."""
    backups.mkdir(parents=True, exist_ok=True)
    record = backups / backup_mod.MANIFEST_NAME
    if not record.exists():
        record.write_bytes(b'{"entries": {}, "version": 1}')
        os.chmod(record, 0o600)
    return backups


def register_backups(backups: Path) -> None:
    """Task 082-C-R5 fixture: give every recognized backup file present a VERIFIED identity
    record (dev, inode, size, mtime) - modelling copies that really were registered. A record
    that does not list a recognized file (an empty or partial record) is NOT provenance: such
    files are unresolved (`unmatched`) and suspend pruning; that is tested as such."""
    managed_backups_dir(backups)
    record = backups / backup_mod.MANIFEST_NAME
    entries = json.loads(record.read_text())["entries"]
    for p in backups.iterdir():
        family = backup_mod.family_of(p.name)[0]
        if family and p.is_file() and not p.is_symlink():
            st = p.stat()
            entries[p.name] = {"family": family, "state": "verified", "integrity": "ok", "verified_ts": time.time(),
                               "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    record.write_text(json.dumps({"version": 1, "entries": entries}, sort_keys=True))
    os.chmod(record, 0o600)


def publication_fault(*, fsync_fails: str | None = None, plant: str | None = None, side_file: Path | None = None,
                      renameat2: str | None = None) -> str:
    """Task 082-C-R2: the publication runs IN THE WORKER, so publication faults are injected
    there (worker-side `os.fsync`, `backup.rename_noreplace`, `backup._RENAMEAT2`).

    fsync_fails: "file" (the verified copy) or "dir" (the backup directory, after the rename -
    Task 082-C-R2F: the pending record before the rename fsyncs the directory too) -> EIO; plant: "sentinel" | "directory" | "symlink:<target>" created at the destination
    immediately before the real no-replace rename (its inode -> `side_file` as JSON);
    renameat2: "missing" (no symbol) or "einval" (the filesystem refuses the flag)."""
    return f"""
import ctypes, errno, json, os, stat
import shield.agent.backup as _b
_FAIL, _PLANT, _SIDE, _R2 = {fsync_fails!r}, {plant!r}, {str(side_file) if side_file else None!r}, {renameat2!r}
_real_fsync = os.fsync
def _fsync(fd):
    st = os.fstat(fd)
    if (_FAIL == "file" and stat.S_ISREG(st.st_mode) and st.st_size > 100000) or (
            _FAIL == "dir" and stat.S_ISDIR(st.st_mode) and _RENAMED):
        raise OSError(errno.EIO, "Input/output error")
    return _real_fsync(fd)
os.fsync = _fsync
_RENAMED = []
_real_stage = _b._stage
def _stage_hook(name):
    if name == "after_rename":
        _RENAMED.append(name)
    return _real_stage(name)
_b._stage = _stage_hook
_real_rename = _b.rename_noreplace
def _rename(src_dfd, src, dst_dfd, dst):
    if _PLANT and src.endswith(".partial"):
        if _PLANT == "sentinel":
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dst_dfd)
            os.write(fd, b"LAST-KNOWN-GOOD-SENTINEL"); os.close(fd)
        elif _PLANT == "directory":
            os.mkdir(dst, dir_fd=dst_dfd)
        else:
            os.symlink(_PLANT.split(":", 1)[1], dst, dir_fd=dst_dfd)
        if _SIDE:
            open(_SIDE, "w").write(json.dumps(
                {{"dst": dst, "ino": os.stat(dst, dir_fd=dst_dfd, follow_symlinks=False).st_ino}}))
    return _real_rename(src_dfd, src, dst_dfd, dst)
_b.rename_noreplace = _rename
if _R2 == "missing":
    _b._RENAMEAT2 = None
elif _R2 == "einval":
    def _einval(*a):
        ctypes.set_errno(errno.EINVAL)
        return -1
    _b._RENAMEAT2 = _einval
"""


def slow_source(monkeypatch, delay: float = 0.002, every: int = 500, **behaviour) -> None:
    """Make the worker's read-only SOURCE connection slow (and/or other `worker_preamble`
    behaviour) - the copy itself is unchanged real SQLite work."""
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(delay=delay, every=every, **behaviour))


def backups_listing(tmp_path: Path) -> dict[str, int]:
    d = tmp_path / "backups"
    return {p.name: p.lstat().st_size for p in d.iterdir()} if d.is_dir() else {}


class Writer:
    def __init__(self, path: Path):
        self.path, self.stop, self.rows = path, threading.Event(), 0
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        conn = REAL_CONNECT(self.path, timeout=5)
        while not self.stop.is_set():
            conn.execute("INSERT INTO events (ts, source, kind, data) VALUES (?, 'w', 'k', ?)", (time.time(), PAD))
            conn.commit()
            self.rows += 1
            time.sleep(0.0005)
        conn.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(10)


# ---------------------------------------------------------------- correctness


def test_successful_copy_is_verified_private_and_published(tmp_path):
    store = make_store(tmp_path)
    target = tmp_path / "backups" / "shield-100.db"
    path = store.backup_database(target, limits=limits())
    report = store.last_backup_report
    store.close()
    assert path == target and target.exists()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert report["copy"]["outcome"] == "completed" and report["verify"]["rows"] == ["ok"]
    assert report["published"] is True and report["durable"] is True and report["manifest"] == "recorded"
    copy = REAL_CONNECT(target)
    assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert copy.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3000
    assert copy.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    copy.close()
    names = backups_listing(tmp_path)
    assert set(names) == {"shield-100.db", backup_mod.MANIFEST_NAME, backup_mod.LOCK_NAME}  # no partial
    assert report["worker"]["reaped"] is True and report["worker"]["returncode"] == 0
    assert report["worker"]["killed"] is False
    manifest = json.loads((tmp_path / "backups" / backup_mod.MANIFEST_NAME).read_text())
    st = target.stat()
    assert manifest["entries"]["shield-100.db"]["ino"] == st.st_ino
    assert manifest["entries"]["shield-100.db"]["integrity"] == "ok"


def test_snapshot_is_consistent_under_a_concurrent_writer(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.001)
    with Writer(store.path) as writer:
        time.sleep(0.05)
        store.backup_database(tmp_path / "backups" / "shield-101.db", limits=limits())
        written_during = writer.rows
    copy = REAL_CONNECT(tmp_path / "backups" / "shield-101.db")
    copied = copy.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    ok = copy.execute("PRAGMA integrity_check").fetchone()[0]
    ids = copy.execute("SELECT MIN(id), MAX(id), COUNT(*) FROM events").fetchone()
    copy.close()
    store.close()
    assert ok == "ok" and written_during > 0
    assert 3000 <= copied <= 3000 + written_during
    assert ids[2] == ids[1] - ids[0] + 1                       # one snapshot: no holes


def test_the_copy_never_takes_the_shared_store_lock(tmp_path):
    store = make_store(tmp_path)
    held, release, finished = threading.Event(), threading.Event(), threading.Event()

    def holder():
        with store.conn.locked():
            held.set()
            release.wait(10)

    t = threading.Thread(target=holder)
    t.start()
    held.wait(5)
    def copy_only():
        store.backup_database(tmp_path / "backups" / "shield-102.db", limits=limits())
        finished.set()

    worker = threading.Thread(target=copy_only)
    worker.start()
    completed_while_locked = finished.wait(10)
    release.set()
    worker.join(10)
    t.join(5)
    store.close()
    assert completed_while_locked, "the copy waited for the shared Store lock"
    assert (tmp_path / "backups" / "shield-102.db").exists()


def test_integrity_check_runs_on_the_copy_never_on_the_live_database(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    trace = tmp_path / "worker-trace.jsonl"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(trace=trace))
    store.backup_database(tmp_path / "backups" / "shield-103.db", limits=limits())
    store.close()
    log = [json.loads(line) for line in trace.read_text().splitlines()]
    checks = [t for t, sql in log if "integrity_check" in sql or "quick_check" in sql]
    assert checks and all("/proc/self/fd/" in t and t.endswith(".partial?mode=ro") for t in checks)
    assert not any("VACUUM" in sql and "INTO" not in sql for _, sql in log)          # no full VACUUM
    vacuum_into = [t for t, sql in log if sql.startswith("VACUUM INTO")]
    assert vacuum_into and all(t.startswith("file:") and t.endswith("/shield.db?mode=ro") for t in vacuum_into)


# ---------------------------------------------------------------- hard bounds


def test_deadline_abort_releases_the_reader_and_publishes_nothing(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005)
    started = time.monotonic()
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-104.db", limits=limits(max_seconds=0.3))
    took = time.monotonic() - started
    copy = store.last_backup_report["copy"]
    ck = store.checkpoint_wal("TRUNCATE")
    store.close()
    worker = store.last_backup_report["worker"]
    assert raised.value.outcome == "aborted_deadline"
    assert copy["interrupt_latency_s"] is not None and copy["interrupt_latency_s"] < 2.0
    assert copy["reader_released"] is True and took < 0.3 + 2.0 + 1.0
    assert worker["reaped"] is True and not os.path.exists(f"/proc/{worker['pid']}")
    assert ck["busy"] == 0                                              # no persistent WAL pin
    assert set(backups_listing(tmp_path)) == {backup_mod.LOCK_NAME}      # no partial, no final


def test_wal_ceiling_abort(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005)
    with Writer(store.path):
        with pytest.raises(BackupError) as raised:
            store.backup_database(tmp_path / "backups" / "shield-105.db",
                                  limits=limits(wal_ceiling_bytes=256 * 1024))
    report = store.last_backup_report
    ck = store.checkpoint_wal("TRUNCATE")
    wal_after = Path(str(store.path) + "-wal").stat().st_size
    store.close()
    assert raised.value.outcome == "aborted_wal_ceiling"
    assert report["copy"]["wal_peak_bytes"] >= 256 * 1024
    assert report["copy"]["reader_released"] is True
    assert ck["busy"] == 0 and wal_after == 0                           # the pin is gone
    assert not any(n.endswith(".partial") for n in backups_listing(tmp_path))
    assert "shield-105.db" not in backups_listing(tmp_path)


def test_unknown_wal_during_the_copy_aborts(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005)
    monkeypatch.setattr(backup_mod, "_wal_size", lambda path: None)
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-106.db", limits=limits())
    store.close()
    assert raised.value.outcome == "aborted_wal_unknown"


def test_shutdown_cancellation_interrupts_promptly(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005)
    threading.Timer(0.2, store.cancel_backups).start()
    started = time.monotonic()
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-107.db", limits=limits())
    took = time.monotonic() - started
    report = store.last_backup_report
    with pytest.raises(BackupError) as again:                          # no new copy after shutdown
        store.backup_database(tmp_path / "backups" / "shield-108.db", limits=limits())
    store.close()
    assert raised.value.outcome == "aborted_shutdown" and took < 2.0
    assert report["copy"]["reader_released"] is True
    assert again.value.outcome == "aborted_shutdown"
    assert set(backups_listing(tmp_path)) == {backup_mod.LOCK_NAME}


def test_an_ignored_interrupt_is_never_accepted_even_if_the_copy_then_finishes(tmp_path, monkeypatch):
    """The worker ignores the graceful cancel but finishes inside the grace period: the
    deadline was still exceeded, so nothing is published."""
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005, ignore_interrupt=True)       # ~0.8 s copy
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-120.db",
                              limits=limits(max_seconds=0.2, grace_seconds=3.0))
    worker = store.last_backup_report["worker"]
    store.close()
    assert raised.value.outcome == "aborted_deadline"
    assert worker["reaped"] is True
    assert "shield-120.db" not in backups_listing(tmp_path)


def test_unresponsive_worker_is_killed_reaped_and_releases_the_reader(tmp_path, monkeypatch):
    """Task 082-C-R1 (Codex §5): the source reader is held by a callback that `interrupt()`
    cannot break, for an hour. Before R1 the thread stayed alive and TRUNCATE stayed BUSY.
    Now the worker is SIGKILLed after the grace period and reaped: the reader is gone."""
    store = make_store(tmp_path)
    writer = REAL_CONNECT(store.path)
    for _ in range(20):
        writer.execute("INSERT INTO events (ts, source, kind, data) VALUES (?, 'w', 'k', ?)", (time.time(), PAD))
        writer.commit()
    pid_file = tmp_path / "worker.pid"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(block=True, pid_file=pid_file))
    started = time.monotonic()
    with pytest.raises(BackupError) as raised:
        # Task 082-C-R2: 3 s (was 0.3 s) so the worker reaches its block even when its start-up
        # stalls (~0.8 s seen under load); a cancel before the block is honoured gracefully.
        store.backup_database(tmp_path / "backups" / "shield-109.db",
                              limits=limits(max_seconds=3, grace_seconds=0.3))
    took = time.monotonic() - started
    worker = store.last_backup_report["worker"]
    ck = writer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    again = store.backup_database(tmp_path / "backups" / "shield-110.db", limits=limits())
    writer.close()
    store.close()
    assert raised.value.outcome == "aborted_deadline"
    assert Path(str(pid_file) + ".blocked").exists()                   # the reader really was held
    assert worker["killed"] is True and worker["reaped"] is True and worker["returncode"] == -9
    assert not os.path.exists(f"/proc/{worker['pid']}")
    assert tuple(ck) == (0, 0, 0)                                      # the snapshot is released
    assert took < 3 + 0.3 + 0.3 + 1.0                                   # deadline + grace + reap
    assert again.exists() and "shield-109.db" not in backups_listing(tmp_path)


def test_an_unreapable_worker_is_kept_and_disables_backups(tmp_path, monkeypatch):
    """If even SIGKILL cannot be reaped (uninterruptible kernel I/O), the handle is KEPT,
    the outcome is `worker_unkillable`, and no further backup starts."""
    store = make_store(tmp_path)
    slow_source(monkeypatch, block=True)
    monkeypatch.setattr(backup_mod, "_reap", lambda proc, result, wait_s: None)
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-121.db",
                              limits=limits(max_seconds=0.2, grace_seconds=0.2))
    with pytest.raises(BackupError) as disabled:
        store.backup_database(tmp_path / "backups" / "shield-122.db", limits=limits())
    kept = list(store._stuck_workers)
    for proc in kept:                                                  # test cleanup only
        proc.kill()
        proc.wait(10)
    store.close()
    assert raised.value.outcome == "worker_unkillable" and raised.value.info["reader_released"] is False
    assert len(kept) == 1
    assert disabled.value.outcome == "skipped_disabled"


# ---------------------------------------------------------------- failures publish nothing


def test_enospc_during_the_copy_is_failed_enospc_not_corruption(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits())
    slow_source(monkeypatch, delay=0, disk_full=True)
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-111.db", limits=limits())
    marker = Store.corruption_suspected(store.path)
    store.close()
    assert raised.value.outcome == "failed_enospc"
    assert not marker
    assert set(backups_listing(tmp_path)) == {"shield-1.db", backup_mod.MANIFEST_NAME, backup_mod.LOCK_NAME}


def test_reserve_drop_during_the_copy_aborts(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0.005)
    real = os.fstatvfs
    calls = {"n": 0}

    class Vfs:
        def __init__(self, free):
            self.f_bavail, self.f_frsize, self.f_blocks = free // 4096, 4096, (200 * 2**30) // 4096

    def fake(fd):
        calls["n"] += 1
        return Vfs(100 * 2**30 if calls["n"] == 1 else 1 * 2**30)      # preflight ok, then low

    monkeypatch.setattr(os, "fstatvfs", fake)
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-112.db", limits=limits())
    monkeypatch.setattr(os, "fstatvfs", real)
    store.close()
    assert raised.value.outcome == "aborted_reserve"
    assert set(backups_listing(tmp_path)) == {backup_mod.LOCK_NAME}


def test_failed_integrity_copy_is_quarantined_not_published(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0, corrupt_copy=True)               # damage the COPY before verify
    outcome = store.create_backup("daily", limits=limits())
    live_ok = REAL_CONNECT(store.path).execute("PRAGMA quick_check").fetchone()[0]
    integrity = store.integrity_health()
    store.close()
    names = backups_listing(tmp_path)
    assert outcome["status"] == "failed_integrity"
    assert outcome["quarantined"].endswith(".failed-integrity") and outcome["quarantined"] in names
    assert not any(n.startswith("shield-") and n.endswith(".db") for n in names)
    assert not any(n.endswith(".partial") for n in names)
    assert live_ok == "ok"                                              # the live DB was not touched
    assert integrity[0] == "failed"


def test_directory_fsync_failure_is_indeterminate_and_keeps_the_file(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    # Task 082-C-R2: the directory fsync after the rename runs in the worker.
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(fsync_fails="dir"))
    target = tmp_path / "backups" / "shield-113.db"
    with pytest.raises(PublicationIndeterminateError):
        store.backup_database(target, limits=limits())
    store.close()
    assert target.exists()                          # possibly published: never deleted


def test_create_backup_maps_indeterminate_to_unknown_health(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    store = make_store(tmp_path)
    # Task 082-C-R2: the directory fsync after the rename runs in the worker.
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(fsync_fails="dir"))
    outcome = store.create_backup("daily", limits=limits())
    import asyncio

    from shield.agent.bus import Bus
    asyncio.run(agent.publish_backup_outcome(store, Bus(max_queue_size=8), outcome))
    row = {h["metric"]: h for h in store.system_health()}["last_backup"]
    store.close()
    assert outcome["status"] == "indeterminate" and row["state"] == "unknown"


def test_an_existing_final_name_is_never_replaced(tmp_path):
    store = make_store(tmp_path)
    managed_backups_dir(tmp_path / "backups")                       # R4: established storage
    existing = tmp_path / "backups" / "shield-114.db"
    existing.write_bytes(b"operator copy")
    with pytest.raises(BackupError) as raised:
        store.backup_database(existing, limits=limits())
    store.close()
    assert raised.value.outcome == "failed_destination_exists" and existing.read_bytes() == b"operator copy"


# ---------------------------------------------------------------- filesystem security


def test_symlinked_backup_directory_is_refused(tmp_path):
    store = make_store(tmp_path)
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    os.symlink(outside, tmp_path / "backups")
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "refused_unsafe"
    assert list(outside.iterdir()) == []


def test_world_writable_backup_directory_is_refused(tmp_path):
    store = make_store(tmp_path)
    (tmp_path / "backups").mkdir()
    os.chmod(tmp_path / "backups", 0o777)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "refused_unsafe" and "world-writable" in outcome["detail"]
    assert backups_listing(tmp_path) == {}                             # not even the lock file


def test_destination_outside_the_state_root_is_refused(tmp_path):
    store = make_store(tmp_path / "state")
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "elsewhere" / "shield-1.db", limits=limits())
    store.close()
    assert raised.value.outcome == "refused_unsafe" and not (tmp_path / "elsewhere").exists()


def test_partial_replaced_during_the_copy_is_not_published_or_deleted(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    slow_source(monkeypatch, delay=0, swap_copy=True)                  # replace the partial before verify
    outcome = store.create_backup("daily", limits=limits())
    partial = store.last_backup_report["partial"]
    store.close()
    names = backups_listing(tmp_path)
    assert outcome["status"] == "refused_unsafe"
    assert partial in names and partial + ".moved" in names           # neither removed
    assert not any(n.startswith("shield-") and n.endswith(".db") for n in names)    # nothing published


def test_unlink_refuses_an_object_changed_since_inspection(tmp_path):
    d = tmp_path / "b"
    d.mkdir()
    (d / "shield-1.db").write_bytes(b"a" * 10)
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        entry = next(e for e in backup_mod.inventory(dfd) if e.name == "shield-1.db")
        (d / "shield-1.db").write_bytes(b"b" * 20)                       # replaced after inspection
        assert backup_mod.unlink_if_unchanged(dfd, entry) == "changed_since_inspection"
        os.unlink(d / "shield-1.db")
        os.symlink(tmp_path / "victim", d / "shield-1.db")
        (tmp_path / "victim").write_bytes(b"keep")
        assert backup_mod.unlink_if_unchanged(dfd, entry) == "changed_since_inspection"
    finally:
        os.close(dfd)
    assert (tmp_path / "victim").read_bytes() == b"keep"


def test_partial_cleanup_never_follows_symlinks_or_touches_unrelated_files(tmp_path):
    store = make_store(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    victim = tmp_path / "victim.db"
    victim.write_bytes(b"keep me")
    os.symlink(victim, backups / "shield-5.db.0123456789abcdef.partial")
    (backups / "notes.txt").write_text("operator notes")
    old = time.time() - 3600
    for name in ("shield-6.db.0123456789abcdef.partial", "shield-6.db.0123456789abcdef.partial-journal"):
        (backups / name).write_bytes(b"x")                            # a killed copy and its journal
        os.utime(backups / name, (old, old))
    store.backup_database(backups / "shield-115.db", limits=limits())
    report = store.last_backup_report
    store.close()
    names = backups_listing(tmp_path)
    assert victim.read_bytes() == b"keep me"
    assert "shield-5.db.0123456789abcdef.partial" in names               # symlink: unmanaged, untouched
    assert names.get("notes.txt") == len("operator notes")
    assert sorted(report["stale_partials_removed"]) == ["shield-6.db.0123456789abcdef.partial",
                                                        "shield-6.db.0123456789abcdef.partial-journal"]


def test_a_partial_owned_by_a_live_operation_is_never_removed(tmp_path):
    """Task 082-C-R1: ownership is the directory lock, not age. While another operation
    holds it (here: a separate open file description, as another process would), nothing
    is deleted; the partial is only reported. Once the owner is gone, it is stale."""
    import fcntl

    store = make_store(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    live_partial = backups / "shield-7.db.fedcba9876543210.partial"
    live_partial.write_bytes(b"in progress")
    owner = os.open(backups / backup_mod.LOCK_NAME, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(owner, fcntl.LOCK_EX)
    with pytest.raises(BackupError) as busy:
        store.backup_database(backups / "shield-116.db", limits=limits())
    pruned = store.prune_backups(3)
    still_there = live_partial.exists()
    os.close(owner)                                                    # the owner is gone
    store.backup_database(backups / "shield-117.db", limits=limits())
    report = store.last_backup_report
    store.close()
    assert busy.value.outcome == "skipped_busy" and still_there
    assert "lock held" in pruned["skipped"] and live_partial.name in pruned["uncertain"]
    assert report["stale_partials_removed"] == [live_partial.name] and not live_partial.exists()
