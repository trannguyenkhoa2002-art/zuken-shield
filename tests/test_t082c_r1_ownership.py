"""Task 082-C-R1: cross-process ownership of backup partials and their journals.

Ownership is the exclusive `flock` on `backups/.shield-backup.lock`, held by every backup
or recovery operation while its partial exists and inherited by its worker process. Stale
cleanup runs only while holding it, and each unlink re-checks the inspected identity.
Age and name are never proof on their own.
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError
from tests.test_t082c_backup_copy import limits, make_store, worker_preamble

ROOT = Path(__file__).resolve().parents[1]


def start_other_backup(tmp_path: Path, pid_file: Path) -> subprocess.Popen:
    """A second, independent process running a backup whose worker blocks (holds the lock)."""
    preamble = worker_preamble(block=True, pid_file=pid_file)
    script = textwrap.dedent(f"""
        from pathlib import Path
        from shield.agent import backup as b
        from shield.agent.backup import BackupLimits
        from shield.agent.store import Store
        b.WORKER_PREAMBLE = {preamble!r}
        s = Store(Path({str(tmp_path / 'shield.db')!r}))
        s.backup_database(Path({str(tmp_path / 'backups' / 'shield-900.db')!r}),
                          limits=BackupLimits(max_seconds=3600, grace_seconds=5))
    """)
    proc = subprocess.Popen([sys.executable, "-c", script], cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    for _ in range(1000):
        if Path(str(pid_file) + ".blocked").exists():
            break
        time.sleep(0.01)
    return proc


def test_two_independent_backup_processes_never_touch_each_others_partial(tmp_path):
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits())    # lock file exists
    other = start_other_backup(tmp_path, tmp_path / "other.pid")
    try:
        partials = sorted(p.name for p in (tmp_path / "backups").glob("shield-900.db.*.partial"))
        with pytest.raises(BackupError) as busy:
            store.backup_database(tmp_path / "backups" / "shield-2.db", limits=limits())
        pruned = store.prune_backups(1)
        still = sorted(p.name for p in (tmp_path / "backups").glob("shield-900.db.*.partial"))
    finally:
        other.kill()
        other.wait(10)
    store.close()
    assert len(partials) == 1 and still == partials                  # the live owner's partial kept
    assert busy.value.outcome == "skipped_busy"
    assert pruned.get("skipped") and partials[0] in pruned["uncertain"]


def test_partial_of_a_dead_owner_is_removed_only_after_its_worker_is_gone(tmp_path):
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits())
    pid_file = tmp_path / "other.pid"
    other = start_other_backup(tmp_path, pid_file)
    worker_pid = int(pid_file.read_text())
    other.kill()                                                      # owner dies; PDEATHSIG kills the worker
    other.wait(10)
    for _ in range(500):
        if not os.path.exists(f"/proc/{worker_pid}"):
            break
        time.sleep(0.01)
    store.backup_database(tmp_path / "backups" / "shield-3.db", limits=limits())
    report = store.last_backup_report
    store.close()
    assert not os.path.exists(f"/proc/{worker_pid}")
    assert any(n.startswith("shield-900.db.") and n.endswith(".partial") for n in report["stale_partials_removed"])
    assert not list((tmp_path / "backups").glob("shield-900.db.*"))


def test_a_journal_replaced_between_inspection_and_deletion_is_kept(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    journal = backups / "shield-5.db.0123456789abcdef.partial-journal"
    journal.write_bytes(b"old journal")
    real = backup_mod.unlink_if_unchanged

    def swap_then_unlink(dfd, entry):
        if entry.name == journal.name:
            journal.unlink()
            journal.write_bytes(b"a different, newer file")             # replaced after inspection
        return real(dfd, entry)

    monkeypatch.setattr(backup_mod, "unlink_if_unchanged", swap_then_unlink)
    store.backup_database(backups / "shield-6.db", limits=limits())
    report = store.last_backup_report
    store.close()
    assert journal.read_bytes() == b"a different, newer file"
    assert journal.name not in report["stale_partials_removed"]


def test_own_partial_journal_is_removed_only_by_identity(tmp_path):
    d = tmp_path / "b"
    d.mkdir()
    dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        name, fd = backup_mod.create_partial(dfd, "shield-1.db")
        os.symlink(tmp_path / "victim", d / (name + "-journal"))        # not a regular file
        (tmp_path / "victim").write_bytes(b"keep")
        removed = backup_mod.remove_partial(dfd, name, fd)
        os.close(fd)
    finally:
        os.close(dfd)
    assert removed == [name]
    assert (d / (name + "-journal")).is_symlink() and (tmp_path / "victim").read_bytes() == b"keep"


def test_unrelated_similar_names_and_substituted_partials_are_untouched(tmp_path):
    store = make_store(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    keep = {
        "shield-1.db.partial": b"no token",
        "shield-1.db.0123.partial": b"short token",
        "shield-1.db.0123456789ABCDEF.partial": b"upper-case token",
        "notes.partial-journal": b"not ours",
        "shield-1.db.0123456789abcdef.partial.bak": b"suffix",
    }
    for name, data in keep.items():
        (backups / name).write_bytes(data)
    victim = tmp_path / "victim.db"
    victim.write_bytes(b"victim")
    os.symlink(victim, backups / "shield-2.db.fedcba9876543210.partial")   # a partial replaced by a symlink
    store.backup_database(backups / "shield-7.db", limits=limits())
    report = store.last_backup_report
    store.close()
    for name, data in keep.items():
        assert (backups / name).read_bytes() == data
    assert (backups / "shield-2.db.fedcba9876543210.partial").is_symlink() and victim.read_bytes() == b"victim"
    assert report["stale_partials_removed"] == []


def test_no_cleanup_of_quarantine_evidence_or_orphaned_database_sidecars(tmp_path):
    store = make_store(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    # Task 082-C-R4: an ESTABLISHED (managed) backup directory - a valid, empty verification
    # record. Recognized backups with NO record have undetermined provenance: never pruned.
    (backups / ".shield-backup-verified.json").write_bytes(b'{"entries": {}, "version": 1}')
    os.chmod(backups / ".shield-backup-verified.json", 0o600)
    evidence = [backups / "shield-1.db.failed-integrity", tmp_path / "shield.db.corrupt.1",
                tmp_path / "shield.db.corrupt.1-wal"]
    for path in evidence:
        path.write_bytes(b"evidence")
    store.backup_database(backups / "shield-8.db", limits=limits())
    store.prune_backups(1, budget_bytes=1)
    store.close()
    assert all(p.read_bytes() == b"evidence" for p in evidence)
