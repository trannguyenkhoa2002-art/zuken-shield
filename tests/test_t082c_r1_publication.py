"""Task 082-C-R1: atomic no-replace publication for backups and recovery destinations.

The collision is injected at the LAST possible moment: inside the publication call, right
before the real `renameat2(RENAME_NOREPLACE)` (Codex §7 placed it between the last check
and an ordinary rename, which then replaced the sentinel).
"""
from __future__ import annotations

import json
import os

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupError
from shield.agent.store import DatabaseUnavailableError, PublicationIndeterminateError
from tests.test_t082c_backup_copy import limits, make_store, publication_fault
from tests.test_t082c_quarantine_recovery import corrupt_db, recover, sha

SENTINEL = b"LAST-KNOWN-GOOD-SENTINEL"


def plant_before_publish(monkeypatch, plant) -> dict:
    """Wrap `rename_noreplace`: run `plant(dst_dfd, dst)` immediately before the real call
    whose destination is not a quarantine/salvage name."""
    real = backup_mod.rename_noreplace
    seen: dict = {}

    def wrapped(src_dfd, src, dst_dfd, dst):
        if not seen and ".failed-integrity" not in dst and ".corrupt." not in dst and ".salvaged" not in dst:
            seen["dst"] = dst
            plant(dst_dfd, dst)
        return real(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(backup_mod, "rename_noreplace", wrapped)
    return seen


def plant_in_worker(monkeypatch, tmp_path, plant: str) -> dict:
    """Task 082-C-R2: a BACKUP is published by its worker, so the collision is planted there,
    immediately before the worker's real no-replace rename. Returns what was planted."""
    side = tmp_path / "planted.json"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(plant=plant, side_file=side))

    class Seen(dict):
        def __getitem__(self, key):
            return json.loads(side.read_text())[key]

    return Seen()


def write_at(dfd: int, name: str, data: bytes) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
    os.write(fd, data)
    os.close(fd)


def test_mandatory_sentinel_collision_never_replaces_the_existing_file(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "operator-notes.txt").write_text("unrelated")
    seen = plant_in_worker(monkeypatch, tmp_path, "sentinel")
    target = tmp_path / "backups" / "shield-1.db"
    with pytest.raises(BackupError) as raised:
        store.backup_database(target, limits=limits())
    report = store.last_backup_report
    store.close()
    st = target.stat()
    manifest_path = tmp_path / "backups" / backup_mod.MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"entries": {}}
    names = {p.name for p in (tmp_path / "backups").iterdir()}
    assert seen["dst"] == "shield-1.db"
    assert raised.value.outcome == "failed_destination_exists"
    assert target.read_bytes() == SENTINEL and st.st_size == len(SENTINEL)     # byte-identical
    assert not report.get("published") and "durable" not in report
    assert "shield-1.db" not in manifest["entries"]                              # no false verification
    assert (tmp_path / "backups" / "operator-notes.txt").read_text() == "unrelated"
    assert not any(n.endswith((".partial", ".partial-journal")) for n in names)  # our copy removed


def test_sentinel_inode_is_preserved(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    holder = plant_in_worker(monkeypatch, tmp_path, "sentinel")
    with pytest.raises(BackupError):
        store.backup_database(tmp_path / "backups" / "shield-2.db", limits=limits())
    store.close()
    assert (tmp_path / "backups" / "shield-2.db").stat().st_ino == holder["ino"]


@pytest.mark.parametrize("kind", ["symlink", "directory"])
def test_symlink_or_unexpected_file_type_at_the_destination(tmp_path, monkeypatch, kind):
    store = make_store(tmp_path)
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep")
    plant_in_worker(monkeypatch, tmp_path, f"symlink:{victim}" if kind == "symlink" else "directory")
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-3.db", limits=limits())
    store.close()
    planted = tmp_path / "backups" / "shield-3.db"
    assert raised.value.outcome == "failed_destination_exists"
    assert (planted.is_symlink() if kind == "symlink" else planted.is_dir())
    assert victim.read_bytes() == b"keep"


def test_destination_existing_before_the_first_check(tmp_path):
    store = make_store(tmp_path)
    (tmp_path / "backups").mkdir()
    # Task 082-C-R4: an ESTABLISHED (managed) backup directory - a valid, empty verification
    # record. Recognized backups with NO record have undetermined provenance: never pruned.
    ((tmp_path / "backups") / ".shield-backup-verified.json").write_bytes(b'{"entries": {}, "version": 1}')
    os.chmod((tmp_path / "backups") / ".shield-backup-verified.json", 0o600)
    (tmp_path / "backups" / "shield-4.db").write_bytes(SENTINEL)
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-4.db", limits=limits())
    store.close()
    assert raised.value.outcome == "failed_destination_exists"
    assert (tmp_path / "backups" / "shield-4.db").read_bytes() == SENTINEL


def test_atomic_no_replace_unsupported_fails_closed(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(renameat2="missing"))
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-5.db", limits=limits())
    store.close()
    names = {p.name for p in (tmp_path / "backups").iterdir()}
    assert raised.value.outcome == "failed_publication_unsupported"
    assert "shield-5.db" not in names and not any(n.endswith(".partial") for n in names)


def test_einval_from_the_filesystem_is_unsupported_not_success(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(renameat2="einval"))
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-6.db", limits=limits())
    store.close()
    assert raised.value.outcome == "failed_publication_unsupported"


def test_file_fsync_failure_publishes_nothing(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(fsync_fails="file"))
    with pytest.raises(BackupError) as raised:
        store.backup_database(tmp_path / "backups" / "shield-7.db", limits=limits())
    store.close()
    names = {p.name for p in (tmp_path / "backups").iterdir()}
    assert raised.value.outcome == "failed_io"
    assert "shield-7.db" not in names and not any(n.endswith(".partial") for n in names)


def test_directory_fsync_failure_keeps_the_published_file(tmp_path, monkeypatch):
    store = make_store(tmp_path)
    target = tmp_path / "backups" / "shield-8.db"
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", publication_fault(fsync_fails="dir"))
    with pytest.raises(PublicationIndeterminateError):
        store.backup_database(target, limits=limits())
    store.close()
    assert target.exists()


def test_salvage_publication_collision_never_replaces_and_stays_pending(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    corrupt_sha = sha(path)
    real = backup_mod.rename_noreplace

    def wrapped(src_dfd, src, dst_dfd, dst):
        if src.startswith(".shield.db.salvage."):
            write_at(dst_dfd, dst, SENTINEL)                  # appears at the live path
        return real(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(backup_mod, "rename_noreplace", wrapped)
    with pytest.raises(DatabaseUnavailableError, match="could not publish the salvaged database"):
        recover(path)
    monkeypatch.undo()
    names = {p.name for p in tmp_path.iterdir()}
    quarantined = next(n for n in names if ".corrupt." in n and not n.endswith(("-wal", "-shm")))
    assert path.read_bytes() == SENTINEL                     # never replaced
    assert sha(tmp_path / quarantined) == corrupt_sha        # evidence intact
    assert any(n.startswith(".shield.db.salvage.") for n in names)   # salvage kept, not published
    assert (tmp_path / "shield.db.recovery-pending.json").exists()


def test_restore_publication_collision_never_replaces(tmp_path, monkeypatch):
    from tests.test_health_recovery import _corrupt_region

    path = corrupt_db(tmp_path, rows=4000, backup=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)
    real = backup_mod.rename_noreplace

    def wrapped(src_dfd, src, dst_dfd, dst):
        if src.startswith(".shield.db.restore."):
            write_at(dst_dfd, dst, SENTINEL)
        return real(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(backup_mod, "rename_noreplace", wrapped)
    with pytest.raises(DatabaseUnavailableError, match="could not publish the restored copy"):
        recover(path)
    monkeypatch.undo()
    names = {p.name for p in tmp_path.iterdir()}
    assert path.read_bytes() == SENTINEL
    assert any(n.endswith(".salvaged") for n in names)       # the salvaged database is kept
    assert any(n.startswith(".shield.db.restore.") for n in names)   # the restored copy is kept
    assert (tmp_path / "shield.db.recovery-pending.json").exists()


def test_quarantine_rename_collision_never_replaces_evidence(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    real = backup_mod.rename_noreplace

    def wrapped(src_dfd, src, dst_dfd, dst):
        if ".corrupt." in dst and src == "shield.db":
            write_at(dst_dfd, dst, b"EARLIER-EVIDENCE")        # appears at the quarantine name
        return real(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(backup_mod, "rename_noreplace", wrapped)
    with pytest.raises(DatabaseUnavailableError, match="could not be preserved by rename"):
        recover(path)
    monkeypatch.undo()
    planted = next(p for p in tmp_path.iterdir() if ".corrupt." in p.name and not p.name.endswith(("-wal", "-shm")))
    assert planted.read_bytes() == b"EARLIER-EVIDENCE"
    assert path.exists()                                      # the corrupt original stays in place
