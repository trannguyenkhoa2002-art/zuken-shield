"""Task 082-C-R3 (Codex R2F F2): the verification record gates ADMISSION.

Under the backup-directory lock, before any stale cleanup, prune, live-database read
(estimate side connection), partial or worker: an unreadable, malformed, truncated,
untrusted, symlinked or non-file record - or a record that is MISSING although one existed
before - refuses the backup (`refused_unsafe`). Nothing is pruned, created, replaced or
repaired; unresolved files stay protected across restarts; an operator-restored valid record
lets the next attempt run. Instrumented at the read / spawn boundaries, not only by status.
"""
from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_t082c_backup_copy import limits, make_store

BOUNDARIES = ((backup_mod, "run_worker"), (backup_mod, "create_partial"), (Store, "_live_page_bytes_side"),
              (Store, "_side_connection"), (Store, "_remove_stale_partials"), (Store, "_execute_prune"),
              (backup_mod, "unlink_if_unchanged"))


class Boundaries:
    """Records every crossing of a backup-work boundary, in order."""

    def __init__(self, monkeypatch):
        self.calls: list[str] = []
        for owner, name in BOUNDARIES:
            monkeypatch.setattr(owner, name, self._wrap(name, getattr(owner, name)))

    def _wrap(self, name, real):
        def wrapped(*a, **k):
            self.calls.append(name)
            return real(*a, **k)
        return wrapped


def with_verified_backup(tmp_path: Path) -> tuple[Store, Path, Path]:
    store = make_store(tmp_path)
    good = Path(store.create_backup("daily", limits=limits())["path"])
    time.sleep(1.05)
    return store, good, tmp_path / "backups" / backup_mod.MANIFEST_NAME


def snapshot(backups: Path) -> dict[str, tuple]:
    out = {}
    for p in backups.iterdir():
        st = p.lstat()
        out[p.name] = (st.st_ino, st.st_size, st.st_mtime_ns)
    return out


def make_unusable(record: Path, how: str, monkeypatch) -> None:
    if how == "malformed":
        record.write_bytes(b"{ this is not json")
    elif how == "truncated":
        record.write_bytes(record.read_bytes()[: max(1, record.stat().st_size // 2)])
    elif how == "permission_denied":
        os.chmod(record, 0)
    elif how == "untrusted_owner":
        monkeypatch.setattr(backup_mod, "_trusted_owner", lambda uid: False)   # record owner != us
    elif how == "symlink":
        target = record.with_name("elsewhere.json")
        record.rename(target)
        record.symlink_to(target)
    elif how == "directory":
        record.unlink()
        record.mkdir()
    elif how == "not_a_record":
        record.write_bytes(b'{"version": 1, "entries": []}')
    else:
        raise AssertionError(how)


CASES = ["malformed", "truncated", "permission_denied", "untrusted_owner", "symlink", "directory", "not_a_record"]


@pytest.mark.parametrize("how", CASES)
def test_an_unusable_record_refuses_before_any_backup_work(tmp_path, monkeypatch, how):
    if how == "permission_denied" and os.geteuid() == 0:
        pytest.skip("root reads a mode-000 file")
    store, good, record = with_verified_backup(tmp_path)
    make_unusable(record, how, monkeypatch)
    before = snapshot(tmp_path / "backups")
    seen = Boundaries(monkeypatch)
    outcome = store.create_backup("daily", limits=limits())
    monkeypatch.undo()
    after = snapshot(tmp_path / "backups")
    store.close()
    assert outcome["status"] == "refused_unsafe" and "backup not admitted" in outcome["detail"]
    assert seen.calls == []                                          # no read, worker, partial, prune
    assert after == before                                           # nothing created, removed, replaced
    assert good.exists() and outcome["report"].get("worker") is None


@pytest.mark.parametrize("family", ["daily", "manual"])
def test_scheduled_and_manual_backups_are_both_blocked(tmp_path, monkeypatch, family):
    store, _good, record = with_verified_backup(tmp_path)
    make_unusable(record, "malformed", monkeypatch)
    seen = Boundaries(monkeypatch)
    outcome = store.create_backup(family, limits=limits())
    store.close()
    assert outcome["status"] == "refused_unsafe" and seen.calls == []


def test_the_scheduled_maintenance_pass_is_blocked_and_reported(tmp_path, monkeypatch):
    from tests.test_t082c_quarantine_recovery import run_one_maintenance_pass

    store, _good, record = with_verified_backup(tmp_path)
    store.set_baseline("database_last_backup", "0")
    make_unusable(record, "malformed", monkeypatch)
    seen = Boundaries(monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    row = {h["metric"]: h for h in store.system_health()}["last_backup"]
    store.close()
    assert "refused_unsafe" in row["detail"] and row["state"] != "healthy"
    assert "run_worker" not in seen.calls and "_live_page_bytes_side" not in seen.calls


def test_the_pre_migration_backup_is_blocked_before_any_work(tmp_path, monkeypatch):
    store, _good, record = with_verified_backup(tmp_path)
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    make_unusable(record, "truncated", monkeypatch)
    seen = Boundaries(monkeypatch)
    with pytest.raises(DatabaseUnavailableError, match="backup not admitted"):
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True)
    conn = sqlite3.connect(tmp_path / "shield.db")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    assert seen.calls == [] and version == store_mod.SCHEMA_VERSION - 1


def test_a_record_missing_after_it_existed_is_refused_and_protects_every_file(tmp_path, monkeypatch):
    store, good, record = with_verified_backup(tmp_path)
    assert store.get_baseline(store_mod.MANIFEST_ESTABLISHED_KEY) == "1"
    record.unlink()                                                  # lost / deleted
    seen = Boundaries(monkeypatch)
    outcome = store.create_backup("daily", limits=limits())
    monkeypatch.undo()
    pruned = store.prune_backups(1, budget_bytes=1)
    store.close()
    assert outcome["status"] == "refused_unsafe" and "missing" in outcome["detail"] and seen.calls == []
    assert not record.exists()                                       # never recreated as empty
    assert pruned["deleted"] == 0 and good.name in pruned["unresolved"] and good.exists()


def test_a_legitimately_absent_first_record_is_admitted(tmp_path):
    """No record has ever existed and the directory holds no recognized backup state (a
    first backup): admitted, and the record it creates is remembered. (Task 082-C-R4: a
    record-less directory that DOES hold recognized backups - pre-082-C, or after losing both
    the record and its baseline - has undetermined provenance: refused, tests/test_t082c_r4_*.)"""
    store = make_store(tmp_path)
    (tmp_path / "backups").mkdir()
    (tmp_path / "backups" / "operator-notes.txt").write_bytes(b"not a backup")   # unrelated: never touched
    outcome = store.create_backup("daily", limits=limits())
    established = store.get_baseline(store_mod.MANIFEST_ESTABLISHED_KEY)
    store.close()
    assert outcome["status"] == "published" and outcome["report"]["manifest_state"] == "absent"
    assert established == "1"


def test_a_record_replaced_after_admission_still_fails_closed(tmp_path, monkeypatch):
    """Admission is not the only check: the worker re-reads the record strictly before its
    first write. A record made unusable after admission stops the publication; nothing is
    published, replaced or pruned."""
    store, good, record = with_verified_backup(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", f"""
import shield.agent.backup as _b
def _stage(name):
    if name == "before_rename":
        open({str(record)!r}, "wb").write(b"swapped after admission")
_b._stage = _stage
""")
    outcome = store.create_backup("daily", limits=limits())
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    store.close()
    assert outcome["status"] == "refused_unsafe"
    assert not Path(outcome["path"]).exists() and record.read_bytes() == b"swapped after admission"
    assert good.exists()


def test_a_cooperating_writer_cannot_change_the_record_during_admission(tmp_path):
    """Every record writer holds the backup-directory lock; while one operation holds it, a
    second is not admitted at all (`skipped_busy`)."""
    store, _good, _record = with_verified_backup(tmp_path)
    dfd = os.open(tmp_path / "backups", os.O_RDONLY | os.O_DIRECTORY)
    lock = backup_mod.acquire_directory_lock(dfd)
    try:
        outcome = store.create_backup("daily", limits=limits())
        pruned = store.prune_backups(1)
    finally:
        backup_mod.release_directory_lock(lock)
        os.close(dfd)
        store.close()
    assert outcome["status"] == "skipped_busy" and pruned.get("skipped")


def test_repeated_restarts_with_an_unusable_record_preserve_everything(tmp_path, monkeypatch):
    store, good, record = with_verified_backup(tmp_path)
    store.close()
    make_unusable(record, "malformed", monkeypatch)
    before = snapshot(tmp_path / "backups")
    for _ in range(3):
        store = Store(tmp_path / "shield.db", allow_migration=True)
        outcome = store.create_backup("daily", limits=limits())
        pruned = store.prune_backups(1, budget_bytes=1)
        store.close()
        assert outcome["status"] == "refused_unsafe" and pruned["deleted"] == 0
        assert pruned["unresolved"] == {good.name: "manifest_unreadable"}
    assert snapshot(tmp_path / "backups") == before


def test_an_operator_restored_record_allows_the_next_attempt(tmp_path, monkeypatch):
    store, good, record = with_verified_backup(tmp_path)
    saved = record.read_bytes()
    make_unusable(record, "malformed", monkeypatch)
    assert store.create_backup("daily", limits=limits())["status"] == "refused_unsafe"
    record.write_bytes(saved)                                         # operator resolution
    time.sleep(1.05)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "published" and good.exists()
