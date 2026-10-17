"""Task 082-C-R4 behavioural defect controls (Codex R3 finding T082-C-R3-P2-01).

A previously MANAGED backup directory (real backups, one of them unresolved/pending) loses
BOTH its verification record and the database baseline `backup_manifest_established`. Only
interfaces present before AND after R4 are used (`prune_backups`, `create_backup`,
`Store(...)` start-up migration, a spy on `backup.run_worker`). On the pre-R4 candidate
every test fails on the defect itself: recognized backups - including the formerly pending
one - are deleted, a new record is bootstrapped, or the schema is migrated.
"""
from __future__ import annotations

import hashlib
import sqlite3
import time
from pathlib import Path

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_t082c_backup_copy import limits, make_store

FAIL = """
import errno
import shield.agent.backup as _b
def _f(*a, **k):
    raise OSError(errno.EIO, "Input/output error")
_b.record_verified_at = _f
"""


def hashes(backups: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in backups.iterdir() if p.name.endswith(".db") and p.is_file()}


def managed_then_dual_loss(tmp_path: Path, monkeypatch, n: int = 4) -> Path:
    store = make_store(tmp_path)
    for i in range(n):
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", FAIL if i == 0 else "")   # oldest: pending
        store.create_backup("daily", limits=limits())
        time.sleep(1.05)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    backups = tmp_path / "backups"
    (backups / backup_mod.MANIFEST_NAME).unlink()                                  # record lost
    store.conn.execute("DELETE FROM baseline WHERE key='backup_manifest_established'")   # baseline lost
    store.conn.commit()
    store.close()
    return backups


def spawned(monkeypatch) -> list:
    calls: list = []
    real = backup_mod.run_worker
    monkeypatch.setattr(backup_mod, "run_worker", lambda spec, **kw: calls.append(spec["op"]) or real(spec, **kw))
    return calls


def test_r4dc1_direct_pruning_after_dual_loss_deletes_nothing(tmp_path, monkeypatch):
    backups = managed_then_dual_loss(tmp_path, monkeypatch)
    before = hashes(backups)
    store = Store(tmp_path / "shield.db", allow_migration=True)                     # agent restart
    store.prune_backups(3)
    store.close()
    after = hashes(backups)
    assert after == before, f"deleted without provenance: {sorted(set(before) - set(after))}"


def test_r4dc2_the_pre_copy_budget_prune_after_dual_loss_deletes_nothing(tmp_path, monkeypatch):
    backups = managed_then_dual_loss(tmp_path, monkeypatch)
    before = hashes(backups)
    calls = spawned(monkeypatch)
    store = Store(tmp_path / "shield.db", allow_migration=True)
    store.create_backup("daily", limits=limits(budget_bytes=sum(p.stat().st_size for p in backups.iterdir()
                                                                 if p.name.endswith(".db"))))
    store.close()
    after = hashes(backups)
    assert {n: after.get(n) for n in before} == before, "existing backups deleted to make room"
    assert calls == [], "a copy worker was started in undetermined storage"


def test_r4dc3_a_manual_backup_after_dual_loss_is_not_admitted(tmp_path, monkeypatch):
    backups = managed_then_dual_loss(tmp_path, monkeypatch)
    before = hashes(backups)
    calls = spawned(monkeypatch)
    store = Store(tmp_path / "shield.db", allow_migration=True)
    store.create_backup("manual", limits=limits())
    store.close()
    assert calls == [], "a copy worker was started in undetermined storage"
    assert hashes(backups) == before and not (backups / backup_mod.MANIFEST_NAME).exists(), \
        "a new verification record was bootstrapped over lost provenance"


def test_r4dc4_no_migration_on_a_pre_migration_backup_in_undetermined_storage(tmp_path, monkeypatch):
    backups = managed_then_dual_loss(tmp_path, monkeypatch)
    before = hashes(backups)
    conn = sqlite3.connect(tmp_path / "shield.db")
    conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    conn.commit()
    conn.close()
    calls = spawned(monkeypatch)
    try:
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True).close()
    except DatabaseUnavailableError:
        pass
    conn = sqlite3.connect(tmp_path / "shield.db")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    assert version == store_mod.SCHEMA_VERSION - 1, "migrated on a backup made in undetermined storage"
    assert calls == [] and hashes(backups) == before
