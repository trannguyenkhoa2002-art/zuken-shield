"""Task 082-C-R5 behavioural defect controls (Codex R4 finding T082-C-R4-P2-01).

A VALID but INCOMPLETE verification record: it is readable and trusted, but does not account
for every recognized backup present. Only interfaces present before AND after R5 are used
(`prune_backups`, `create_backup`, `Store(...)`, `backup.inventory`, `backup.read_manifest`,
`backup.unlink_if_unchanged`, a spy on `backup.run_worker`). On the pre-R5 candidate every
test fails on the defect: unmatched historical files are deleted, a copy is published over
the gap, or the schema is migrated.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import time
from pathlib import Path

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_t082c_backup_copy import limits, make_store


def hashes(backups: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in backups.iterdir() if p.name.endswith(".db") and p.is_file()}


def empty_record_over_history(tmp_path: Path) -> tuple[Store, Path]:
    store = make_store(tmp_path, 300)
    backups = tmp_path / "backups"
    backups.mkdir()
    (backups / backup_mod.MANIFEST_NAME).write_bytes(b'{"entries": {}, "version": 1}')
    os.chmod(backups / backup_mod.MANIFEST_NAME, 0o600)
    for ts in (100, 200, 300, 400):
        (backups / f"shield-{ts}.db").write_bytes(f"historical sentinel {ts}".encode())
    return store, backups


def spawned(monkeypatch) -> list:
    calls: list = []
    real = backup_mod.run_worker
    monkeypatch.setattr(backup_mod, "run_worker", lambda spec, **kw: calls.append(spec["op"]) or real(spec, **kw))
    return calls


def test_r5dc1_an_empty_valid_record_does_not_authorise_pruning_history(tmp_path):
    store, backups = empty_record_over_history(tmp_path)
    before = hashes(backups)
    store.prune_backups(3)
    store.close()
    assert hashes(backups) == before, f"deleted: {sorted(set(before) - set(hashes(backups)))}"


def test_r5dc2_a_partial_record_does_not_authorise_pruning_an_unmatched_file(tmp_path):
    store = make_store(tmp_path, 300)
    for _ in range(3):
        store.create_backup("daily", limits=limits())
        time.sleep(1.05)
    backups = tmp_path / "backups"
    sentinel = backups / "shield-1000000000.db"
    sentinel.write_bytes(b"older historical copy, not in the record")
    digest = hashlib.sha256(sentinel.read_bytes()).hexdigest()
    store.prune_backups(3)
    store.close()
    assert sentinel.exists() and hashlib.sha256(sentinel.read_bytes()).hexdigest() == digest, \
        "an unmatched historical backup was deleted under a partial record"


def test_r5dc3_the_scheduled_backup_does_not_prune_or_publish_over_the_gap(tmp_path, monkeypatch):
    store, backups = empty_record_over_history(tmp_path)
    before = hashes(backups)
    calls = spawned(monkeypatch)
    store.create_backup("daily", limits=limits(budget_bytes=sum(len(h) for h in before) + 10 * 2**20))
    store.close()
    after = hashes(backups)
    assert {n: after.get(n) for n in before} == before, "historical backups deleted to make room"
    assert calls == [], "a copy worker was started over an incomplete record"


def test_r5dc4_a_manual_backup_is_not_published_over_the_gap(tmp_path, monkeypatch):
    store, backups = empty_record_over_history(tmp_path)
    before = hashes(backups)
    calls = spawned(monkeypatch)
    store.create_backup("manual", limits=limits())
    store.close()
    assert calls == [] and hashes(backups) == before, "published (and pruned) over an incomplete record"


def test_r5dc5_no_migration_on_a_backup_made_over_the_gap(tmp_path, monkeypatch):
    store, backups = empty_record_over_history(tmp_path)
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    calls = spawned(monkeypatch)
    try:
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True).close()
    except DatabaseUnavailableError:
        pass
    conn = sqlite3.connect(tmp_path / "shield.db")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    assert version == store_mod.SCHEMA_VERSION - 1 and calls == [], \
        "migrated on a pre-migration copy made over an incomplete record"


def test_r5dc6_the_destructive_helper_refuses_an_unmatched_file(tmp_path):
    store, backups = empty_record_over_history(tmp_path)
    store.close()
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    try:
        target = next(e for e in backup_mod.inventory(dfd, backup_mod.read_manifest(dfd)) if e.name == "shield-100.db")
        backup_mod.unlink_if_unchanged(dfd, target)
    finally:
        os.close(dfd)
    assert (backups / "shield-100.db").exists(), "the destructive helper deleted a file with no record"
