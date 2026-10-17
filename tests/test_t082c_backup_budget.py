"""Task 082-C: backup retention budget (P-03/P-04), free-space reserve (P-06).

Byte budgets are exercised at small scale through `BackupLimits(budget_bytes=...)`; the
default values (6,144 MB, keep 3 / 2) are asserted separately. "MB" = 1024**2 bytes, the
established Shield configuration convention (SHIELD_DATABASE_MAX_MB, SHIELD_PCAP_MAX_MB).
"""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent.backup import BackupLimits, Entry, plan_prune
from shield.agent.store import PREMIGRATION_PENDING_KEY
from tests.test_t082c_backup_copy import limits, make_store, managed_backups_dir, register_backups, slow_source

MIB = 1024 * 1024


def entry(name: str, size: int = 100, verified: bool = False) -> Entry:
    family, ts = backup_mod.family_of(name)
    return Entry(name, "managed" if family else "unmanaged", family, ts, size, ts, 1, ts, True, verified)


def touch(path: Path, size: int = 1000) -> None:
    path.write_bytes(b"\0" * size)


def names_left(directory: Path) -> set[str]:
    return {p.name for p in directory.iterdir()}


# ---------------------------------------------------------------- defaults and units


def test_default_limits_match_the_approved_policy(monkeypatch):
    for var in ("SHIELD_BACKUP_MAX_SECONDS", "SHIELD_BACKUP_GRACE_SECONDS", "SHIELD_BACKUP_KEEP",
                "SHIELD_PREMIGRATION_KEEP", "SHIELD_BACKUP_MAX_TOTAL_MB", "SHIELD_WAL_WARN_MB",
                "SHIELD_QUARANTINE_MAX_MB"):
        monkeypatch.delenv(var, raising=False)
    lim = BackupLimits.from_env()
    assert (lim.max_seconds, lim.grace_seconds) == (300.0, 5.0)
    assert lim.wal_ceiling_bytes == 512 * MIB
    assert (lim.keep, lim.premigration_keep) == (3, 2)
    assert lim.budget_bytes == 6144 * MIB == 6_442_450_944
    assert backup_mod.quarantine_budget_bytes() == 4096 * MIB == 4_294_967_296
    monkeypatch.setenv("SHIELD_BACKUP_MAX_TOTAL_MB", "100")
    assert BackupLimits.from_env().budget_bytes == 100 * MIB


def test_reserve_is_the_approved_helper():
    from shield.agent.storage_health import backup_reserve_bytes
    assert backup_reserve_bytes(10 * 2**30) == 2048 * MIB                 # floor
    assert backup_reserve_bytes(1900 * 2**30) == 190 * 2**30              # 10 %


# ---------------------------------------------------------------- planner (pure)


def test_three_per_family_and_two_pre_migration():
    entries = ([entry(f"shield-{t}.db") for t in range(1, 6)] + [entry(f"shield-manual-{t}.db") for t in range(1, 6)]
               + [entry(f"shield-pre-upgrade-{t}.db") for t in range(1, 6)]
               + [entry(f"shield-pre-migration-v9-{t}.db") for t in range(1, 6)])
    plan = plan_prune(entries, keep=3, premigration_keep=2, budget_bytes=None, allow_premigration=True)
    doomed = {e.name for e, _ in plan.deletions}
    assert doomed == {"shield-1.db", "shield-2.db", "shield-manual-1.db", "shield-manual-2.db",
                      "shield-pre-upgrade-1.db", "shield-pre-upgrade-2.db", "shield-pre-migration-v9-1.db",
                      "shield-pre-migration-v9-2.db", "shield-pre-migration-v9-3.db"}


def test_current_migration_copy_is_protected_and_unaudited_pruning_spares_pre_migration():
    entries = [entry(f"shield-pre-migration-v9-{t}.db") for t in range(1, 6)]
    plan = plan_prune(entries, keep=3, premigration_keep=2, budget_bytes=None,
                      protected_names=frozenset({"shield-pre-migration-v9-1.db"}), allow_premigration=True)
    assert "shield-pre-migration-v9-1.db" not in {e.name for e, _ in plan.deletions}
    assert plan.protected["shield-pre-migration-v9-1.db"] == "current_schema_step_pre_migration"
    unaudited = plan_prune(entries, keep=3, premigration_keep=2, budget_bytes=None, allow_premigration=False)
    assert unaudited.deletions == []


def test_global_budget_prunes_in_the_approved_order():
    entries = ([entry(f"shield-{t}.db", 100) for t in (1, 2, 3)] + [entry(f"shield-manual-{t}.db", 100) for t in (1, 2)]
               + [entry(f"shield-pre-upgrade-{t}.db", 100) for t in (1, 2)]
               + [entry(f"shield-pre-migration-v9-{t}.db", 100) for t in (1, 2)])
    plan = plan_prune(entries, keep=10, premigration_keep=10, budget_bytes=500, incoming_bytes=100,
                      allow_premigration=True)
    order = [e.name for e, reason in plan.deletions if reason == "global_budget"]
    # 900 + 100 incoming = 1000 > 500: delete oldest daily (newest daily protected), then
    # manual, then pre-upgrade, then pre-migration - never a family's newest file.
    assert order == ["shield-1.db", "shield-2.db", "shield-manual-1.db", "shield-pre-upgrade-1.db",
                     "shield-pre-migration-v9-1.db"]
    assert plan.budget_ok and plan.projected_total == 500


def test_budget_unattainable_when_only_protected_copies_remain():
    entries = [entry("shield-1.db", 400), entry("shield-manual-1.db", 400)]
    plan = plan_prune(entries, keep=3, premigration_keep=2, budget_bytes=500, incoming_bytes=100)
    assert not plan.budget_ok and plan.deletions == []


def test_newest_verified_copy_survives_even_beyond_the_count():
    entries = [entry("shield-1.db", verified=True)] + [entry(f"shield-{t}.db") for t in (2, 3, 4, 5)]
    plan = plan_prune(entries, keep=3, premigration_keep=2, budget_bytes=None)
    doomed = {e.name for e, _ in plan.deletions}
    assert "shield-1.db" not in doomed and doomed == {"shield-2.db"}
    assert plan.protected["shield-1.db"] == "newest_verified_of_family"


def test_quarantine_and_unmanaged_files_are_never_planned():
    entries = [entry("shield-1.db"), entry("shield-2.db")]
    entries += [Entry("shield-3.db.failed-integrity", "quarantine", None, 0, 10**9, 9, 1, 0, True),
                Entry("operator.db", "unmanaged", None, 0, 10**9, 10, 1, 0, True)]
    plan = plan_prune(entries, keep=1, premigration_keep=1, budget_bytes=1, allow_premigration=True)
    assert {e.name for e, _ in plan.deletions} <= {"shield-1.db"}


# ---------------------------------------------------------------- store level


def test_verification_is_recorded_by_identity_not_by_name(tmp_path):
    store = make_store(tmp_path)
    store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits())
    fake = tmp_path / "backups" / "shield-2.db"
    touch(fake)
    dfd = os.open(tmp_path / "backups", os.O_RDONLY | os.O_DIRECTORY)
    try:
        listed = {e.name: e.verified for e in backup_mod.inventory(dfd, backup_mod.read_manifest(dfd))}
    finally:
        os.close(dfd)
    # Replace the verified file by another file under the SAME name: no longer verified.
    real = tmp_path / "backups" / "shield-1.db"
    data = real.read_bytes()
    real.unlink()
    real.write_bytes(data)
    dfd = os.open(tmp_path / "backups", os.O_RDONLY | os.O_DIRECTORY)
    try:
        relisted = {e.name: e.verified for e in backup_mod.inventory(dfd, backup_mod.read_manifest(dfd))}
    finally:
        os.close(dfd)
    store.close()
    assert listed["shield-1.db"] is True and listed["shield-2.db"] is False
    assert relisted["shield-1.db"] is False


def test_daily_retention_keeps_three_and_the_newest_verified(tmp_path, monkeypatch):
    store = make_store(tmp_path, n=500)
    published = []
    for ts in range(1, 6):
        monkeypatch.setattr(time, "time", lambda ts=ts: 1_800_000_000.0 + ts)
        outcome = store.create_backup("daily", limits=limits())
        published.append(outcome["status"])
    monkeypatch.undo()
    left = sorted(n for n in names_left(tmp_path / "backups") if n.endswith(".db"))
    store.close()
    assert published == ["published"] * 5
    assert left == ["shield-1800000003.db", "shield-1800000004.db", "shield-1800000005.db"]


def test_manual_backups_are_their_own_family_inside_the_budget(tmp_path):
    store = make_store(tmp_path, n=500)
    backups = tmp_path / "backups"
    managed_backups_dir(backups)                                     # R4: established storage
    for ts in range(1, 5):
        touch(backups / f"shield-manual-{ts}.db", 200_000)
    register_backups(backups)                                        # R5: registered copies
    outcome = store.create_backup("manual", limits=limits())
    left = sorted(n for n in names_left(backups) if n.startswith("shield-manual-"))
    store.close()
    assert outcome["status"] == "published"
    assert len(left) == 3 and Path(outcome["path"]).name in left
    assert {"shield-manual-3.db", "shield-manual-4.db"} <= set(left)      # oldest two pruned
    assert {d["family"] for d in outcome["retention"]["deletions"]} == {"manual"}


def test_manual_backup_obeys_the_global_budget(tmp_path):
    store = make_store(tmp_path, n=500)
    estimate = store._live_page_bytes_side()
    backups = tmp_path / "backups"
    managed_backups_dir(backups)                                     # R4: established storage
    touch(backups / "shield-manual-1.db", 300_000)                 # newest of its family: protected
    register_backups(backups)                                        # R5: registered copies
    record = (backups / backup_mod.MANIFEST_NAME).read_bytes()
    outcome = store.create_backup("manual", limits=limits(budget_bytes=estimate))
    store.close()
    assert outcome["status"] == "skipped_budget"
    assert names_left(backups) == {"shield-manual-1.db", backup_mod.LOCK_NAME,  # nothing deleted or written
                                   backup_mod.MANIFEST_NAME}
    assert (backups / backup_mod.MANIFEST_NAME).read_bytes() == record


def test_budget_prunes_oldest_daily_before_copying(tmp_path):
    store = make_store(tmp_path, n=500)
    estimate = store._live_page_bytes_side()
    backups = tmp_path / "backups"
    managed_backups_dir(backups)                                     # R4: established storage
    for ts in (1, 2, 3):
        touch(backups / f"shield-{ts}.db", 1_000_000)
    touch(backups / "shield-manual-1.db", 1_000_000)
    register_backups(backups)                                        # R5: registered copies
    outcome = store.create_backup("daily", limits=limits(budget_bytes=3_000_000 + estimate))
    left = names_left(backups)
    store.close()
    assert outcome["status"] == "published"
    pre_copy = outcome["report"]["pruned"]
    assert [d["name"] for d in pre_copy] == ["shield-1.db"] and pre_copy[0]["reason"] == "global_budget"
    assert "shield-manual-1.db" in left


def test_free_space_reserve_refuses_before_any_copy(tmp_path, monkeypatch):
    store = make_store(tmp_path, n=500)

    class Vfs:
        f_frsize, f_blocks, f_bavail = 4096, (100 * 2**30) // 4096, (2 * 2**30) // 4096   # reserve 10 GiB

    monkeypatch.setattr(os, "fstatvfs", lambda fd: Vfs())
    outcome = store.create_backup("daily", limits=limits())
    monkeypatch.undo()
    store.close()
    assert outcome["status"] == "skipped_low_space"
    assert outcome["report"]["reserve_bytes"] == 10 * 2**30
    assert not any(n.endswith((".db", ".partial")) for n in names_left(tmp_path / "backups"))


def test_repeated_failed_backups_never_remove_the_last_good_one(tmp_path, monkeypatch):
    store = make_store(tmp_path, n=500)
    first = store.create_backup("daily", limits=limits())
    good = Path(first["path"]).name
    slow_source(monkeypatch, delay=0, disk_full=True)
    statuses = []
    for i in range(5):
        monkeypatch.setattr(time, "time", lambda i=i: 1_900_000_000.0 + i)
        statuses.append(store.create_backup("daily", limits=limits(budget_bytes=1))["status"])
    monkeypatch.undo()
    failures = store.get_baseline("backup_consecutive_failures")
    store.close()
    assert first["status"] == "published"
    assert set(statuses) <= {"failed_enospc", "skipped_budget"}
    assert good in names_left(tmp_path / "backups")
    assert failures is not None


def test_pre_migration_copy_is_kept_until_a_healthy_pass(tmp_path, monkeypatch):
    store = make_store(tmp_path, n=200)
    backups = tmp_path / "backups"
    managed_backups_dir(backups)                                     # R4: established storage
    for ts in (1, 2, 3, 4):
        touch(backups / f"shield-pre-migration-v9-{ts}.db")
    register_backups(backups)                                        # R5: registered copies
    store.set_baseline(PREMIGRATION_PENDING_KEY, "shield-pre-migration-v9-1.db")
    result = store.prune_backups(3, premigration_keep=2)
    kept = names_left(backups)
    audit = store.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id = 'backup_pruned_pre_migration'").fetchone()[0]
    store.close()
    assert "shield-pre-migration-v9-1.db" in kept                        # current step: protected
    assert {"shield-pre-migration-v9-3.db", "shield-pre-migration-v9-4.db"} <= kept
    assert "shield-pre-migration-v9-2.db" not in kept
    assert result["deleted"] == 1 and audit == 1                         # pre-migration deletion audited


def test_maintenance_releases_pre_migration_protection_after_a_healthy_pass(tmp_path, monkeypatch):
    import asyncio

    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    store = make_store(tmp_path, n=200)
    store.set_baseline(PREMIGRATION_PENDING_KEY, "shield-pre-migration-v9-1.db")
    store.set_baseline("database_last_backup", str(time.time()))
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
    pending = store.get_baseline(PREMIGRATION_PENDING_KEY)
    audit = store.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id = 'premigration_backup_released'").fetchone()[0]
    store.close()
    assert pending == "" and audit == 1


def test_migration_records_its_pre_migration_copy_as_pending(tmp_path):
    from tests.test_backup_permissions import _make_v9

    path = tmp_path / "shield.db"
    _make_v9(path)
    from shield.agent.store import Store

    store = Store(path, allow_migration=True)
    pending = store.get_baseline(PREMIGRATION_PENDING_KEY)
    store.close()
    assert pending.startswith("shield-pre-migration-v9-") and (tmp_path / "backups" / pending).exists()


def test_a_pre_migration_copy_that_cannot_be_made_stops_before_the_schema_changes(tmp_path, monkeypatch):
    from shield.agent.store import DatabaseUnavailableError, Store
    from tests.test_backup_permissions import _make_v9

    path = tmp_path / "shield.db"
    _make_v9(path)

    class Vfs:
        f_frsize, f_blocks, f_bavail = 4096, (100 * 2**30) // 4096, 1                     # no space

    monkeypatch.setattr(os, "fstatvfs", lambda fd: Vfs())
    with pytest.raises(DatabaseUnavailableError, match="skipped_low_space"):
        Store(path, allow_migration=True)
    monkeypatch.undo()
    import sqlite3
    raw = sqlite3.connect(path)
    assert raw.execute("PRAGMA user_version").fetchone()[0] == 9           # schema NOT changed
    raw.close()


def test_unmanaged_files_are_never_deleted(tmp_path):
    store = make_store(tmp_path, n=200)
    backups = tmp_path / "backups"
    backups.mkdir()
    for name in ("operator-copy.db", "shield-latest.db", "README", "shield-1.db.failed-integrity"):
        touch(backups / name, 5_000_000)
    for ts in range(1, 6):
        touch(backups / f"shield-{ts}.db")
    result = store.prune_backups(1, budget_bytes=1)
    left = names_left(backups)
    store.close()
    assert {"operator-copy.db", "shield-latest.db", "README", "shield-1.db.failed-integrity"} <= left
    assert set(result["unmanaged"]) >= {"operator-copy.db", "shield-latest.db", "README"}
    assert "shield-5.db" in left                                         # newest daily kept


def test_quarantine_evidence_is_never_deleted_to_make_room(tmp_path):
    store = make_store(tmp_path, n=200)
    backups = tmp_path / "backups"
    managed_backups_dir(backups)                                     # R4: established storage
    evidence = [backups / "shield-9.db.failed-integrity", tmp_path / "shield.db.corrupt.1"]
    for path in evidence:
        touch(path, 3_000_000)
    outcome = store.create_backup("daily", limits=limits(budget_bytes=1_000))
    store.close()
    assert outcome["status"] == "skipped_budget"
    assert all(p.exists() for p in evidence)
