"""Task 082-C-R5: a structurally valid record is not deletion authority.

Every recognized backup must be accounted for by a trustworthy matching record. A file the
record does not list is `unmatched`; a listed file whose identity differs is
`identity_mismatch`; both make the provenance INCOMPLETE: backup admission (scheduled,
manual, pre-migration) is refused before any read or worker, and ALL automatic pruning in the
directory is suspended. A `pending` file (the R2F lifecycle) is represented: copies that need
no deletion still run, but pruning stays suspended until it is resolved. The destructive
helper re-checks the current inventory against the current record at the unlink, so a stale,
forged or raced plan cannot delete.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_t082c_backup_copy import limits, make_store, register_backups
from tests.test_t082c_quarantine_recovery import run_one_maintenance_pass

FAIL = """
import errno
import shield.agent.backup as _b
def _f(*a, **k):
    raise OSError(errno.EIO, "Input/output error")
_b.record_verified_at = _f
"""
STALL_DIR = """
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == "dir_fsync":
        _t.sleep(4.5)
_b._stage = _stage
"""


def snap(backups: Path) -> dict[str, tuple]:
    return {p.name: (p.lstat().st_ino, p.lstat().st_size,
                     hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else None)
            for p in sorted(backups.iterdir()) if p.name != backup_mod.LOCK_NAME}


def record(backups: Path) -> dict:
    path = backups / backup_mod.MANIFEST_NAME
    return json.loads(path.read_text())["entries"] if path.exists() else {}


class Seen:
    def __init__(self, monkeypatch):
        self.calls: list[str] = []
        self.unlinks: list[tuple[str, str]] = []
        for owner, name in ((backup_mod, "run_worker"), (backup_mod, "create_partial"),
                            (Store, "_live_page_bytes_side"), (Store, "_side_connection")):
            real = getattr(owner, name)
            monkeypatch.setattr(owner, name, (lambda n, r: lambda *a, **k: (self.calls.append(n), r(*a, **k))[1])(name, real))
        real_unlink = backup_mod.unlink_if_unchanged

        def unlink(dfd, entry):
            outcome = real_unlink(dfd, entry)
            self.unlinks.append((entry.name, outcome))
            return outcome

        monkeypatch.setattr(backup_mod, "unlink_if_unchanged", unlink)

    @property
    def deleted(self) -> list[str]:
        return [n for n, o in self.unlinks if o == "deleted"]


def real_backups(tmp_path: Path, monkeypatch, n: int, preambles: dict[int, str] | None = None) -> Store:
    store = make_store(tmp_path, 300)
    for i in range(n):
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", (preambles or {}).get(i, ""))
        store.create_backup("daily", limits=limits(max_seconds=3.0, grace_seconds=0.3))
        time.sleep(1.05)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    return store


def history(tmp_path: Path, *, recorded: tuple[int, ...] = ()) -> tuple[Store, Path]:
    """Four hand-made recognized daily files; a valid record listing only `recorded`."""
    store = make_store(tmp_path, 300)
    backups = tmp_path / "backups"
    backups.mkdir()
    for ts in (100, 200, 300, 400):
        (backups / f"shield-{ts}.db").write_bytes(f"historical sentinel {ts}".encode())
    register_backups(backups)
    entries = {k: v for k, v in record(backups).items() if int(k.split("-")[1].split(".")[0]) in recorded}
    (backups / backup_mod.MANIFEST_NAME).write_text(json.dumps({"version": 1, "entries": entries}))
    os.chmod(backups / backup_mod.MANIFEST_NAME, 0o600)
    return store, backups


def assert_incomplete_and_untouched(backups: Path, before: dict, seen: Seen, outcome: dict | None = None):
    assert snap(backups) == before and seen.deleted == []
    if outcome is not None:
        assert outcome["status"] == "refused_provenance_incomplete"
        assert "backup_provenance_incomplete" in outcome["detail"]
        assert {"run_worker", "create_partial", "_live_page_bytes_side", "_side_connection"}.isdisjoint(seen.calls)


# ------------------------------------------------------------ 1-5: incomplete records


@pytest.mark.parametrize("recorded", [(), (300, 400)], ids=["empty_record", "partial_record"])
def test_01_02_a_valid_record_missing_files_suspends_everything(tmp_path, monkeypatch, recorded):
    store, backups = history(tmp_path, recorded=recorded)
    before = snap(backups)
    seen = Seen(monkeypatch)
    pruned = store.prune_backups(3)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    unmatched = {f"shield-{ts}.db" for ts in (100, 200, 300, 400) if ts not in recorded}
    assert_incomplete_and_untouched(backups, before, seen, outcome)
    assert pruned["deleted"] == 0 and "pruning suspended" in pruned["pruning_suspended"]
    assert pruned["provenance_gaps"] == dict.fromkeys(unmatched, "unmatched")
    assert not any(e for n, e in record(backups).items() if n in unmatched)          # never adopted


def test_03_an_identity_mismatch_suspends_everything(tmp_path, monkeypatch):
    store, backups = history(tmp_path, recorded=(100, 200, 300, 400))
    (backups / "shield-200.db").unlink()
    (backups / "shield-200.db").write_bytes(b"a different file under a recorded name")
    before = snap(backups)
    seen = Seen(monkeypatch)
    pruned = store.prune_backups(1)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert_incomplete_and_untouched(backups, before, seen, outcome)
    assert pruned["provenance_gaps"] == {"shield-200.db": "identity_mismatch"}


@pytest.mark.parametrize("cause", ["pending", "indeterminate"])
def test_04_05_a_pending_or_indeterminate_file_suspends_pruning_but_not_safe_copies(tmp_path, monkeypatch, cause):
    store = real_backups(tmp_path, monkeypatch, 3, {0: FAIL if cause == "pending" else STALL_DIR})
    backups = tmp_path / "backups"
    unresolved = next(n for n, v in record(backups).items() if v.get("state") == "pending")
    before = snap(backups)
    seen = Seen(monkeypatch)
    pruned = store.prune_backups(1)
    outcome = store.create_backup("daily", limits=limits())          # needs no deletion: admitted
    store.close()
    assert pruned["deleted"] == 0 and unresolved in pruned["pruning_suspended"]
    assert outcome["status"] == "published"                            # R2F lifecycle preserved
    assert outcome["retention"]["deleted"] == 0 and outcome["retention"].get("pruning_suspended")
    after = snap(backups)
    old = {n: v for n, v in before.items() if n.endswith(".db")}
    assert {n: after[n] for n in old} == old and seen.deleted == []   # the record legitimately grew


# ------------------------------------------------------------ 6-9: legitimate operation


def test_06_a_complete_record_allows_count_pruning(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 3)
    seen = Seen(monkeypatch)
    pruned = store.prune_backups(1)
    store.close()
    assert pruned["deleted"] == 2 and len(seen.deleted) == 2 and not pruned.get("pruning_suspended")


def test_07_a_complete_record_allows_budget_pruning(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 3)
    sizes = [p.stat().st_size for p in (tmp_path / "backups").iterdir() if p.name.endswith(".db")]
    outcome = store.create_backup("daily", limits=limits(budget_bytes=sum(sizes) + max(sizes) // 4))
    store.close()
    pruned = outcome["report"].get("pruned") or []
    assert outcome["status"] == "published" and pruned
    assert {p["reason"] for p in pruned} == {"global_budget"} and {p["outcome"] for p in pruned} == {"deleted"}


def test_08_a_valid_empty_record_in_an_empty_directory_is_managed(tmp_path):
    store = make_store(tmp_path, 300)
    backups = tmp_path / "backups"
    backups.mkdir()
    (backups / backup_mod.MANIFEST_NAME).write_bytes(b'{"entries": {}, "version": 1}')
    os.chmod(backups / backup_mod.MANIFEST_NAME, 0o600)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "published" and record(backups)[Path(outcome["path"]).name]["state"] == "verified"


def test_09_genuine_fresh_bootstrap(tmp_path):
    store = make_store(tmp_path, 300)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "published" and outcome["report"]["manifest_state"] == "absent"


# ------------------------------------------------------------ 10-12: earlier states


def test_10_dual_loss_is_still_undetermined(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 2)
    (tmp_path / "backups" / backup_mod.MANIFEST_NAME).unlink()
    store.conn.execute("DELETE FROM baseline WHERE key=?", (store_mod.MANIFEST_ESTABLISHED_KEY,))
    store.conn.commit()
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert outcome["status"] == "refused_provenance_undetermined"


@pytest.mark.parametrize("how", ["malformed", "unreadable"])
def test_11_12_malformed_or_unreadable_record_is_still_refused(tmp_path, monkeypatch, how):
    if how == "unreadable" and os.geteuid() == 0:
        pytest.skip("root reads a mode-000 file")
    store = real_backups(tmp_path, monkeypatch, 2)
    path = tmp_path / "backups" / backup_mod.MANIFEST_NAME
    if how == "malformed":
        path.write_bytes(b"{ broken")
    else:
        os.chmod(path, 0)
    outcome = store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1, budget_bytes=1)
    store.close()
    os.chmod(path, 0o600)
    assert outcome["status"] == "refused_unsafe" and pruned["deleted"] == 0


# ------------------------------------------------------------ 13-16: the destructive boundary


def entries_of(backups: Path) -> list:
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return [e for e in backup_mod.inventory(dfd, backup_mod.read_manifest(dfd)) if e.kind == "managed"]
    finally:
        os.close(dfd)


def unlink_all(backups: Path, entries: list) -> list[str]:
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return [backup_mod.unlink_if_unchanged(dfd, e) for e in entries]
    finally:
        os.close(dfd)


def test_13_the_direct_helper_refuses_unmatched_and_suspended_targets(tmp_path):
    store, backups = history(tmp_path, recorded=(300, 400))
    store.close()
    before = snap(backups)
    outcomes = unlink_all(backups, entries_of(backups))                # verified AND unmatched targets
    assert set(outcomes) == {"refused_provenance"} and snap(backups) == before


def test_14_a_forged_plan_is_refused(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 3)
    backups = tmp_path / "backups"
    (backups / "shield-1000000000.db").write_bytes(b"unmatched")
    before = snap(backups)
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    try:
        forged = backup_mod.PrunePlan(deletions=[(e, "forged") for e in
                                                 backup_mod.inventory(dfd, backup_mod.read_manifest(dfd))
                                                 if e.kind == "managed"])
        done = store._execute_prune(dfd, forged)
    finally:
        os.close(dfd)
        store.close()
    assert {d["outcome"] for d in done} == {"refused_provenance"} and snap(backups) == before


@pytest.mark.parametrize("swap", ["empty_record", "partial_record"])
def test_15_the_record_changed_between_planning_and_unlink(tmp_path, monkeypatch, swap):
    store = real_backups(tmp_path, monkeypatch, 3)
    backups = tmp_path / "backups"
    planned = sorted(entries_of(backups), key=lambda e: e.ts)[:-1]   # a valid plan, newest kept
    entries = record(backups)
    kept = {} if swap == "empty_record" else {max(entries): entries[max(entries)]}
    (backups / backup_mod.MANIFEST_NAME).write_text(json.dumps({"version": 1, "entries": kept}))
    before = snap(backups)
    outcomes = unlink_all(backups, planned)
    store.close()
    assert set(outcomes) == {"refused_provenance"} and snap(backups) == before


@pytest.mark.parametrize("change", ["new_unmatched_file", "target_replaced", "renamed_into_unmatched_name"])
def test_16_the_physical_inventory_changed_between_planning_and_unlink(tmp_path, monkeypatch, change):
    store = real_backups(tmp_path, monkeypatch, 3)
    backups = tmp_path / "backups"
    planned = sorted(entries_of(backups), key=lambda e: e.ts)[:-1]
    if change == "new_unmatched_file":
        (backups / "shield-1000000000.db").write_bytes(b"appeared after the plan")
    elif change == "target_replaced":
        target = backups / planned[0].name
        data = target.read_bytes()
        target.unlink()
        target.write_bytes(data)                                       # same bytes, new inode
    else:
        os.rename(backups / planned[0].name, backups / "shield-1000000001.db")   # now unmatched
    before = snap(backups)
    outcomes = unlink_all(backups, planned)
    store.close()
    assert "deleted" not in outcomes and snap(backups) == before


# ------------------------------------------------------------ 17-22: admission and budget


def test_17_manual_admission_is_refused(tmp_path, monkeypatch):
    store, backups = history(tmp_path, recorded=(400,))
    before = snap(backups)
    seen = Seen(monkeypatch)
    outcome = store.create_backup("manual", limits=limits())
    store.close()
    assert_incomplete_and_untouched(backups, before, seen, outcome)


def test_18_scheduled_admission_is_refused_and_reported(tmp_path, monkeypatch):
    store, backups = history(tmp_path, recorded=(400,))
    before = snap(backups)
    seen = Seen(monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    row = {h["metric"]: h for h in store.system_health()}["last_backup"]
    store.close()
    assert_incomplete_and_untouched(backups, before, seen)
    assert "refused_provenance_incomplete" in row["detail"] and row["state"] != "healthy"
    assert "run_worker" not in seen.calls


def test_19_pre_migration_admission_is_refused_and_nothing_migrates(tmp_path, monkeypatch):
    store, backups = history(tmp_path, recorded=(400,))
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    before = snap(backups)
    seen = Seen(monkeypatch)
    with pytest.raises(DatabaseUnavailableError, match="backup_provenance_incomplete"):
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True)
    conn = sqlite3.connect(tmp_path / "shield.db")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    assert version == store_mod.SCHEMA_VERSION - 1
    assert_incomplete_and_untouched(backups, before, seen)


def test_20_an_unregistered_preinst_copy_in_managed_storage_is_unresolved(tmp_path, monkeypatch):
    """Today's packaging preinst writes `shield-pre-upgrade-<ts>.db` without a record."""
    store = real_backups(tmp_path, monkeypatch, 2)
    backups = tmp_path / "backups"
    (backups / f"shield-pre-upgrade-{int(time.time()) - 3600}.db").write_bytes(b"preinst copy, no record")
    before = snap(backups)
    seen = Seen(monkeypatch)
    outcome = store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1)
    store.close()
    assert_incomplete_and_untouched(backups, before, seen, outcome)
    assert list(pruned["provenance_gaps"].values()) == ["unmatched"]


def test_21_restarts_preserve_unmatched_files(tmp_path, monkeypatch):
    store, backups = history(tmp_path, recorded=(300, 400))
    store.close()
    before = snap(backups)
    seen = Seen(monkeypatch)
    for _ in range(3):
        store = Store(tmp_path / "shield.db", allow_migration=True)
        outcome = store.create_backup("daily", limits=limits())
        store.prune_backups(1, budget_bytes=1)
        store.close()
        assert_incomplete_and_untouched(backups, before, seen, outcome)


def test_22_budget_pressure_with_a_pending_file_skips_instead_of_deleting(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 3, {0: FAIL})
    backups = tmp_path / "backups"
    before = snap(backups)
    seen = Seen(monkeypatch)
    outcome = store.create_backup("daily", limits=limits(budget_bytes=sum(v[1] for v in before.values())))
    store.close()
    assert outcome["status"] == "skipped_budget" and "pruning suspended" in outcome["detail"]
    assert snap(backups) == before and seen.deleted == [] and "run_worker" not in seen.calls


# ------------------------------------------------------------ 23-25: lifecycle


def test_23_successful_backups_keep_legitimate_retention(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 5)                    # post-success count prune (keep 3)
    names = sorted(p.name for p in (tmp_path / "backups").iterdir() if p.name.endswith(".db"))
    entries = record(tmp_path / "backups")
    store.close()
    assert len(names) == 3 and all(entries[n]["state"] == "verified" for n in names)


def test_24_the_newest_verified_copy_is_never_deleted_even_by_a_forged_plan(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 3)
    store.close()
    backups = tmp_path / "backups"
    newest = max(entries_of(backups), key=lambda e: e.ts)
    assert unlink_all(backups, [newest]) == ["refused_provenance"] and (backups / newest.name).exists()


def test_25_worker_pending_registration_still_works_and_adopts_nothing(tmp_path, monkeypatch):
    store = real_backups(tmp_path, monkeypatch, 1)
    backups = tmp_path / "backups"
    outcome = store.create_backup("daily", limits=limits())          # pending -> verified
    phases = outcome["report"]["publication_timeline"]
    assert outcome["status"] == "published" and "pending_recorded" in phases and "recorded" in phases
    stranger = backups / "shield-1000000000.db"                         # appears during the copy
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", f"""
import shield.agent.backup as _b
def _stage(name):
    if name == "before_rename":
        open({str(stranger)!r}, "wb").write(b"appeared after admission")
_b._stage = _stage
""")
    time.sleep(1.05)
    raced = store.create_backup("daily", limits=limits())
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    store.close()
    assert raced["status"] == "refused_unsafe" and "backup_provenance_incomplete" in raced["detail"]
    assert not Path(raced["path"]).exists() and stranger.name not in record(backups)   # not adopted
