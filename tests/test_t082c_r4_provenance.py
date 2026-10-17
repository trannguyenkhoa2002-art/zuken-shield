"""Task 082-C-R4: backup provenance classes and the destructive boundary.

A fresh  - no record, no recognized backup state: initialised as before.
B managed - a readable, trusted record: the approved retention applies.
C lost/damaged - baseline says a record existed, or the record is unreadable: refused (R3).
D undetermined - no record and no baseline, but recognized backup state exists: nothing is
  deleted, published, recorded or migrated; `refused_provenance_undetermined`.
The destructive helper `backup.unlink_if_unchanged` re-derives provenance itself at the
moment of deletion, so no caller can delete a recognized backup outside class B.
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
from tests.test_t082c_backup_copy import limits, make_store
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
    """Every entry (inode, size, hash) except the empty directory lock, which admission may
    create to evaluate the state under the lock (asserted empty separately)."""
    lock = backups / backup_mod.LOCK_NAME
    assert not lock.exists() or lock.stat().st_size == 0
    out = {}
    for p in sorted(backups.iterdir()):
        if p.name == backup_mod.LOCK_NAME:
            continue
        st = p.lstat()
        digest = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() and not p.is_symlink() else None
        out[p.name] = (st.st_ino, st.st_size, digest)
    return out


class Boundaries:
    def __init__(self, monkeypatch):
        self.calls: list[str] = []
        for owner, name in ((backup_mod, "run_worker"), (backup_mod, "create_partial"),
                            (Store, "_live_page_bytes_side"), (Store, "_side_connection"),
                            (Store, "_execute_prune"), (Store, "_remove_stale_partials")):
            monkeypatch.setattr(owner, name, self._wrap(name, getattr(owner, name)))
        self.unlinks: list[tuple[str, str]] = []
        real = backup_mod.unlink_if_unchanged

        def unlink(dfd, entry):
            outcome = real(dfd, entry)
            self.unlinks.append((entry.name, outcome))
            return outcome

        monkeypatch.setattr(backup_mod, "unlink_if_unchanged", unlink)

    def _wrap(self, name, real):
        def wrapped(*a, **k):
            self.calls.append(name)
            return real(*a, **k)
        return wrapped


def managed(tmp_path: Path, monkeypatch, n: int = 4, preambles: dict[int, str] | None = None) -> Store:
    """A genuinely managed directory: n real daily backups (some optionally degraded)."""
    store = make_store(tmp_path)
    for i in range(n):
        monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", (preambles or {}).get(i, ""))
        store.create_backup("daily", limits=limits(max_seconds=3.0, grace_seconds=0.3))
        time.sleep(1.05)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    return store


def lose(store: Store, tmp_path: Path, *, record: bool = True, baseline: bool = True) -> None:
    if record:
        (tmp_path / "backups" / backup_mod.MANIFEST_NAME).unlink()
    if baseline:
        store.conn.execute("DELETE FROM baseline WHERE key=?", (store_mod.MANIFEST_ESTABLISHED_KEY,))
        store.conn.commit()


def restart(tmp_path: Path) -> Store:
    return Store(tmp_path / "shield.db", allow_migration=True)


def assert_undetermined_and_untouched(backups: Path, before: dict, outcome: dict | None, seen: Boundaries):
    assert snap(backups) == before                                   # every hash, inode, size unchanged
    assert not (backups / backup_mod.MANIFEST_NAME).exists()         # no silent re-bootstrap
    assert [u for u in seen.unlinks if u[1] == "deleted"] == []
    if outcome is not None:
        assert outcome["status"] == "refused_provenance_undetermined"
        assert "backup_provenance_undetermined" in outcome["detail"]
        assert {"run_worker", "create_partial", "_live_page_bytes_side", "_side_connection"}.isdisjoint(seen.calls)


# ------------------------------------------------------------- 1-3: which anchor is lost


def test_01_record_lost_baseline_kept_is_refused(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=2)
    lose(store, tmp_path, baseline=False)
    before = snap(tmp_path / "backups")
    outcome = store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1, budget_bytes=1)
    store.close()
    assert outcome["status"] == "refused_unsafe" and "missing" in outcome["detail"]
    assert pruned["deleted"] == 0 and snap(tmp_path / "backups") == before


def test_02_baseline_lost_record_kept_stays_managed(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=2)
    lose(store, tmp_path, record=False)
    outcome = store.create_backup("daily", limits=limits())
    established = store.get_baseline(store_mod.MANIFEST_ESTABLISHED_KEY)
    store.close()
    assert outcome["status"] == "published" and established == "1"   # re-anchored from the record


@pytest.mark.parametrize("n", [2, 5])
def test_03_04_05_both_lost_nothing_is_pruned_or_admitted(tmp_path, monkeypatch, n):
    store = managed(tmp_path, monkeypatch, n=n)
    lose(store, tmp_path)
    store.close()
    backups = tmp_path / "backups"
    if n == 5:                                                         # over the count of 3
        for ts in (1000000001, 1000000002):
            (backups / f"shield-{ts}.db").write_bytes(f"older daily {ts}".encode())
    before = snap(backups)
    store = restart(tmp_path)
    seen = Boundaries(monkeypatch)
    pruned = store.prune_backups(1)                                    # over-count for n=5
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert_undetermined_and_untouched(backups, before, outcome, seen)
    assert pruned["deleted"] == 0 and "backup_provenance_undetermined" in pruned["skipped"]
    assert set(pruned["unresolved"].values()) == {"provenance_undetermined"}
    assert len(pruned["unresolved"]) == len([k for k in before if k.endswith(".db")])   # counted, never verified


def test_06_global_budget_exceeded_skips_and_preserves(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=3)
    lose(store, tmp_path)
    store.close()
    backups = tmp_path / "backups"
    before = snap(backups)
    store = restart(tmp_path)
    seen = Boundaries(monkeypatch)
    pruned = store.prune_backups(3, budget_bytes=1)
    outcome = store.create_backup("daily", limits=limits(budget_bytes=1))
    store.close()
    assert_undetermined_and_untouched(backups, before, outcome, seen)
    assert pruned["deleted"] == 0 and pruned["managed_bytes"] >= sum(v[1] for k, v in before.items()
                                                                    if k.endswith(".db"))


def test_07_the_destructive_helper_itself_refuses_without_provenance(tmp_path, monkeypatch):
    """Even a caller that bypasses every admission check cannot delete a recognized backup."""
    store = managed(tmp_path, monkeypatch, n=2)
    lose(store, tmp_path)
    store.close()
    backups = tmp_path / "backups"
    before = snap(backups)
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    try:
        entries = [e for e in backup_mod.inventory(dfd, {"entries": {}}) if e.kind == "managed"]
        outcomes = [backup_mod.unlink_if_unchanged(dfd, e) for e in entries]
        store = restart(tmp_path)
        # A FORGED deletion plan (R5: `plan_prune` itself now suspends over unresolved files).
        plan = backup_mod.PrunePlan(deletions=[(e, "forged") for e in entries])
        executed = store._execute_prune(dfd, plan)
        store.close()
    finally:
        os.close(dfd)
    assert outcomes and set(outcomes) == {"refused_provenance"}
    assert executed and {d["outcome"] for d in executed} == {"refused_provenance"}
    assert snap(backups) == before


def test_08_the_scheduled_maintenance_pass_is_refused_and_reported(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=2)
    lose(store, tmp_path)
    store.set_baseline("database_last_backup", "0")
    backups = tmp_path / "backups"
    before = snap(backups)
    seen = Boundaries(monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    row = {h["metric"]: h for h in store.system_health()}["last_backup"]
    streak = store.get_baseline("backup_consecutive_failures")
    store.close()
    assert_undetermined_and_untouched(backups, before, None, seen)
    assert "refused_provenance_undetermined" in row["detail"] and row["state"] != "healthy"
    assert streak == "1" and "run_worker" not in seen.calls           # retry semantics: unsuccessful


def test_09_a_manual_backup_is_refused(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=2)
    lose(store, tmp_path)
    backups = tmp_path / "backups"
    before = snap(backups)
    seen = Boundaries(monkeypatch)
    outcome = store.create_backup("manual", limits=limits())
    store.close()
    assert_undetermined_and_untouched(backups, before, outcome, seen)


@pytest.mark.parametrize("origin", ["dual_loss", "pre_082c_upgrade"])
def test_10_a_mandatory_pre_migration_backup_is_refused_and_nothing_migrates(tmp_path, monkeypatch, origin):
    backups = tmp_path / "backups"
    if origin == "dual_loss":
        store = managed(tmp_path, monkeypatch, n=2)
        lose(store, tmp_path)
        store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
        store.conn.commit()
        store.close()
    else:
        # An installation that predates the verification record, upgraded by the package:
        # preinst left a pre-upgrade copy that cannot be reused (it is not this state).
        store = make_store(tmp_path, 500)
        store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
        store.conn.commit()
        store.close()
        backups.mkdir()
        (backups / f"shield-pre-upgrade-{int(time.time()) - 7200}.db").write_bytes(b"older preinst copy")
        (backups / "shield-1700000000.db").write_bytes(b"pre-082-C daily copy")
    before = snap(backups)
    seen = Boundaries(monkeypatch)
    with pytest.raises(DatabaseUnavailableError, match="backup_provenance_undetermined") as raised:
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True)
    conn = sqlite3.connect(tmp_path / "shield.db")
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    conn.close()
    assert "schema was NOT changed" in str(raised.value) and version == store_mod.SCHEMA_VERSION - 1
    assert_undetermined_and_untouched(backups, before, None, seen)
    assert "run_worker" not in seen.calls and "_live_page_bytes_side" not in seen.calls


def test_11_repeated_restarts_change_nothing(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=3)
    lose(store, tmp_path)
    store.close()
    backups = tmp_path / "backups"
    before = snap(backups)
    seen = Boundaries(monkeypatch)
    for _ in range(3):
        store = restart(tmp_path)
        outcome = store.create_backup("daily", limits=limits())
        store.prune_backups(1, budget_bytes=1)
        store.close()
        assert_undetermined_and_untouched(backups, before, outcome, seen)


# ------------------------------------------------------------- 12-14: what else is there


def test_12_13_unknown_pending_and_indeterminate_files_are_all_preserved(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=4, preambles={0: FAIL, 1: STALL_DIR})   # pending, indeterminate
    states = {k: v.get("state") for k, v in
              json.loads((tmp_path / "backups" / backup_mod.MANIFEST_NAME).read_text())["entries"].items()}
    lose(store, tmp_path)
    store.close()
    backups = tmp_path / "backups"
    (backups / "operator-notes.txt").write_bytes(b"keep me")
    (backups / "shield-5.db.0123456789abcdef.partial").write_bytes(b"a stale partial")
    before = snap(backups)
    store = restart(tmp_path)
    seen = Boundaries(monkeypatch)
    pruned = store.prune_backups(1, budget_bytes=1)
    outcome = store.create_backup("daily", limits=limits())
    store.close()
    assert sorted(states.values()).count("pending") == 2               # the two unresolved ones
    assert_undetermined_and_untouched(backups, before, outcome, seen)
    assert pruned["deleted"] == 0 and pruned.get("temporary_deleted", 0) == 0   # not even the partial


def test_14_symlinks_and_replaced_files_are_never_deleted(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=4)
    backups = tmp_path / "backups"
    names = sorted(p.name for p in backups.iterdir() if p.name.endswith(".db"))
    replaced = backups / names[0]
    replaced.unlink()
    replaced.write_bytes(b"replaced by someone else")                  # identity mismatch
    victim = tmp_path / "victim"
    victim.write_bytes(b"outside")
    (backups / "shield-1000000001.db").symlink_to(victim)             # oldest name, a symlink
    before = snap(backups)
    dfd = os.open(backups, os.O_RDONLY | os.O_DIRECTORY)
    try:
        mismatched = next(e for e in backup_mod.inventory(dfd, backup_mod.read_manifest(dfd)) if e.name == names[0])
        direct = backup_mod.unlink_if_unchanged(dfd, mismatched)       # even asked directly: refused
    finally:
        os.close(dfd)
    pruned = store.prune_backups(1)
    store.close()
    after = snap(backups)
    assert direct == "refused_provenance" and mismatched.unresolved == "identity_mismatch"
    assert after[names[0]] == before[names[0]] and (backups / "shield-1000000001.db").is_symlink()
    assert victim.read_bytes() == b"outside"
    assert names[0] not in [d["name"] for d in pruned["deletions"] if d["outcome"] == "deleted"]


# ------------------------------------------------------------- 15-17: legitimate operation


def test_15_an_empty_fresh_directory_is_initialised(tmp_path):
    store = make_store(tmp_path)
    outcome = store.create_backup("daily", limits=limits())
    established = store.get_baseline(store_mod.MANIFEST_ESTABLISHED_KEY)
    store.close()
    assert outcome["status"] == "published" and outcome["report"]["manifest_state"] == "absent"
    assert (tmp_path / "backups" / backup_mod.MANIFEST_NAME).exists() and established == "1"


def test_16_valid_managed_storage_keeps_authorised_count_pruning(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=3)                        # 3 verified daily copies
    pruned = store.prune_backups(1)
    store.close()
    names = sorted(p.name for p in (tmp_path / "backups").iterdir() if p.name.endswith(".db"))
    assert pruned["deleted"] == 2 and {d["outcome"] for d in pruned["deletions"]} == {"deleted"}
    assert len(names) == 1


def test_17_valid_managed_storage_keeps_authorised_budget_pruning(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=3)
    sizes = [p.stat().st_size for p in (tmp_path / "backups").iterdir() if p.name.endswith(".db")]
    outcome = store.create_backup("daily", limits=limits(budget_bytes=sum(sizes) + max(sizes) // 4))
    store.close()
    pruned = outcome["report"].get("pruned") or []
    assert outcome["status"] == "published"
    assert pruned and {p["reason"] for p in pruned} == {"global_budget"} and {p["outcome"] for p in pruned} == {"deleted"}


# ------------------------------------------------------------- 18-20: record states


def test_18_a_readable_but_malformed_record_is_refused(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=2)
    (tmp_path / "backups" / backup_mod.MANIFEST_NAME).write_bytes(b'{"version": 1, "entries": "nope"}')
    before = snap(tmp_path / "backups")
    outcome = store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1, budget_bytes=1)
    store.close()
    assert outcome["status"] == "refused_unsafe" and pruned["deleted"] == 0
    assert snap(tmp_path / "backups") == before


def test_19_a_record_removed_during_admission_is_never_recreated(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=2)
    record = tmp_path / "backups" / backup_mod.MANIFEST_NAME
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", f"""
import os
import shield.agent.backup as _b
def _stage(name):
    if name == "before_rename":
        os.unlink({str(record)!r})
_b._stage = _stage
""")
    outcome = store.create_backup("daily", limits=limits())
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    later = store.prune_backups(1, budget_bytes=1)
    store.close()
    assert outcome["status"] == "refused_unsafe" and "disappeared after admission" in outcome["detail"]
    assert not Path(outcome["path"]).exists() and not record.exists()
    assert later["deleted"] == 0                                       # baseline knows: lost, not fresh


def test_20_an_operator_restored_record_restores_management_without_touching_bytes(tmp_path, monkeypatch):
    store = managed(tmp_path, monkeypatch, n=3, preambles={0: FAIL})  # one pending
    record = tmp_path / "backups" / backup_mod.MANIFEST_NAME
    saved = record.read_bytes()
    lose(store, tmp_path)
    store.close()
    backups = tmp_path / "backups"
    store = restart(tmp_path)
    assert store.create_backup("daily", limits=limits())["status"] == "refused_provenance_undetermined"
    before = {k: v for k, v in snap(backups).items() if k.endswith(".db")}
    record.write_bytes(saved)                                          # operator resolution
    os.chmod(record, 0o600)
    time.sleep(1.05)
    outcome = store.create_backup("daily", limits=limits())
    pruned = store.prune_backups(1)
    store.close()
    after = snap(backups)
    pending = [k for k, v in json.loads(saved)["entries"].items() if v["state"] == "pending"]
    assert outcome["status"] == "published"
    assert all(after[k] == v for k, v in before.items() if k in pending)   # protected bytes unchanged
    assert pruned["unresolved"].get(pending[0]) == "pending"           # its protection is back
