"""Task 082-C-R3 behavioural defect controls (Codex R2F F1, F2).

Only interfaces present before AND after R3: `create_backup`, the baselines, the maintenance
loop, `Store(...)` start-up migration, and spies on functions that exist in both trees
(`backup.run_worker`, `backup.create_partial`, `Store._live_page_bytes_side`,
`Store._remove_stale_partials`, `Store._execute_prune`). On the pre-R3 candidate every test
fails on the defect itself:

F1 - a degraded registration advances the successful-backup time, clears the failure
     streak and defers the next automatic attempt to the 24 h cadence;
F2 - an unreadable verification record is discovered only after the live-database read,
     cleanup, prune, partial creation and worker spawn.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_t082c_backup_copy import limits, make_store
from tests.test_t082c_quarantine_recovery import run_one_maintenance_pass

LATE = """
import time as _t
import shield.agent.backup as _b
_real = _b.record_verified_at
def _slow(*a, **k):
    _t.sleep(3.0)
    return _real(*a, **k)
_b.record_verified_at = _slow
"""
FAIL = """
import errno
import shield.agent.backup as _b
def _f(*a, **k):
    raise OSError(errno.EIO, "Input/output error")
_b.record_verified_at = _f
"""
MALFORMED = b'{"version": 1, "entries": {"trunc'


def degraded(tmp_path: Path, monkeypatch, preamble: str, grace: float) -> tuple[Store, dict, float]:
    store = make_store(tmp_path)
    earlier = time.time() - 2 * 86400
    store.set_baseline("database_last_backup", str(earlier))
    store.set_baseline("backup_consecutive_failures", "2")
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", preamble)
    outcome = store.create_backup("daily", limits=limits(max_seconds=3.0, grace_seconds=grace))
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", "")
    return store, outcome, earlier


@pytest.mark.parametrize("case", ["late_registration", "registration_failure"])
def test_r3dc1_a_degraded_registration_is_not_a_successful_attempt(tmp_path, monkeypatch, case):
    store, outcome, earlier = degraded(tmp_path, monkeypatch, LATE if case == "late_registration" else FAIL,
                                       3.0 if case == "late_registration" else 0.3)
    last = float(store.get_baseline("database_last_backup") or 0)
    streak = int(store.get_baseline("backup_consecutive_failures") or 0)
    store.close()
    assert outcome["status"] != "published"
    assert last == pytest.approx(earlier, abs=1e-3), "degraded attempt advanced the successful-backup time"
    assert streak >= 2, "degraded attempt cleared the failure streak"


def test_r3dc2_a_degraded_registration_keeps_the_retry_policy(tmp_path, monkeypatch):
    """After the approved retry interval (not 24 h) the scheduled backup must be due again."""
    from shield.agent import __main__ as agent

    store, outcome, _earlier = degraded(tmp_path, monkeypatch, FAIL, 0.3)
    assert outcome["status"] != "published"
    store.set_baseline("database_last_backup_attempt", str(time.time() - agent.BACKUP_RETRY_INTERVAL_S - 60))
    calls = {"n": 0}
    monkeypatch.setattr(store, "create_backup", lambda *a, **k: calls.__setitem__("n", calls["n"] + 1)
                        or {"family": "daily", "status": "published", "report": {}})
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    store.close()
    assert calls["n"] == 1, "the degraded attempt deferred the next automatic attempt to the 24 h cadence"


class Spies:
    def __init__(self, monkeypatch):
        self.calls: list[str] = []
        for owner, name in ((backup_mod, "run_worker"), (backup_mod, "create_partial"),
                            (Store, "_live_page_bytes_side"), (Store, "_remove_stale_partials"),
                            (Store, "_execute_prune")):
            real = getattr(owner, name)
            monkeypatch.setattr(owner, name, self._wrap(name, real))

    def _wrap(self, name, real):
        def wrapped(*a, **k):
            self.calls.append(name)
            return real(*a, **k)
        return wrapped


def unreadable_record(tmp_path: Path) -> tuple[Store, Path]:
    store = make_store(tmp_path)
    store.create_backup("daily", limits=limits())
    (tmp_path / "backups" / backup_mod.MANIFEST_NAME).write_bytes(MALFORMED)
    time.sleep(1.05)
    return store, tmp_path / "backups" / backup_mod.MANIFEST_NAME


@pytest.mark.parametrize("family", ["daily", "manual"])
def test_r3dc3_an_unreadable_record_refuses_before_any_backup_work(tmp_path, monkeypatch, family):
    store, record = unreadable_record(tmp_path)
    spies = Spies(monkeypatch)
    outcome = store.create_backup(family, limits=limits())
    store.close()
    assert outcome["status"] == "refused_unsafe" and record.read_bytes() == MALFORMED
    assert spies.calls == [], f"work done before the refusal: {spies.calls}"


def test_r3dc4_an_unreadable_record_refuses_the_pre_migration_backup_before_any_work(tmp_path, monkeypatch):
    store, record = unreadable_record(tmp_path)
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    spies = Spies(monkeypatch)
    with pytest.raises(DatabaseUnavailableError, match="schema was NOT changed"):
        Store(tmp_path / "shield.db", recover_corrupt=True, allow_migration=True)
    assert record.read_bytes() == MALFORMED
    assert spies.calls == [], f"work done before the refusal: {spies.calls}"
