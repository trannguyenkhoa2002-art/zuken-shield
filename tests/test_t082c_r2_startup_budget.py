"""Task 082-C-R2 (Codex R1-QA-03): one shared start-up storage budget.

Coordinator provisional decision: 240 s for the expensive start-up storage work inside
systemd's TimeoutStartSec=300. One absolute monotonic deadline (the agent derives it from
its own process start) is shared by the pre-migration backup, recovery salvage + restore,
the migration and the recovered database's schema completion. Per-operation limits are
ceilings; a cleanup margin (2 x grace + 1 s) is kept back; without time an operation does
not start; a mandatory pre-migration backup that cannot finish stops the start (typed,
exit 75) with the schema unchanged; a recovery that cannot finish stays pending.
Deadlines are short and injected (with room for a slow worker start-up under load); nothing
waits 240 s.
"""
from __future__ import annotations

import inspect
import os
import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from tests.test_health_recovery import _corrupt_region
from tests.test_t082c_backup_copy import make_store, worker_preamble
from tests.test_t082c_quarantine_recovery import corrupt_db, sha


@pytest.fixture(autouse=True)
def short_grace(monkeypatch):
    monkeypatch.setenv("SHIELD_BACKUP_GRACE_SECONDS", "0.3")     # margin = 2 x 0.3 + 1 = 1.6 s


MARGIN = 1.6


def outdated_db(tmp_path: Path, rows: int = 2000) -> Path:
    store = make_store(tmp_path, rows)
    store.conn.execute(f"PRAGMA user_version={store_mod.SCHEMA_VERSION - 1}")
    store.conn.commit()
    store.close()
    return tmp_path / "shield.db"


def user_version(path: Path) -> int:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


def capture_workers(monkeypatch) -> list[dict]:
    seen: list[dict] = []
    real = backup_mod.run_worker

    def capture(spec, **kw):
        seen.append({"op": spec["op"], "deadline": kw["deadline"], "offered_s": kw["deadline"] - time.monotonic()})
        return real(spec, **kw)

    monkeypatch.setattr(backup_mod, "run_worker", capture)
    return seen


def premigration_files(tmp_path: Path) -> list[str]:
    backups = tmp_path / "backups"
    return sorted(p.name for p in backups.iterdir() if p.name.startswith("shield-pre-migration-")) \
        if backups.is_dir() else []


# ------------------------------------------------------------------- the shared deadline


def test_the_budget_is_240_s_and_the_environment_can_only_lower_it(monkeypatch):
    assert store_mod.STARTUP_STORAGE_BUDGET_S == 240.0
    monkeypatch.setenv("SHIELD_STARTUP_STORAGE_BUDGET_SECONDS", "1000")
    assert store_mod.startup_storage_budget_seconds() == 240.0
    monkeypatch.setenv("SHIELD_STARTUP_STORAGE_BUDGET_SECONDS", "30")
    assert store_mod.startup_storage_budget_seconds() == 30.0
    monkeypatch.setenv("SHIELD_STARTUP_STORAGE_BUDGET_SECONDS", "nonsense")
    assert store_mod.startup_storage_budget_seconds() == 240.0


def test_the_pre_migration_backup_gets_the_shared_remainder_not_its_own_300_s(tmp_path, monkeypatch):
    path = outdated_db(tmp_path)
    seen = capture_workers(monkeypatch)
    startup_deadline = time.monotonic() + 20                          # 220 s already spent elsewhere
    store = Store(path, recover_corrupt=True, allow_migration=True, startup_deadline=startup_deadline)
    ops = store.startup_storage["operations"]
    store.close()
    assert [w["op"] for w in seen] == ["backup"]
    assert seen[0]["deadline"] <= startup_deadline - MARGIN + 0.01    # capped, cleanup margin kept
    assert seen[0]["offered_s"] < 20 - MARGIN + 0.01
    assert ops[0]["operation"] == "pre_migration_backup" and ops[0]["status"] == "completed"
    assert user_version(path) == store_mod.SCHEMA_VERSION              # migrated within budget


def test_a_lower_per_operation_ceiling_still_applies(tmp_path, monkeypatch):
    monkeypatch.setenv("SHIELD_BACKUP_MAX_SECONDS", "7")
    path = outdated_db(tmp_path)
    seen = capture_workers(monkeypatch)
    Store(path, recover_corrupt=True, allow_migration=True, startup_deadline=time.monotonic() + 200).close()
    assert 6 < seen[0]["offered_s"] <= 7.01


def test_a_store_that_may_migrate_starts_its_own_budget_and_a_plain_store_has_none(tmp_path, monkeypatch):
    path = outdated_db(tmp_path)
    seen = capture_workers(monkeypatch)
    before = time.monotonic()
    Store(path, recover_corrupt=True, allow_migration=True).close()   # not 300 s any more
    assert seen[0]["deadline"] <= before + 240 - MARGIN + 0.5
    plain = Store(path)
    assert plain.startup_deadline is None
    plain.close()


# ---------------------------------------------------------- mandatory pre-migration backup


def test_no_budget_left_refuses_the_pre_migration_backup_and_the_migration(tmp_path, monkeypatch):
    path = outdated_db(tmp_path)
    before = sha(path)
    seen = capture_workers(monkeypatch)
    with pytest.raises(DatabaseUnavailableError, match="schema was NOT changed") as raised:
        Store(path, recover_corrupt=True, allow_migration=True, startup_deadline=time.monotonic() + 1.0)
    assert "start-up storage budget is exhausted" in str(raised.value)
    assert seen == []                                                 # no worker started
    assert premigration_files(tmp_path) == [] and sha(path) == before
    assert user_version(path) == store_mod.SCHEMA_VERSION - 1


def test_a_pre_migration_backup_that_cannot_finish_in_the_budget_stops_the_start(tmp_path, monkeypatch):
    path = outdated_db(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(block=True))
    startup_deadline = time.monotonic() + 3.0
    started = time.monotonic()
    with pytest.raises(DatabaseUnavailableError, match="aborted_deadline") as raised:
        Store(path, recover_corrupt=True, allow_migration=True, startup_deadline=startup_deadline)
    took = time.monotonic() - started
    assert "schema was NOT changed" in str(raised.value)
    assert time.monotonic() <= startup_deadline + 0.5                  # termination fit in the margin
    assert took < 3.5
    assert premigration_files(tmp_path) == []                         # nothing published
    assert not any(n.endswith(".partial") for n in os.listdir(tmp_path / "backups"))
    assert user_version(path) == store_mod.SCHEMA_VERSION - 1         # never migrated


def test_a_pre_migration_backup_published_but_unconfirmed_never_leads_to_migration(tmp_path, monkeypatch):
    path = outdated_db(tmp_path)
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", """
import time as _t
import shield.agent.backup as _b
def _stage(name):
    if name == "dir_fsync":
        _t.sleep(30)
_b._stage = _stage
""")
    with pytest.raises(DatabaseUnavailableError, match="not confirmed") as raised:
        Store(path, recover_corrupt=True, allow_migration=True, startup_deadline=time.monotonic() + 8.0)
    assert "schema was NOT changed" in str(raised.value)
    assert len(premigration_files(tmp_path)) == 1                     # kept, never deleted
    assert user_version(path) == store_mod.SCHEMA_VERSION - 1


def test_the_budget_spent_after_the_backup_refuses_the_migration(tmp_path, monkeypatch):
    """Deadline propagation: the backup used the remainder; the migration is not started."""
    path = outdated_db(tmp_path)
    real = Store.backup_database

    def slow_backup(self, *a, **k):
        result = real(self, *a, **k)
        while time.monotonic() < self.startup_deadline:              # the rest of the budget is used up
            time.sleep(0.05)
        return result

    monkeypatch.setattr(Store, "backup_database", slow_backup)
    with pytest.raises(DatabaseUnavailableError, match="exhausted before the migration step"):
        Store(path, recover_corrupt=True, allow_migration=True, startup_deadline=time.monotonic() + 8.0)
    assert len(premigration_files(tmp_path)) == 1                     # the copy is kept
    assert user_version(path) == store_mod.SCHEMA_VERSION - 1


# ------------------------------------------------------------------------------ recovery


def corrupt_with_backup(tmp_path: Path) -> Path:
    path = corrupt_db(tmp_path, rows=4000, backup=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)
    return path


def test_no_budget_left_keeps_the_recovery_pending(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    seen = capture_workers(monkeypatch)
    with pytest.raises(DatabaseUnavailableError, match="recovery pending: the shared start-up storage budget"):
        Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False,
              startup_deadline=time.monotonic() + 1.0)
    names = {p.name for p in tmp_path.iterdir()}
    assert seen == []
    assert "shield.db.recovery-pending.json" in names and not path.exists()
    assert any(n.startswith("shield.db.corrupt.") for n in names)    # evidence preserved
    store = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)  # next start
    outcome = store.recovery["outcome"]
    store.close()
    assert outcome in ("salvaged", "restored_from_backup")


def test_salvage_and_restore_share_one_budget_capped_deadline(tmp_path, monkeypatch):
    path = corrupt_with_backup(tmp_path)
    seen = capture_workers(monkeypatch)
    startup_deadline = time.monotonic() + 30
    store = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False,
                  startup_deadline=startup_deadline)
    store.close()
    assert [w["op"] for w in seen][:2] == ["salvage", "inspect"]
    assert len({round(w["deadline"], 6) for w in seen}) == 1          # never restarted per worker
    assert seen[0]["deadline"] <= startup_deadline - MARGIN + 0.01


def test_a_restore_with_no_budget_left_keeps_the_verified_salvage_degraded(tmp_path, monkeypatch):
    """Salvage used the budget; the restore does not start; the salvaged database is used,
    the quarantined original and the backup are kept and the outcome says restore skipped."""
    path = corrupt_with_backup(tmp_path)
    real_salvage = Store._salvage_bounded

    def salvage_then_spend(self, root_fd, quarantined_name, deadline, limits, record):
        result = real_salvage(self, root_fd, quarantined_name, deadline, limits, record)
        while time.monotonic() < deadline:
            time.sleep(0.05)
        return result

    monkeypatch.setattr(Store, "_salvage_bounded", salvage_then_spend)
    store = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False,
                  startup_deadline=time.monotonic() + 6)
    rec = store.recovery
    workers = list(store.last_recovery_workers)
    store.close()
    assert rec["outcome"] == "salvaged" and "aborted_deadline" in rec["restore_skipped"]
    assert any(w.get("not_started") for w in workers)                 # no new expensive operation
    assert (tmp_path / "backups" / "shield-1.db").exists()
    assert Path(rec["quarantined_path"]).exists()
    assert not Store.recovery_marker_path(path).exists()


def test_the_budget_spent_before_the_recovered_schema_keeps_the_recovery_pending(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    real = Store._complete_recovery

    def complete_then_spend(self, root_fd, record):
        result = real(self, root_fd, record)
        while time.monotonic() < self.startup_deadline:
            time.sleep(0.05)
        return result

    monkeypatch.setattr(Store, "_complete_recovery", complete_then_spend)
    with pytest.raises(DatabaseUnavailableError, match="recovery stays pending"):
        Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False,
              startup_deadline=time.monotonic() + 8)
    assert Store.recovery_marker_path(path).exists()
    monkeypatch.undo()
    store = Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    version = store.conn.execute("PRAGMA user_version").fetchone()[0]
    store.close()
    assert version == store_mod.SCHEMA_VERSION and not Store.recovery_marker_path(path).exists()


# --------------------------------------------------------------------------------- agent


def test_the_agent_starts_the_budget_at_its_process_start(tmp_path):
    from shield.agent import __main__ as agent

    source = inspect.getsource(agent.main_async)
    assert "startup_deadline=startup_storage_deadline()" in source
    ticks = os.sysconf("SC_CLK_TCK")
    # A consistent process: started 5 s BEFORE this module was imported (a process cannot
    # import its modules before it exists; the function never returns later than the import).
    age = time.monotonic() - agent._IMPORTED_MONOTONIC + 5.0
    started = time.clock_gettime(time.CLOCK_BOOTTIME) - age
    fake = tmp_path / "stat"
    fields = ["S"] + ["0"] * 18 + [str(int(started * ticks))] + ["0"] * 30
    fake.write_text("1234 (python3 x) " + " ".join(fields))
    assert abs(agent.agent_started_monotonic(str(fake)) - (agent._IMPORTED_MONOTONIC - 5.0)) < 0.2
    fake.write_text("1234 (python3 x) " + " ".join(["S"] + ["0"] * 18 + [str(int(
        (time.clock_gettime(time.CLOCK_BOOTTIME) - 1.0) * ticks))] + ["0"] * 30))
    assert agent.agent_started_monotonic(str(fake)) <= agent._IMPORTED_MONOTONIC   # never after the import
    fake.write_text("garbage")
    assert agent.agent_started_monotonic(str(fake)) == agent._IMPORTED_MONOTONIC
    assert agent.startup_storage_deadline() <= agent.agent_started_monotonic() + 240.0 + 0.01
