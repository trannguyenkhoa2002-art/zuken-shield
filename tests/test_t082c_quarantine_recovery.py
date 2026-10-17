"""Task 082-C: quarantine accounting and budget (P-05), reserve (P-06), corruption recovery
into verified incremental databases, classification, and the agent's health/alerts.

Corruption is produced with the existing `_corrupt_region` helper on disposable files.
Quarantine budgets are exercised at byte scale through `quarantine_budget_bytes`.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from shield.agent import backup as backup_mod
from shield.agent import store as store_mod
from shield.agent.store import DatabaseUnavailableError, Store
from shield.common.models import Event
from tests.test_health_recovery import _corrupt_region
from tests.test_t082c_backup_copy import limits

ROOT = Path(__file__).resolve().parents[1]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def corrupt_db(tmp_path: Path, rows: int = 3000, *, backup: bool = False, mode_none: bool = False) -> Path:
    path = tmp_path / "shield.db"
    store = Store(path, allow_migration=True)
    for i in range(rows):
        store.insert_event(Event(1000.0 + i, "journal", "test", {"i": i, "pad": "p" * 200}))
    store.conn.commit()
    if backup:
        store.backup_database(tmp_path / "backups" / "shield-1.db", limits=limits())
    store.close()
    if mode_none:
        conn = sqlite3.connect(tmp_path / "backups" / "shield-1.db")
        conn.execute("PRAGMA auto_vacuum=NONE")
        conn.execute("VACUUM")                        # test fixture only: a legacy NONE backup
        conn.close()
    _corrupt_region(path, seed=3, patches=12, start=0.6, stop=1.0)
    return path


def recover(path: Path) -> Store:
    return Store(path, recover_corrupt=True, allow_migration=True, defer_integrity=False)


def mode(path: Path) -> int:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return conn.execute("PRAGMA auto_vacuum").fetchone()[0]
    finally:
        conn.close()


class Vfs:
    def __init__(self, free: int, total: int = 100 * 2**30):
        self.f_frsize, self.f_blocks, self.f_bavail = 4096, total // 4096, free // 4096


# ---------------------------------------------------------------- accounting


def test_quarantine_bytes_are_counted_without_following_symlinks(tmp_path):
    backups = tmp_path / "backups"
    backups.mkdir()
    files = {tmp_path / "shield.db.corrupt.1": 1000, tmp_path / "shield.db.corrupt.1-wal": 200,
             tmp_path / "shield.db.corrupt.1-shm": 32, tmp_path / "shield.db.corrupt.1.salvaged": 400,
             backups / "shield-5.db.failed-integrity": 300, tmp_path / "shield.db": 9999,
             backups / "shield-6.db": 9999}
    for path, size in files.items():
        path.write_bytes(b"\0" * size)
    big = tmp_path / "elsewhere.bin"
    big.write_bytes(b"\0" * 10**6)
    os.symlink(big, tmp_path / "shield.db.corrupt.2")
    q = backup_mod.quarantine_inventory(tmp_path, backups)
    assert q["bytes"] == 1000 + 200 + 32 + 400 + 300
    assert {f["path"] for f in q["files"] if f["bytes"] == 0} == {str(tmp_path / "shield.db.corrupt.2")}
    assert q["budget_bytes"] == 4096 * 2**20 and q["over_budget"] is False


def test_over_budget_is_reported(tmp_path, monkeypatch):
    (tmp_path / "shield.db.corrupt.1").write_bytes(b"\0" * 5000)
    monkeypatch.setattr(backup_mod, "quarantine_budget_bytes", lambda: 4000)
    q = backup_mod.quarantine_inventory(tmp_path, tmp_path / "backups")
    assert q["over_budget"] is True and q["bytes"] == 5000


# ---------------------------------------------------------------- recovery


def test_salvage_creates_a_verified_incremental_database(tmp_path):
    path = corrupt_db(tmp_path)
    store = recover(path)
    rec = store.recovery
    rows = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    store.close()
    assert rec["outcome"] == "salvaged" and rows > 0
    assert mode(path) == 2 and rec["auto_vacuum_mode"] == "incremental"       # 082-B requirement kept
    assert Path(rec["quarantined_path"]).exists()


def test_budget_exceeded_renames_only_and_starts_on_a_fresh_incremental_database(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    original = sha(path)
    monkeypatch.setattr(backup_mod, "quarantine_budget_bytes", lambda: 1024)
    store = recover(path)
    rec = store.recovery
    rows = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    version = store.conn.execute("PRAGMA user_version").fetchone()[0]
    store.close()
    assert rec["outcome"] == "fresh_empty" and rec["salvage_skipped"].startswith("quarantine budget")
    assert rec["quarantine"]["over_budget"] is True
    assert sha(Path(rec["quarantined_path"])) == original                     # preserved byte for byte
    assert rows == 0 and mode(path) == 2 and version == store_mod.SCHEMA_VERSION
    assert not any(".salvaged" in p.name for p in tmp_path.iterdir())         # no new copy written
    Store(path, recover_corrupt=True, allow_migration=True).close()           # restart: accepted


def test_salvage_refused_when_projected_bytes_exceed_the_budget(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    size = path.stat().st_size
    # The rename alone fits (size <= budget); the salvage copy would not (2 x size > budget).
    monkeypatch.setattr(backup_mod, "quarantine_budget_bytes", lambda: size + size // 2)
    store = recover(path)
    rec = store.recovery
    store.close()
    assert rec["outcome"] == "fresh_empty" and "projected" in rec["salvage_skipped"]


def test_restore_refused_when_the_reserve_fails(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path, backup=True)
    real_salvage = Store._salvage_bounded
    state = {"salvaged": False}

    def salvage(self, *args, **kwargs):
        result = real_salvage(self, *args, **kwargs)
        state["salvaged"] = True
        return result

    monkeypatch.setattr(Store, "_salvage_bounded", salvage)
    monkeypatch.setattr(os, "fstatvfs",
                        lambda fd: Vfs(100 * 2**30 if not state["salvaged"] else 10 * 2**30 + 1000))
    store = recover(path)
    rec = store.recovery
    store.close()
    assert rec["outcome"] == "salvaged" and rec["restored_from_backup"] is None
    assert rec["restore_skipped"].startswith("shield-1.db: free space")
    assert (tmp_path / "backups" / "shield-1.db").exists()


def test_reserve_failure_before_recovery_changes_nothing(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    original = sha(path)
    monkeypatch.setattr(os, "fstatvfs", lambda fd: Vfs(1 * 2**30))           # below the 2 GiB floor
    with pytest.raises(DatabaseUnavailableError, match="below the reserve") as raised:
        recover(path)
    monkeypatch.undo()
    assert raised.value.kind == "full"
    assert sha(path) == original and not any(".corrupt." in p.name for p in tmp_path.iterdir())


def test_a_rename_that_fails_stops_without_deleting(tmp_path, monkeypatch):
    """Task 082-C-R1: renames are no-replace (`backup.rename_noreplace`); the recovery record
    stays, so the next start resumes once the rename works."""
    path = corrupt_db(tmp_path)
    original = sha(path)
    real = backup_mod.rename_noreplace

    def rename(src_dfd, src, dst_dfd, dst):
        if ".corrupt." in dst:
            raise OSError(18, "Invalid cross-device link")
        return real(src_dfd, src, dst_dfd, dst)

    monkeypatch.setattr(backup_mod, "rename_noreplace", rename)
    with pytest.raises(DatabaseUnavailableError, match="could not be preserved by rename") as raised:
        recover(path)
    monkeypatch.undo()
    assert "moved nothing" in str(raised.value)
    assert sha(path) == original
    assert Store.recovery_marker_path(path).exists()
    store = recover(path)                                    # resumed: the rename works now
    rec = store.recovery
    store.close()
    assert rec["outcome"] == "salvaged" and not Store.recovery_marker_path(path).exists()


def test_restore_keeps_the_salvaged_database_and_never_overwrites(tmp_path):
    path = corrupt_db(tmp_path, rows=4000, backup=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)       # schema hit: salvage gets little
    store = recover(path)
    rec = store.recovery
    rows = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    store.close()
    assert rec["outcome"] == "restored_from_backup" and rows == 4000
    assert Path(rec["salvaged_path"]).exists() and Path(rec["quarantined_path"]).exists()
    assert not any(".restore." in p.name for p in tmp_path.iterdir())


def test_a_legacy_none_backup_is_restored_as_none_never_relabelled(tmp_path):
    path = corrupt_db(tmp_path, rows=4000, backup=True, mode_none=True)
    _corrupt_region(path, seed=9, patches=200, start=0.0, stop=1.0)
    store = recover(path)
    rec = store.recovery
    store.close()
    assert rec["outcome"] == "restored_from_backup"
    assert mode(path) == 0 and rec["auto_vacuum_mode"] == "none"
    assert mode(tmp_path / "backups" / "shield-1.db") == 0                # the backup itself untouched


def test_no_automatic_quarantine_deletion_anywhere(tmp_path, monkeypatch):
    path = corrupt_db(tmp_path)
    monkeypatch.setattr(backup_mod, "quarantine_budget_bytes", lambda: 1)
    store = recover(path)
    quarantined = Path(store.recovery["quarantined_path"])
    store.prune_backups(1, budget_bytes=1)
    store.create_backup("daily", limits=limits(budget_bytes=1))
    store.maintain()
    store.close()
    assert quarantined.exists()


def test_an_interrupted_recovery_resumes_on_restart(tmp_path):
    """The agent dies after the salvage was published, before the schema version is written.
    Task 082-C-R1: the recovery record (with the salvaged file's identity) is still there, so
    the next start RESUMES the recovery instead of refusing the file (082-C behaviour) - and
    without the record, the incomplete-initialisation check still refuses such a file."""
    path = corrupt_db(tmp_path)
    script = textwrap.dedent(f"""
        import os
        from pathlib import Path
        from shield.agent import store as m
        real = m.Store._create_schema
        def die(self):
            if self.recovery:
                os._exit(9)
            return real(self)
        m.Store._create_schema = die
        m.Store(Path({str(path)!r}), recover_corrupt=True, allow_migration=True, defer_integrity=False)
    """)
    proc = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, timeout=120,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert proc.returncode == 9, proc.stderr.decode()[-400:]
    assert mode(path) == 2 and Store.recovery_marker_path(path).exists()
    with pytest.raises(DatabaseUnavailableError, match="recovery is pending"):
        Store(path)                                          # only the agent resumes
    store = Store(path, recover_corrupt=True, allow_migration=True)
    rec = store.recovery
    rows = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    version = store.conn.execute("PRAGMA user_version").fetchone()[0]
    store.close()
    assert rec["outcome"] == "salvaged" and rows > 0 and version == store_mod.SCHEMA_VERSION
    assert not Store.recovery_marker_path(path).exists()
    assert any(".corrupt." in p.name for p in tmp_path.iterdir())


@pytest.mark.parametrize("message,kind", [("database is locked", "busy"), ("disk I/O error", "unavailable"),
                                          ("database or disk is full", "full"),
                                          ("attempt to write a readonly database", "unavailable")])
def test_non_corruption_errors_never_quarantine(tmp_path, monkeypatch, message, kind):
    path = tmp_path / "shield.db"
    Store(path, allow_migration=True).close()
    original = sha(path)
    real = store_mod._ThreadSafeConnection.execute

    def execute(self, sql, params=()):
        if sql.startswith("PRAGMA schema_version"):
            raise sqlite3.OperationalError(message)
        return real(self, sql, params)

    monkeypatch.setattr(store_mod._ThreadSafeConnection, "execute", execute)
    monkeypatch.setattr(store_mod.time, "sleep", lambda s: None)
    with pytest.raises(DatabaseUnavailableError) as raised:
        Store(path, recover_corrupt=True, allow_migration=True)
    monkeypatch.undo()
    assert raised.value.kind == kind
    assert sha(path) == original and not any(".corrupt." in p.name for p in tmp_path.iterdir())


def test_orphaned_sidecar_and_incomplete_file_are_preserved_not_quarantined(tmp_path):
    path = tmp_path / "shield.db"
    wal = Path(str(path) + "-wal")
    wal.write_bytes(b"\x37\x7f\x06\x82" + b"\0" * 60)
    before = sha(wal)
    with pytest.raises(DatabaseUnavailableError):
        Store(path, recover_corrupt=True, allow_migration=True)
    assert sha(wal) == before and not path.exists()
    assert not any(".corrupt." in p.name for p in tmp_path.iterdir())


# ---------------------------------------------------------------- health and alerts


def test_recovery_policy_alert_for_a_budget_limited_recovery(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    path = corrupt_db(tmp_path)
    monkeypatch.setattr(backup_mod, "quarantine_budget_bytes", lambda: 1024)
    store = recover(path)
    alerts = agent.recovery_policy_alerts(store)
    health = {h["metric"]: h for h in store.system_health()}
    store.close()
    assert [a.rule_id for a in alerts] == ["SHIELD_STORAGE_QUARANTINE_BUDGET_EXCEEDED"]
    assert alerts[0].severity == "critical" and alerts[0].evidence["notify_always"] is True
    assert alerts[0].rule_id.startswith(agent.UNSUPPRESSIBLE_RULE_PREFIXES)         # never suppressible
    assert health["quarantine_storage"]["state"] == "degraded"
    assert json.loads(health["quarantine_storage"]["detail"])["over_budget"] is True


def test_quarantine_over_budget_at_start_without_recovery_is_alerted(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    store = Store(tmp_path / "shield.db", allow_migration=True)
    (tmp_path / "shield.db.corrupt.1").write_bytes(b"\0" * 5000)
    monkeypatch.setattr(backup_mod, "quarantine_budget_bytes", lambda: 1000)
    alerts = agent.recovery_policy_alerts(store)
    store.close()
    assert [a.rule_id for a in alerts] == ["SHIELD_STORAGE_QUARANTINE_BUDGET_EXCEEDED"]


def quiet_live(seconds: float = 61.0):
    """Task 082-C-R2: ingestion statistics that have OBSERVED `seconds` with no event - the
    idle gate now needs a complete 60-second observation (a fresh tracker is unknown)."""
    from shield.agent.livestats import LiveStats

    live = LiveStats()
    live.started_ts -= seconds
    return live


def run_one_maintenance_pass(store: Store, tmp_path: Path, monkeypatch, monitor=None, live="idle") -> list:
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    if live == "idle":
        live = quiet_live()                                  # Task 082-C-R1/R2: idle gate satisfied

    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))
    bus = Bus(max_queue_size=16)
    queue = bus.subscribe()

    async def stop(delay, result=None):
        raise asyncio.CancelledError

    monkeypatch.setattr(agent.asyncio, "sleep", stop)

    async def scenario():
        try:
            await agent.maintenance_loop(store, bus, monitor, live)
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    published = []
    while not queue.empty():
        published.append(queue.get_nowait())
    return published


def test_maintenance_verifies_integrity_on_the_copy_and_reports_it(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = {"live": 0}
    monkeypatch.setattr(store, "integrity_status", lambda **k: calls.__setitem__("live", 1) or ("ok", "ok"))
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    health = {h["metric"]: h for h in store.system_health()}
    store.close()
    assert calls["live"] == 0                                             # no live full read
    assert health["last_backup"]["state"] == "healthy"
    assert health["database_integrity"]["state"] == "healthy"
    assert health["database_integrity"]["detail"].startswith("verified_on_copy ")
    assert "quarantine_storage" in health


def test_maintenance_reports_failed_copy_integrity_as_critical(tmp_path, monkeypatch):
    from tests.test_t082c_backup_copy import worker_preamble

    store = Store(tmp_path / "shield.db", allow_migration=True)
    with store.conn:                                         # enough pages for the damage to land
        store.conn.executemany("INSERT INTO events (ts, source, kind, data) VALUES (?, 'qa', 'k', ?)",
                               [(time.time(), "x" * 2000) for _ in range(500)])
    monkeypatch.setattr(backup_mod, "WORKER_PREAMBLE", worker_preamble(corrupt_copy=True))
    published = run_one_maintenance_pass(store, tmp_path, monkeypatch)
    health = {h["metric"]: h for h in store.system_health()}
    marker = Store.corruption_suspected(store.path)
    store.close()
    critical = [a for a in published if a.rule_id == "SHIELD_STORAGE_BACKUP_INTEGRITY_FAILED"]
    assert critical and critical[0].severity == "critical" and critical[0].evidence["notify_always"]
    assert health["database_integrity"]["state"] == "failed"
    assert health["last_backup"]["state"] == "failed"
    assert not marker                                     # a bad COPY is not proof the live DB is corrupt


def test_a_stale_verified_copy_makes_integrity_unknown(tmp_path):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    store.set_baseline("database_last_verified_copy", str(time.time() - 49 * 3600))
    state = store.integrity_health()
    store.close()
    assert state[0] == "unknown" and "limit 48 h" in state[1]


def test_unknown_wal_postpones_the_daily_backup(tmp_path, monkeypatch):
    from shield.agent import storage_health as sh

    store = Store(tmp_path / "shield.db", allow_migration=True)
    monitor = sh.StorageMonitor(sh.StorageThresholds())
    monitor.observe(sh.StorageSample(time.time(), None, 10**12, 2 * 10**12, ("wal stat failed",)))
    called = {"backup": 0}
    monkeypatch.setattr(store, "create_backup", lambda *a, **k: called.__setitem__("backup", 1) or {})
    run_one_maintenance_pass(store, tmp_path, monkeypatch, monitor)
    health = {h["metric"]: h for h in store.system_health()}
    store.close()
    assert called["backup"] == 0 and "postponed: WAL level unknown" in health["last_backup"]["detail"]


def test_a_failed_attempt_is_not_retried_every_minute(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    attempts = {"n": 0}

    def failing(*a, **k):
        attempts["n"] += 1
        return {"family": "daily", "status": "skipped_low_space", "detail": "test", "report": {}}

    monkeypatch.setattr(store, "create_backup", failing)
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    run_one_maintenance_pass(store, tmp_path, monkeypatch)
    store.close()
    assert attempts["n"] == 1


def test_manual_backup_command_uses_the_bounded_path(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent
    from shield.agent.bus import Bus

    store = Store(tmp_path / "shield.db", allow_migration=True)
    sent = []

    class Ipc:
        async def send_to(self, client, kind, payload):
            sent.append((kind, payload))

        async def broadcast(self, *a):
            pass

    msg = {"cmd": "backup_now", "request_id": "r1", "_peer": {"client_id": "c", "uid": 0, "pid": 1}}
    asyncio.run(agent.handle_command(msg, store, None, None, Bus(), Ipc(), None, None, None, {}, None, None,
                                     None, {}))
    backups = sorted(p.name for p in (tmp_path / "backups").iterdir())
    audit = store.conn.execute(
        "SELECT result FROM audit_log WHERE action_id = 'backup_database'").fetchall()
    store.close()
    assert sent and sent[-1][1]["ok"] is True
    assert any(n.startswith("shield-manual-") and n.endswith(".db") for n in backups)
    assert audit and audit[-1][0].startswith("OK (published)")


def test_every_082c_alert_id_is_recognised_by_reports_and_unsuppressible():
    """The purpose of the report-registry guard, asserted for the 082-C families: every id
    is declared intentional (by the approved SHIELD_STORAGE_ prefix) and can never be
    suppressed by an ordinary suppression rule."""
    from shield.agent import __main__ as agent
    from shield.report.scenarios import BY_RULE, is_intentionally_unknown

    ids = [agent.storage_rule_id(k) for k in agent.BACKUP_ALERT_KINDS + agent.RECOVERY_ALERT_KINDS]
    assert ids == ["SHIELD_STORAGE_BACKUP_INTEGRITY_FAILED", "SHIELD_STORAGE_BACKUP_INTERRUPT_UNRESPONSIVE",
                   "SHIELD_STORAGE_BACKUP_SKIPPED", "SHIELD_STORAGE_BACKUP_FAILING",
                   "SHIELD_STORAGE_QUARANTINE_BUDGET_EXCEEDED", "SHIELD_STORAGE_RECOVERY_LIMITED"]
    for rule_id in ids:
        assert is_intentionally_unknown(rule_id) and rule_id not in BY_RULE
        assert rule_id.startswith(agent.UNSUPPRESSIBLE_RULE_PREFIXES)
