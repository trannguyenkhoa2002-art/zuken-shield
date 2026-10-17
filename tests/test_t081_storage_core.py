"""Task 081 — storage core unit and integration tests (U1, U2, U3, U5, U6, U7, U8, U9, U10, U16).

Synthetic, disposable databases only (`tmp_path`). Disk-full is injected with
SQLite's own `PRAGMA max_page_count` (a genuine SQLITE_FULL, code 13) or with an
OSError(ENOSPC) at the write call - no filesystem quota or host change.
"""

from __future__ import annotations

import asyncio
import errno
import json
import logging
import os
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from shield.agent import storage_health as sh
from shield.agent import store as store_module
from shield.agent.bus import Bus
from shield.agent.store import DatabaseUnavailableError, Store, _write_private_file
from shield.common import sqlite_errors
from shield.common.models import Alert, Event

_real_sleep = asyncio.sleep


def _err(code: int | None, message: str = "x") -> sqlite3.OperationalError:
    exc = sqlite3.OperationalError(message)
    if code is not None:
        exc.sqlite_errorcode = code
    return exc


# ============================================================ U1 — classification

@pytest.mark.parametrize("code,expected", [
    (5, "busy"), (6, "busy"), (5 | (1 << 8), "busy"), (5 | (2 << 8), "busy"), (6 | (1 << 8), "busy"),
    (11, "corrupt"), (11 | (1 << 8), "corrupt"), (11 | (2 << 8), "corrupt"), (26, "corrupt"),
    (13, "full"),
    (10, "unavailable"), (10 | (3 << 8), "unavailable"), (14, "unavailable"), (7, "unavailable"),
    (8, "unavailable"), (15, "unavailable"), (1, "unavailable"), (999, "unavailable"),
])
def test_classification_uses_primary_and_extended_codes(code, expected):
    assert sqlite_errors.classify(_err(code)) == expected


@pytest.mark.parametrize("message,expected", [
    ("database is locked", "busy"), ("database table is locked", "busy"),
    ("database is locked (but looks malformed)", "busy"),     # a lock is NEVER read as corruption
    ("database or disk is full", "full"),
    ("database disk image is malformed", "corrupt"), ("file is not a database", "corrupt"),
    ("something unexpected", "unavailable"),
])
def test_message_fallback_without_code(message, expected):
    assert sqlite_errors.classify(_err(None, message)) == expected


def test_unknown_and_environmental_errors_are_never_healthy_or_corrupt():
    for exc in (ValueError("x"), RuntimeError("boom"), _err(10, "disk I/O error"), _err(14, "unable to open"),
                _err(7, "out of memory")):
        assert sqlite_errors.classify(exc) == "unavailable"
    assert sqlite_errors.classify(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")) == "corrupt"


def test_describe_preserves_the_precise_reason():
    text = sqlite_errors.describe(_err(5 | (1 << 8), "database is locked"))
    assert "SQLITE_BUSY" in text and "database is locked" in text and "[busy]" in text


def test_real_sqlite_lock_error_carries_a_code(tmp_path):
    db = tmp_path / "x.db"
    a = sqlite3.connect(db)
    a.execute("CREATE TABLE t(x)")
    a.execute("BEGIN EXCLUSIVE")
    b = sqlite3.connect(db, timeout=0.05)
    with pytest.raises(sqlite3.OperationalError) as info:
        b.execute("INSERT INTO t VALUES (1)")
    a.rollback()
    assert sqlite_errors.classify(info.value) == "busy"
    assert sqlite_errors.result_code(info.value) is not None


# ============================================================ U2 — non-destructive start-up

def _holder(path: Path) -> sqlite3.Connection:
    h = sqlite3.connect(path, timeout=0.1)
    h.execute("PRAGMA locking_mode=EXCLUSIVE")
    h.execute("BEGIN EXCLUSIVE")
    h.execute("CREATE TABLE IF NOT EXISTS _hold(x)")
    return h


def test_locked_start_retries_a_bounded_number_of_times_then_reports_busy(tmp_path, monkeypatch):
    sleeps = []
    monkeypatch.setattr(store_module.time, "sleep", sleeps.append)
    monkeypatch.setattr(store_module, "STARTUP_BUSY_RETRIES", 3)
    monkeypatch.setattr(store_module, "STARTUP_BUSY_TIMEOUT_S", 0.1)
    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    h = _holder(db)
    try:
        with pytest.raises(DatabaseUnavailableError) as info:
            Store(db, recover_corrupt=True, allow_migration=True)
    finally:
        h.rollback()
        h.close()
    assert info.value.kind == "busy"
    assert "original kept in place" in str(info.value)
    assert len(sleeps) == 2                          # bounded: retries-1 back-offs
    assert not list(tmp_path.glob("shield.db.corrupt*"))


def test_deep_check_is_explicit_and_detects_midfile_corruption(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    for i in range(4000):
        s.insert_event(Event(time.time() + i, "test", "process_exec", {"pad": "x" * 200}))
    s.conn.commit()
    s.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    s.close()
    size = db.stat().st_size
    with open(db, "r+b") as fh:                    # damage data pages, keep the header intact
        fh.seek(size // 2)
        fh.write(os.urandom(8192))
    # Ordinary open: header/schema only - no scan, no quarantine (documented limit).
    Store(db, recover_corrupt=True, allow_migration=True).close()
    assert not list(tmp_path.glob("shield.db.corrupt*"))
    # With the marker-driven deep check, the corruption is confirmed and quarantined.
    s = Store(db, recover_corrupt=True, allow_migration=True, defer_integrity=False)
    try:
        assert s.recovery is not None and s.recovery.get("reason")
    finally:
        s.close()
    assert list(tmp_path.glob("shield.db.corrupt.*"))


def test_corruption_marker_is_written_without_following_symlinks(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    victim = tmp_path / "victim"
    victim.write_text("keep")
    marker = Store.corruption_marker_path(db)
    marker.symlink_to(victim)
    s.mark_corruption_suspected("SQLITE_CORRUPT(11): test")
    assert victim.read_text() == "keep"
    assert Store.corruption_suspected(db) and not marker.is_symlink()
    assert json.loads(marker.read_text())["reason"].startswith("SQLITE_CORRUPT")
    s.clear_corruption_marker()
    assert not Store.corruption_suspected(db)
    s.close()


def test_b2_bounded_audit_lock_interface_is_preserved(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    try:
        assert issubclass(store_module.StoreLockTimeout, TimeoutError)
        assert s.conn.acquire_lock(0.1)
        s.conn.release_lock()
        s.add_audit_log_within(0.5, "t081_probe", {"x": 1}, "OK")
        assert any(r["action_id"] == "t081_probe" for r in s.recent_audit_logs(limit=5))
    finally:
        s.close()


# ============================================================ U5 — size cap

def _seed(s: Store, n: int, pad: int = 400) -> None:
    base = time.time() - 3600
    for i in range(n):
        s.insert_event(Event(base + i * 1e-3, "test", "process_exec", {"pad": "x" * pad, "i": i}))
    s.conn.commit()


def test_size_cap_never_touches_protected_security_records(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _seed(s, 4000)
    for i in range(30):
        s.insert_alert(Alert(time.time(), f"T081_RULE_{i}", "critical", "t", "d", f"host{i}"))
        s.add_forensic_record("t081", {"i": i})
        s.add_audit_log("t081_action", {"i": i}, "OK")
    s.open_or_update_incident(correlation_id="t081", subject="host1", title="t", severity="critical")
    tables = ("alerts", "forensic_ledger", "audit_log", "incidents")
    before = {t: s.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
    result = s.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=64 * 1024)
    after = {t: s.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
    s.close()
    assert result["events_trimmed_for_size"] > 0
    assert after == before, (before, after)


def test_size_cap_stops_once_under_the_cap(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _seed(s, 20000)
    pages_before = s.database_page_bytes()
    cap = int(pages_before * 0.8)
    result = s.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=cap)
    remaining = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    pages_after = s.database_page_bytes()
    s.close()
    assert result["size_cap_stalled"] is False
    assert pages_after <= cap
    # trimmed only about what the cap needed (chunk granularity), not the whole 50k batch
    assert result["events_trimmed_for_size"] <= 20000 * 0.2 + 2 * store_module.SIZE_CAP_DELETE_CHUNK
    assert remaining >= 20000 - result["events_trimmed_for_size"]


def test_page_metric_excludes_wal_and_used_metric_is_reporting_only(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    _seed(s, 500)
    pin = sqlite3.connect(db)
    pin.execute("BEGIN")
    pin.execute("SELECT 1 FROM events").fetchone()
    try:
        for i in range(500):
            s.set_baseline(f"k{i}", "v" * 400)
        wal = os.path.getsize(str(db) + "-wal")
        assert wal > 0
        assert s.database_used_bytes() == s.database_page_bytes() + wal
    finally:
        pin.rollback()
        pin.close()
        s.close()


# ============================================================ U6 — checkpoint

def test_checkpoint_wal_reports_and_never_raises(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    s.set_baseline("x", "y")
    result = s.checkpoint_wal("TRUNCATE")
    assert result["busy"] == 0 and "took_s" in result
    with pytest.raises(ValueError):
        s.checkpoint_wal("DROP TABLE")
    s.path = tmp_path / "missing-dir" / "nope.db"
    result = s.checkpoint_wal("PASSIVE")
    assert "error" in result and result["kind"] in ("unavailable", "busy", "corrupt", "full")
    s.path = tmp_path / "shield.db"
    s.close()


def test_checkpoint_progresses_after_the_pinning_reader_ends(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    pin = sqlite3.connect(db)
    pin.execute("BEGIN")
    pin.execute("SELECT 1 FROM baseline").fetchall()
    for i in range(300):
        s.set_baseline(f"k{i}", "v" * 300)
    pinned = s.checkpoint_wal("TRUNCATE")
    pin.rollback()
    pin.close()
    freed = s.checkpoint_wal("TRUNCATE")
    wal = os.path.getsize(str(db) + "-wal")
    s.close()
    assert pinned["busy"] == 1 and pinned["took_s"] < 1.0
    assert freed["busy"] == 0 and wal == 0


# ============================================================ U9 — private writer

def test_private_writer_replaces_a_final_name_symlink_without_following_it(tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    victim.chmod(0o644)
    target = tmp_path / "checkpoint.json"
    target.symlink_to(victim)
    _write_private_file(target, b'{"ok": true}', root=tmp_path)
    assert victim.read_text() == "keep" and (victim.stat().st_mode & 0o777) == 0o644
    assert not target.is_symlink() and target.read_bytes() == b'{"ok": true}'
    assert (target.stat().st_mode & 0o777) == 0o600


def test_private_writer_leaves_no_partial_file_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "checkpoint.json"
    target.write_text("previous good checkpoint")
    real_write = os.write

    def failing(fd, data):
        real_write(fd, bytes(data[:3]))
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(store_module.os, "write", failing)
    with pytest.raises(OSError):
        _write_private_file(target, b"new checkpoint that will not fit", root=tmp_path)
    monkeypatch.undo()
    assert target.read_text() == "previous good checkpoint"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["checkpoint.json"]


def test_private_writer_refuses_a_symlinked_directory(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(OSError):
        _write_private_file(link / "checkpoint.json", b"x", root=tmp_path)
    assert list(real.iterdir()) == []


def test_guardian_state_file_is_written_without_following_symlinks(tmp_path):
    from shield.guardian import __main__ as guardian

    victim = tmp_path / "victim"
    victim.write_text("keep")
    state = tmp_path / "guardian-state.json"
    (tmp_path / "guardian-state.tmp").symlink_to(victim)          # the old fixed temp name
    guardian.write_state(state, {"a": 1})
    assert victim.read_text() == "keep" and json.loads(state.read_text()) == {"a": 1}
    state.unlink()
    state.symlink_to(victim)
    guardian.write_state(state, {"b": 2})
    assert victim.read_text() == "keep" and not state.is_symlink()


# ============================================================ U3 — Guardian

def test_guardian_reports_partial_ledger_coverage_honestly(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    for i in range(5):
        s.add_forensic_record("t", {"i": i})
    s.close()
    findings, state = guardian.check_database(db)
    assert findings == []
    assert state["ledger_max_id"] == 5
    assert state["ledger_verification"].startswith("partial")
    assert "UNVERIFIED" in state["ledger_verification_detail"]


def test_guardian_detects_tail_truncation_but_does_not_claim_more(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    for i in range(6):
        s.add_forensic_record("t", {"i": i})
    s.close()
    _f, first = guardian.check_database(db)
    raw = sqlite3.connect(db)
    raw.execute("DELETE FROM forensic_ledger WHERE id >= 5")       # tail truncation
    raw.commit()
    raw.close()
    _f, second = guardian.check_database(db)
    findings = guardian.check_ledger_growth(second, first)
    assert findings and findings[0]["rule_id"] == "GUARDIAN_LEDGER_TRUNCATED"
    raw = sqlite3.connect(db)
    raw.execute("DELETE FROM forensic_ledger WHERE id = 2")          # mid-ledger deletion
    raw.commit()
    raw.close()
    _f, third = guardian.check_database(db)
    assert guardian.check_ledger_growth(third, second) == []         # NOT detected - documented limit


def test_guardian_closes_its_connections_over_repeated_cycles(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    fd_dir = Path("/proc/self/fd")
    before = len(list(fd_dir.iterdir()))
    for _ in range(300):
        guardian.check_database(db)
        guardian.authorized_shutdown(db)
    assert len(list(fd_dir.iterdir())) <= before + 2


def test_guardian_bounded_shutdown_lookup_still_finds_a_recent_shutdown(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    for i in range(200):
        s.add_audit_log("noise", {"i": i}, "OK")
    s.add_audit_log("shutdown_agent", {"reason": "user", "principal": "uid=1000"}, "OK")
    for i in range(50):
        s.add_audit_log("noise", {"i": i}, "OK")
    s.close()
    found = guardian.authorized_shutdown(db)
    assert found is not None and found["reason"] == "user"


def test_guardian_classifies_missing_ledger_and_unavailable(tmp_path):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    raw = sqlite3.connect(db)
    raw.execute("CREATE TABLE something(x)")
    raw.commit()
    raw.close()
    findings, _ = guardian.check_database(db)
    assert findings[0]["rule_id"] == "GUARDIAN_LEDGER_UNREADABLE"
    with open(db, "r+b") as fh:
        fh.write(b"not a database header at all!!")
    findings, state = guardian.check_database(db)
    assert findings[0]["rule_id"] == "GUARDIAN_DATABASE_CORRUPT" and state["database_status"] == "corrupt"


# ============================================================ U7 — storage health

def test_default_thresholds_match_the_approved_policy(monkeypatch):
    for name in ("SHIELD_WAL_WARN_MB", "SHIELD_WAL_HIGH_MB", "SHIELD_WAL_CRITICAL_MB",
                 "SHIELD_DISK_DEGRADED_PERCENT", "SHIELD_DISK_FAILED_PERCENT"):
        monkeypatch.delenv(name, raising=False)
    th = sh.StorageThresholds.from_env()
    assert (th.wal_warning_mib, th.wal_high_mib, th.wal_critical_mib) == (512, 2048, 4096)
    assert (th.disk_degraded_percent, th.disk_failed_percent) == (85, 95)
    assert th.config_errors == ()


def test_thresholds_are_configurable_and_reject_nonsense(monkeypatch):
    monkeypatch.setenv("SHIELD_WAL_WARN_MB", "100")
    monkeypatch.setenv("SHIELD_WAL_HIGH_MB", "200")
    monkeypatch.setenv("SHIELD_WAL_CRITICAL_MB", "300")
    assert sh.StorageThresholds.from_env().wal_critical_mib == 300
    monkeypatch.setenv("SHIELD_WAL_HIGH_MB", "50")
    th = sh.StorageThresholds.from_env()
    assert (th.wal_warning_mib, th.wal_high_mib, th.wal_critical_mib) == (512, 2048, 4096) and th.config_errors
    monkeypatch.setenv("SHIELD_WAL_WARN_MB", "abc")
    assert sh.StorageThresholds.from_env().config_errors


@pytest.mark.parametrize("mib,level", [(0, "ok"), (511, "ok"), (512, "warning"), (2047, "warning"),
                                       (2048, "high"), (4095, "high"), (4096, "critical"), (500_000, "critical")])
def test_wal_levels(mib, level):
    assert sh.wal_level(mib * sh.MIB, sh.StorageThresholds()) == level


def test_measurement_failures_are_unknown_never_ok(tmp_path):
    def bad_stat(path):
        raise PermissionError(errno.EACCES, "Permission denied")

    def bad_statvfs(path):
        raise OSError(errno.EIO, "I/O error")

    s = sh.sample(tmp_path / "shield.db", stat=bad_stat, statvfs=bad_statvfs)
    th = sh.StorageThresholds()
    assert sh.wal_level(s.wal_bytes, th) == "unknown" and sh.disk_level(s, th) == "unknown"
    assert len(s.errors) == 2
    zero = sh.sample(tmp_path / "shield.db", statvfs=lambda p: SimpleNamespace(f_blocks=0, f_frsize=4096, f_bavail=0))
    assert sh.disk_level(zero, th) == "unknown"
    missing_wal = sh.sample(tmp_path / "shield.db")
    assert missing_wal.wal_bytes == 0                              # no WAL file is genuinely empty


def _s(wal_mib=0.0, used=50.0):
    total = 100 * sh.GIB
    return sh.StorageSample(time.time(), int(wal_mib * sh.MIB), int(total * (100 - used) / 100), total)


def test_transitions_escalate_at_once_and_recover_with_hysteresis():
    m = sh.StorageMonitor(sh.StorageThresholds())
    assert m.observe(_s(600))[0]["level"] == "warning"
    assert m.observe(_s(5000))[0]["level"] == "critical"
    assert m.defer_expensive_reads
    assert m.observe(_s(100)) == [] and m.observe(_s(100)) == []    # not yet
    change = m.observe(_s(100))
    assert change and change[0]["level"] == "ok" and change[0]["direction"] == "recovered"
    assert not m.defer_expensive_reads


def test_value_hovering_at_a_threshold_does_not_storm():
    m = sh.StorageMonitor(sh.StorageThresholds())
    transitions = []
    for i in range(200):
        transitions += m.observe(_s(511 if i % 2 else 513))
    assert len(transitions) == 1                                    # one escalation, no flapping


def test_unknown_defers_expensive_reads_and_is_reported():
    m = sh.StorageMonitor(sh.StorageThresholds())
    unknown = sh.StorageSample(time.time(), None, None, None, ("wal stat failed",))
    changes = m.observe(unknown)
    assert {c["level"] for c in changes} == {"unknown"} and m.defer_expensive_reads
    snap = m.snapshot()
    assert snap["wal_level"] == "unknown" and "wal stat failed" in snap["errors"]


def test_disk_levels_and_backup_reserve():
    th = sh.StorageThresholds()
    assert sh.disk_level(_s(used=80), th) == "ok"
    assert sh.disk_level(_s(used=85), th) == "warning"
    assert sh.disk_level(_s(used=95), th) == "critical"
    assert sh.backup_reserve_bytes(10 * sh.GIB) == 2048 * sh.MIB
    assert sh.backup_reserve_bytes(100 * sh.GIB) == 10 * sh.GIB


# ============================================================ U10 / P-10 — governor and consumers

def test_governor_pauses_only_low_value_classes_and_resumes():
    g = sh.PersistenceGovernor(low_value=sh.DEFAULT_LOW_VALUE_TELEMETRY)
    m = sh.StorageMonitor(sh.StorageThresholds())
    m.observe(_s(used=97))
    assert g.update(m)["paused"] is True
    assert not g.should_persist("discovery", "host_seen")
    assert not g.should_persist("conn_watch", "tcp_flow")
    assert not g.should_persist("syslog", "syslog_message")
    for source, kind in (("endpoint", "process_started"), ("auditd", "process_exec"), ("journal", "ssh_failed_password"),
                         ("fim", "file_modified"), ("syslog", "ssh_login")):
        assert g.should_persist(source, kind), (source, kind)
    state, detail = g.health()
    assert state == "degraded" and "discovery:host_seen" in detail and "skipped" in detail
    for _ in range(3):
        m.observe(_s(used=50))
    assert m.disk.level == "ok"
    assert g.update(m)["paused"] is False and g.should_persist("discovery", "host_seen")


def test_governor_full_failures_pause_until_writes_succeed_again():
    g = sh.PersistenceGovernor(resume_successes=5)
    g.record_failure("full", "SQLITE_FULL(13): database or disk is full [full]")
    assert g.update(None)["paused"] is True
    assert g.health()[0] == "failed"
    for _ in range(5):
        g.record_success("endpoint", "process_started", time.time())
    assert g.update(None)["paused"] is False and g.health()[0] == "running"


class _Ipc:
    def __init__(self):
        self.sent = []

    async def broadcast(self, kind, data):
        self.sent.append((kind, data))
        return 1


def test_event_consumer_survives_real_sqlite_full_and_recovers(tmp_path, monkeypatch, caplog):
    from shield.agent import __main__ as agent

    async def fast(delay, result=None):
        return await _real_sleep(0, result)

    monkeypatch.setattr(agent.asyncio, "sleep", fast)
    s = Store(tmp_path / "shield.db", allow_migration=True)
    pages = s.conn.execute("PRAGMA page_count").fetchone()[0]
    s.conn.execute(f"PRAGMA max_page_count={pages + 2}")            # genuine SQLITE_FULL soon
    governor = sh.PersistenceGovernor(resume_successes=3)

    async def scenario():
        event_bus, alert_bus = Bus(max_queue_size=512), Bus(max_queue_size=512)
        task = asyncio.create_task(agent.run_event_consumer(event_bus, alert_bus, s, [], _Ipc(), governor=governor))
        await _real_sleep(0)
        for i in range(150):
            await event_bus.publish(Event(time.time(), "endpoint", "process_started", {"pad": "x" * 2000, "i": i}))
        for _ in range(400):
            await _real_sleep(0.002)
            if governor.consecutive_failures > 5:
                break
        alive_while_full = not task.done()
        s.conn.execute("PRAGMA max_page_count=1073741823")          # space comes back
        for i in range(10):
            await event_bus.publish(Event(time.time(), "endpoint", "process_started", {"i": 1000 + i}))
        for _ in range(1000):
            await _real_sleep(0.002)
            done = s.conn.execute("SELECT COUNT(*) FROM events WHERE kind='process_started' "
                                  "AND json_extract(data,'$.i') >= 1000").fetchone()[0]
            if governor.consecutive_failures == 0 and done == 10:
                break
        alive = not task.done()
        task.cancel()
        return alive_while_full, alive

    with caplog.at_level(logging.CRITICAL):
        alive_while_full, alive = asyncio.run(scenario())
    stored = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    s.close()
    assert alive_while_full and alive
    assert governor.failures.get("full", 0) > 0 and governor.consecutive_failures == 0
    assert stored >= 10
    assert any("event_persistence_failed" in r.getMessage() for r in caplog.records)


def test_event_consumer_pauses_low_value_telemetry_under_critical_disk(tmp_path):
    from shield.agent import __main__ as agent

    s = Store(tmp_path / "shield.db", allow_migration=True)
    monitor = sh.StorageMonitor(sh.StorageThresholds())
    monitor.observe(_s(used=97))
    governor = sh.PersistenceGovernor()
    governor.update(monitor)

    async def scenario():
        event_bus, alert_bus = Bus(max_queue_size=64), Bus(max_queue_size=64)
        task = asyncio.create_task(agent.run_event_consumer(
            event_bus, alert_bus, s, [], _Ipc(), governor=governor, monitor=monitor))
        await _real_sleep(0)
        await event_bus.publish(Event(time.time(), "discovery", "host_seen", {"ip": "192.0.2.1"}))
        await event_bus.publish(Event(time.time(), "endpoint", "process_started", {"pid": 1}))
        await _real_sleep(0.2)
        task.cancel()

    asyncio.run(scenario())
    kinds = [r[0] for r in s.conn.execute("SELECT kind FROM events").fetchall()]
    s.close()
    assert kinds == ["process_started"]
    assert governor.skipped == {"discovery:host_seen": 1}


def test_alert_consumer_survives_a_persistence_failure(tmp_path, monkeypatch, caplog):
    from shield.agent import __main__ as agent

    async def fast(delay, result=None):
        return await _real_sleep(0, result)

    monkeypatch.setattr(agent.asyncio, "sleep", fast)
    s = Store(tmp_path / "shield.db", allow_migration=True)
    real_insert = s.insert_alert
    calls = {"n": 0}

    def flaky(alert, *a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            exc = sqlite3.OperationalError("database or disk is full")
            exc.sqlite_errorcode = 13
            raise exc
        return real_insert(alert, *a, **k)

    monkeypatch.setattr(s, "insert_alert", flaky)
    ipc = _Ipc()

    async def scenario():
        bus = Bus(max_queue_size=64)
        queue = bus.subscribe()
        task = asyncio.create_task(agent.run_alert_consumer(bus, s, ipc, None, queue=queue))
        await bus.publish(Alert(time.time(), "T081_FIRST", "warning", "first", "d", "hostA"))
        await bus.publish(Alert(time.time(), "T081_SECOND", "warning", "second", "d", "hostB"))
        for _ in range(300):
            await _real_sleep(0.005)
            if s.conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_id='T081_SECOND'").fetchone()[0]:
                break
        alive = not task.done()
        task.cancel()
        return alive

    with caplog.at_level(logging.CRITICAL):
        alive = asyncio.run(scenario())
    second = s.conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_id='T081_SECOND'").fetchone()[0]
    s.close()
    assert alive and second == 1
    assert any("alert_persistence_failed" in r.getMessage() and "T081_FIRST" in r.getMessage() for r in caplog.records)
    assert any(kind == "alert" and data.get("rule_id") == "T081_FIRST" for kind, data in ipc.sent)


def test_storage_alerts_cannot_be_suppressed(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    s = Store(tmp_path / "shield.db", allow_migration=True)
    s.add_suppression("*", "*", time.time() + 3600, "mute everything")
    ipc = _Ipc()

    async def scenario():
        bus = Bus(max_queue_size=64)
        queue = bus.subscribe()
        task = asyncio.create_task(agent.run_alert_consumer(bus, s, ipc, None, queue=queue))
        await bus.publish(Alert(time.time(), "SHIELD_STORAGE_WAL_CRITICAL", "critical", "WAL critical", "d", "db"))
        await bus.publish(Alert(time.time(), "ORDINARY_RULE", "warning", "ordinary", "d", "host"))
        await _real_sleep(0.3)
        task.cancel()

    asyncio.run(scenario())
    s.close()
    broadcast = [d.get("rule_id") for k, d in ipc.sent if k == "alert"]
    assert "SHIELD_STORAGE_WAL_CRITICAL" in broadcast
    assert "ORDINARY_RULE" not in broadcast                         # ordinary suppression still works


def test_storage_watch_loop_alerts_once_per_transition_and_checkpoints(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    s = Store(tmp_path / "shield.db", allow_migration=True)
    samples = iter([_s(5000), _s(5000), _s(5000)])
    monkeypatch.setattr(agent.storage_health, "sample", lambda path: next(samples))
    checkpoints = []
    monkeypatch.setattr(s, "checkpoint_wal", lambda mode="PASSIVE": checkpoints.append(mode) or {"mode": mode, "busy": 0})
    rounds = {"n": 0}

    async def stop_after(delay, result=None):
        rounds["n"] += 1
        if rounds["n"] >= 3:
            raise asyncio.CancelledError
        return await _real_sleep(0)

    monkeypatch.setattr(agent.asyncio, "sleep", stop_after)
    bus = Bus(max_queue_size=64)
    queue = bus.subscribe()
    monitor, governor = sh.StorageMonitor(sh.StorageThresholds()), sh.PersistenceGovernor()

    async def scenario():
        try:
            await agent.storage_watch_loop(s, bus, monitor, governor, interval_s=0)
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    alerts = []
    while not queue.empty():
        alerts.append(queue.get_nowait())
    health = {h["metric"]: h for h in s.system_health()}
    s.close()
    assert [a.rule_id for a in alerts] == ["SHIELD_STORAGE_WAL_CRITICAL"]
    assert alerts[0].severity == "critical" and alerts[0].evidence["notify_always"] is True
    assert "not a size cap" in alerts[0].detail
    assert checkpoints == ["PASSIVE"] * 3
    assert health["storage_wal"]["state"] == "critical"


def test_maintenance_postpones_long_readers_at_wal_warning(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    s = Store(tmp_path / "shield.db", allow_migration=True)
    monitor = sh.StorageMonitor(sh.StorageThresholds())
    monitor.observe(_s(600))
    called = {"integrity": 0, "backup": 0}
    monkeypatch.setattr(s, "integrity_status", lambda **k: called.__setitem__("integrity", 1) or ("ok", "ok"))
    # Task 082-C (amended): the copy now runs through `create_backup` (any signature).
    monkeypatch.setattr(s, "backup_database", lambda *a, **k: called.__setitem__("backup", 1))
    monkeypatch.setattr(s, "create_backup", lambda *a, **k: called.__setitem__("backup", 1) or {})
    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))

    async def stop(delay, result=None):
        raise asyncio.CancelledError

    monkeypatch.setattr(agent.asyncio, "sleep", stop)

    async def scenario():
        try:
            await agent.maintenance_loop(s, Bus(max_queue_size=8), monitor)
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    health = {h["metric"]: h for h in s.system_health()}
    s.close()
    assert called == {"integrity": 0, "backup": 0}
    # Task 082-C (amended; design §5): there is no live integrity read left to postpone.
    # `database_integrity` comes from verified copies: none yet -> UNKNOWN, never healthy.
    # (Before 082-C: "unknown" with "postponed: WAL level warning" for the live read.)
    assert health["database_integrity"]["state"] == "unknown"
    assert health["database_integrity"]["detail"] == "no verified backup copy yet"
    assert "postponed" in health["last_backup"]["detail"]


def test_maintenance_busy_integrity_is_unknown_not_failed(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    s = Store(tmp_path / "shield.db", allow_migration=True)
    monkeypatch.setattr(s, "integrity_status", lambda **k: ("busy", "SQLITE_BUSY(5): database is locked [busy]"))
    # Task 082-C (amended): the live integrity read is gone (design §5); the equivalent
    # BUSY condition now arises in the bounded backup copy. A busy copy is not corruption:
    # no failed integrity health, no INTEGRITY_FAILED alert, no corruption marker.
    monkeypatch.setattr(s, "create_backup", lambda *a, **k: {
        "family": "daily", "status": "failed_io", "detail": "SQLITE_BUSY(5): database is locked [busy]",
        "report": {}, "consecutive_failures": 1})
    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))
    bus = Bus(max_queue_size=8)
    queue = bus.subscribe()

    async def stop(delay, result=None):
        raise asyncio.CancelledError

    monkeypatch.setattr(agent.asyncio, "sleep", stop)

    async def scenario():
        try:
            await agent.maintenance_loop(s, bus, sh.StorageMonitor(sh.StorageThresholds()))
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    health = {h["metric"]: h for h in s.system_health()}
    published = []
    while not queue.empty():
        published.append(queue.get_nowait().rule_id)
    marker = Store.corruption_suspected(s.path)
    s.close()
    assert health["database_integrity"]["state"] == "unknown"
    assert "SHIELD_DATABASE_INTEGRITY_FAILED" not in published and not marker


# ============================================================ U8 / U16

def test_recovery_problem_carries_the_sqlite_reason():
    from shield.agent.problems import detect_problems

    problems = detect_problems(recovery={"reason": "SQLITE_CORRUPT(11): malformed [corrupt]", "rows_recovered": 1,
                                         "rows_lost": 2, "quarantined_path": "/x/shield.db.corrupt.1"})
    assert "SQLITE_CORRUPT(11)" in problems[0].detail


def test_diagnostics_reports_recorded_integrity_and_never_scans(tmp_path, monkeypatch):
    from shield.security.diagnostics import recorded_integrity

    s = Store(tmp_path / "shield.db", allow_migration=True)
    monkeypatch.setattr(s, "check_integrity", lambda **k: pytest.fail("diagnostics scanned the live database"))
    assert recorded_integrity(s)["integrity_state"] == "unverified"
    s.set_system_health("database_integrity", 1, "boolean", "healthy", "ok")
    assert recorded_integrity(s)["integrity_ok"] is True
    s.set_system_health("database_integrity", -1, "boolean", "unknown", "postponed")
    assert recorded_integrity(s)["integrity_ok"] is None
    s.close()
