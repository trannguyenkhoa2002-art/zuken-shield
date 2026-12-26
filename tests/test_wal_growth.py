"""Bounds on the write-ahead log (live 3.0.0a11 incident, 2026-12-26: 1.3 GB to 160 GB in 100 min).

The cause was a pinned WAL, not a large write: `test_c1_guardian_does_not_pin_the_wal`
covers the reader. Here: the WAL file recovers once a long reader has ended, the upgrade
leaves no WAL for the new agent to replay, and the WAL volume per event and per alert is
constant (byte counts, no wall-clock limits)."""
import importlib.util
import os
import sqlite3
import time
from pathlib import Path

import pytest

import shield.agent.store as store_module
from shield.agent.store import Store
from shield.common.models import Alert, Event

ROOT = Path(__file__).resolve().parent.parent
MIB = 1024 * 1024
FRAME = 4096 + 24


def wal_bytes(db: Path) -> int:
    return os.path.getsize(f"{db}-wal")


@pytest.fixture
def db(tmp_path):
    return tmp_path / "shield.db"


@pytest.mark.parametrize("reopened", [False, True], ids=["new-file", "existing-file"])
def test_the_wal_file_shrinks_after_a_long_reader_ends(db, monkeypatch, reopened):
    monkeypatch.setattr(store_module, "WAL_SIZE_LIMIT_BYTES", MIB, raising=False)
    store = Store(db, allow_migration=True)
    if reopened:
        store.close()
        store = Store(db, allow_migration=True)
    reader = sqlite3.connect(f"file:{db}?mode=ro", uri=True, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM events").fetchone()
    store.conn.execute("CREATE TABLE filler(x)")
    for _ in range(12):
        with store.conn:
            store.conn.execute("INSERT INTO filler VALUES (zeroblob(1048576))")
    assert wal_bytes(db) > 10 * MIB                      # pinned: nothing can shrink it yet
    reader.close()
    # What the agent does on its own: a maintenance pass, then ordinary commits.
    store.maintain(wal_warning_bytes=4 * MIB)
    store.set_baseline("k", "1")
    assert wal_bytes(db) <= MIB + FRAME
    # At or above the warning level reclamation is skipped; it must be possible again.
    assert store.maintain(wal_warning_bytes=4 * MIB)["storage_reclamation"]["status"] != "skipped"
    store.close()


def _file_write(i: int) -> Event:
    # One long-lived process writing distinct files: its `ran_on` edge is hot and full.
    return Event(ts=1e9 + i, source="kernel_telemetry", kind="file_write",
                 data={"pid": 7, "start_ticks": "42", "uid": 0, "comm": "python", "path": f"/var/tmp/f{i}"})


def test_wal_volume_per_event_is_bounded_and_does_not_grow(db):
    store = Store(db, allow_migration=True)
    store.conn.execute("PRAGMA wal_autocheckpoint=0")
    volumes = []
    for block in range(4):
        before = wal_bytes(db)
        for i in range(500):
            store.ingest_event(_file_write(block * 500 + i))
        volumes.append((wal_bytes(db) - before) / 500 / FRAME)
    store.close()
    # About 28 pages on a 400 MB database (5 event indexes, 5 entity and 6 edge B-trees).
    assert max(volumes) < 40, volumes
    assert volumes[-1] < 1.25 * volumes[1], volumes


def test_wal_volume_per_alert_does_not_grow_with_the_incident(db):
    store = Store(db, allow_migration=True)
    store.conn.execute("PRAGMA wal_autocheckpoint=0")
    volumes, members = [], []
    for block in range(4):
        before = wal_bytes(db)
        for i in range(200):
            alert = store.insert_alert(Alert(time.time(), "ANOMALY_NEW_BEHAVIOR", "warning", "t", "d",
                                             f"process_exec|1000|3|/x{block}-{i}"))
            store.add_forensic_record("alert", alert.to_dict())
            members.append({"rule_id": alert.rule_id, "ts": alert.ts, "alert_id": alert.alert_id})
            store.open_or_update_incident(correlation_id="c", subject="s", title="t", severity="high",
                                          contributing=members[-20:], require_alert_ids=True)
        volumes.append((wal_bytes(db) - before) / 200 / FRAME)
    store.close()
    assert max(volumes) < 40 and volumes[-1] < 1.25 * volumes[1], volumes


def test_the_upgrade_leaves_no_wal_even_while_the_ui_has_the_database_open(db):
    spec = importlib.util.spec_from_file_location("shield_upgrade", ROOT / "packaging/upgrade/shield_upgrade.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    store = Store(db, allow_migration=True)
    for i in range(50):
        store.ingest_event(_file_write(i))
    ui = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    ui.execute("SELECT COUNT(*) FROM events").fetchone()
    store.close()
    assert wal_bytes(db) > 0                             # not the last connection: SQLite keeps it
    copy = tool.backup(db)
    assert wal_bytes(db) == 0
    assert ui.execute("SELECT COUNT(*) FROM events").fetchone() == (50,)
    ui.close()
    with sqlite3.connect(copy) as check:
        assert check.execute("SELECT COUNT(*) FROM events").fetchone() == (50,)


def test_preinst_stops_a_running_guardian_before_the_copy():
    preinst = (ROOT / "packaging/debian/preinst").read_text(encoding="utf-8")
    stop = next(line for line in preinst.splitlines() if line.strip().startswith("systemctl stop"))
    assert "shield-guardian.service" in stop and "shield-guardian.timer" in stop
