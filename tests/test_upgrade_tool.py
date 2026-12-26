"""The packaged pre-upgrade tool: same record as the agent, nothing lost, fail closed."""
import importlib.util
import json
import os
import sqlite3
from pathlib import Path

import pytest

from shield.agent import backup as agent_backup
from shield.agent.store import SCHEMA_VERSION, Store

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("shield_upgrade", ROOT / "packaging/upgrade/shield_upgrade.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


@pytest.fixture
def db(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o750)
    path = state / "shield.db"
    store = Store(path, allow_migration=True)
    store.set_baseline("user_setting", "kept")
    store.add_audit_log("x", {}, "ok")
    store.close()
    return path


def legacy(db, *names):
    (db.parent / "backups").mkdir(mode=0o700, exist_ok=True)
    for name in names:
        (db.parent / "backups" / name).write_bytes(name.encode())


def test_the_tool_uses_the_agents_names_and_schema():
    assert tool.MANIFEST == agent_backup.MANIFEST_NAME and tool.LOCK == agent_backup.LOCK_NAME
    assert tool.MAX_SCHEMA == SCHEMA_VERSION
    assert {k: v.pattern for k, v in tool.FAMILIES.items()} == \
        {k: v.pattern for k, v in agent_backup.FAMILY_PATTERNS.items()}
    assert tool.QUARANTINE.pattern == agent_backup.QUARANTINE_PATTERN.pattern
    assert tool.LEGACY_TEMP.pattern == agent_backup.LEGACY_TEMP_PATTERN.pattern


def test_the_copy_is_verified_by_the_agents_own_rules_and_the_agent_can_back_up_beside_it(db):
    copy = tool.backup(db)
    dfd = os.open(copy.parent, os.O_RDONLY)
    try:
        entry, = [e for e in agent_backup.inventory(dfd, agent_backup.read_manifest(dfd)) if e.kind == "managed"]
    finally:
        os.close(dfd)
    assert entry.verified and entry.unresolved is None and entry.family == "pre-upgrade"
    raw = sqlite3.connect(copy)
    assert raw.execute("SELECT value FROM baseline WHERE key='user_setting'").fetchone() == ("kept",)
    raw.close()
    store = Store(db, allow_migration=True)
    made = store.backup_database(copy.parent / "shield-1999999999.db")
    store.close()
    assert made.exists() and copy.exists()


def test_unregistered_backups_stop_the_upgrade_until_the_operator_step(db):
    names = ["shield-1791000000.db", "shield-pre-upgrade-1790726500.db", "shield-pre-migration-v3-1787290519.db"]
    legacy(db, *names, "shield-1791000000.db-wal", "shield-1791101804.db-shm", "notes.txt")
    assert any("verification record" in p for p in tool.check(db))
    with pytest.raises(tool.Refused):
        tool.backup(db)
    target = tool.prepare(db)
    for name in [*names, "shield-1791000000.db-wal", "shield-1791101804.db-shm"]:
        assert (target / name).read_bytes() == name.encode()
    assert (db.parent / "backups/notes.txt").exists()
    assert {f["name"] for f in json.loads((target / "INVENTORY.json").read_text())["files"]} >= set(names)
    assert tool.check(db) == [] and tool.prepare(db) is None
    assert tool.backup(db).exists()


def test_a_registered_backup_stays_and_only_the_unregistered_one_moves(db):
    first = tool.backup(db)
    legacy(db, "shield-1799999999.db")            # what 3.0.0a11 leaves after a rollback
    target = tool.prepare(db)
    assert first.exists() and (target / "shield-1799999999.db").exists() and tool.check(db) == []


def test_low_disk_space_newer_schema_pending_recovery_and_damage_are_refused(db, monkeypatch):
    real = os.statvfs(db.parent)
    with monkeypatch.context() as m:
        m.setattr(tool.os, "statvfs", lambda _p: type("V", (), {
            "f_bavail": 10, "f_frsize": real.f_frsize, "f_blocks": real.f_blocks})())
        assert any("disk space" in p for p in tool.check(db))
    marker = Path(f"{db}.recovery-pending.json")
    marker.write_text("{}")
    assert any("recovery" in p for p in tool.check(db))
    marker.unlink()
    raw = sqlite3.connect(db)
    raw.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    raw.close()
    assert any("newer" in p for p in tool.check(db))
    db.write_bytes(b"not a database" * 100)
    assert any("not a readable" in p for p in tool.check(db))


def test_a_malformed_record_is_never_replaced(db):
    legacy(db, "shield-1791000000.db")
    record = db.parent / "backups" / tool.MANIFEST
    record.write_text("{broken")
    assert tool.check(db)
    with pytest.raises(tool.Refused):
        tool.prepare(db)
    assert record.read_text() == "{broken" and (db.parent / "backups/shield-1791000000.db").exists()


def test_a_failed_copy_leaves_no_file_and_no_verified_claim(db, monkeypatch):
    counts = iter([{"events": 1}, {"events": 0}])
    monkeypatch.setattr(tool, "table_counts", lambda _connection: next(counts))
    with pytest.raises(tool.Refused):
        tool.backup(db)
    assert [p.name for p in (db.parent / "backups").iterdir()] == [tool.LOCK]


def test_preinst_checks_before_it_stops_anything_and_copies_after():
    preinst = (ROOT / "packaging/debian/preinst").read_text(encoding="utf-8")
    assert preinst.index('"$TOOL" check') < preinst.index("systemctl stop") < preinst.index('"$TOOL" backup')
    postrm = (ROOT / "packaging/debian/postrm").read_text(encoding="utf-8")
    assert "abort-upgrade" in postrm


def test_the_wheel_ships_the_command_center_artwork_and_the_launcher_opens_live_data():
    assert '"shield.ui.reference" = ["assets/*"]' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    launcher = (ROOT / "packaging/assets/shield-launcher").read_text(encoding="utf-8")
    assert "shield.ui.command_center" in launcher
    entry = (ROOT / "shield/ui/command_center.py").read_text(encoding="utf-8")
    assert "mode=MODE_LIVE" in entry and "MODE_SYNTHETIC" not in entry and "--data" not in entry


def test_every_module_the_command_center_imports_is_a_package_dependency():
    """Found in the VM: globe.py needs numpy, which 3.0.0a11 did not depend on."""
    import ast
    import sys

    control = (ROOT / "packaging/debian/control").read_text(encoding="utf-8")
    depends = next(line for line in control.splitlines() if line.startswith("Depends:"))
    for path in [*(ROOT / "shield/ui/reference").glob("*.py"), ROOT / "shield/ui/command_center.py"]:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            for name in names:
                top = name.split(".")[0]
                if top == "PySide6":
                    package = f"python3-pyside6.{name.split('.')[1].lower()}"
                elif top in sys.stdlib_module_names or top in ("shield", ""):
                    continue
                else:
                    package = f"python3-{top}"
                assert package in depends, f"{path.name} imports {name}"


def test_a_database_with_a_second_name_is_refused(tmp_path):
    db = tmp_path / "shield.db"
    connection = sqlite3.connect(db)
    connection.execute("PRAGMA user_version=11")
    connection.execute("CREATE TABLE t(x)")
    connection.close()
    os.link(db, tmp_path / "other-name")
    assert any("single name" in p for p in tool.check(db))


def test_settle_empties_a_large_wal_while_the_agent_keeps_running(db):
    store = Store(db)
    store.conn.execute("PRAGMA wal_autocheckpoint=0")
    store.conn.execute("CREATE TABLE filler(x)")
    for _ in range(8):
        with store.conn:
            store.conn.execute("INSERT INTO filler VALUES (zeroblob(1048576))")
    assert tool.wal_bytes(db) > 8 * tool.MIB
    tool.settle(db, timeout_s=20, pause_s=0.05, small=tool.MIB)
    assert tool.wal_bytes(db) <= tool.MIB
    store.set_baseline("after", "1")                       # the agent's connection still works
    assert store.conn.execute("SELECT COUNT(*) FROM filler").fetchone()[0] == 8
    store.close()


def test_settle_refuses_while_a_reader_pins_the_wal_and_loses_nothing(db):
    store = Store(db)
    store.conn.execute("CREATE TABLE filler(x)")
    reader = sqlite3.connect(f"file:{db}?mode=ro", uri=True, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM filler").fetchone()
    for _ in range(4):
        with store.conn:
            store.conn.execute("INSERT INTO filler VALUES (zeroblob(1048576))")
    with pytest.raises(tool.Refused, match="Do NOT restart"):
        tool.settle(db, timeout_s=0.3, pause_s=0.05, small=tool.MIB)
    reader.close()
    assert store.conn.execute("SELECT COUNT(*) FROM filler").fetchone()[0] == 4
    store.close()


def test_upgrade_script_empties_the_wal_before_anything_stops_the_agent():
    text = (ROOT / "packaging/upgrade/upgrade.sh").read_text(encoding="utf-8")
    order = [text.index("systemctl stop shield-guardian.timer shield-guardian.service"), text.index("shield-upgrade\" settle"),
             text.index("shield-upgrade\" prepare"), text.index("shield-upgrade\" check"), text.index("apt-get -o")]
    assert order == sorted(order)
    assert order[-1] < text.index("systemctl start shield-guardian.timer\n    GUARDIAN_STOPPED="), "started again on success"


def old_database(db, rows=4000):
    """As created before Task 082-B: auto_vacuum=NONE, half of it free pages."""
    raw = sqlite3.connect(db, isolation_level=None)
    raw.execute("PRAGMA auto_vacuum=NONE")
    raw.execute("VACUUM")
    raw.execute("BEGIN")
    raw.executemany("INSERT INTO baseline(key, value, set_ts) VALUES (?, ?, 1)", ((f"k{i}", "x" * 3000) for i in range(rows)))
    raw.execute("COMMIT")
    raw.execute("DELETE FROM baseline WHERE key LIKE 'k%' AND rowid % 2")
    assert raw.execute("PRAGMA auto_vacuum").fetchone() == (0,)
    raw.close()


def test_compact_returns_free_space_keeps_every_row_and_lets_the_agent_reclaim(db, capsys):
    old_database(db)
    raw = sqlite3.connect(db)
    rows = raw.execute("SELECT key, value FROM baseline ORDER BY key").fetchall()
    raw.close()
    before = db.stat().st_size
    mode = db.stat().st_mode
    assert tool.main(["compact", "--db", str(db)]) == 0
    assert db.stat().st_size < before * 0.6 and db.stat().st_mode == mode
    assert not [n for n in os.listdir(db.parent) if n.startswith("etilqs")]
    store = Store(db, allow_migration=True)
    assert store.storage_reclamation_status()["reclamation_supported"]
    assert store.conn.execute("SELECT key, value FROM baseline ORDER BY key").fetchall() == rows
    store.close()
    assert tool.main(["compact", "--db", str(db)]) == 0 and "already compact" in capsys.readouterr().out


def test_compact_without_space_or_with_a_busy_database_changes_nothing(db, monkeypatch):
    old_database(db, 400)
    size = db.stat().st_size
    real = os.statvfs(db.parent)
    with monkeypatch.context() as m:
        m.setattr(tool.os, "statvfs", lambda _p: os.statvfs_result((4096, 4096, 10, 1, 1, *real[5:10])))
        assert tool.main(["compact", "--db", str(db)]) == 3
    connect = sqlite3.connect
    writer = connect(db, isolation_level=None)
    writer.execute("BEGIN IMMEDIATE")
    monkeypatch.setattr(tool.sqlite3, "connect", lambda *a, **k: connect(*a, **{**k, "timeout": 0.1}))
    assert tool.main(["compact", "--db", str(db)]) == 3
    writer.execute("ROLLBACK")
    writer.close()
    assert db.stat().st_size == size


def test_preinst_compacts_only_after_the_verified_copy_and_never_fails_on_it():
    text = (ROOT / "packaging/debian/preinst").read_text()
    copy, shrink = text.index('"$TOOL" backup'), text.index('"$TOOL" compact')
    assert copy < shrink and text[shrink:].splitlines()[0].endswith("|| \\")
