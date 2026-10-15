"""Task 081-R1 — regressions for Codex findings T081-QA-P2-01 and T081-QA-P2-02.

P2-01: the database size cap must never delete an event that is referenced as
incident evidence (`incident_refs.ref_kind='evidence'`, `ref_id = events.event_id`),
and must report truthfully when the cap cannot be met without doing so.

P2-02: the private-file writer must stay inside its trusted state root (no symlinked
or untrusted component anywhere on the path) and must never report a durable
success when the directory fsync after the rename fails.

Real `Store` instances on disposable databases under `tmp_path` only. Every negative
filesystem test compares the external side effects (inventory + SHA-256 of files
outside the trusted root) before and after.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path

import pytest

from shield.agent import store as store_module
from shield.agent.store import (PublicationIndeterminateError, Store, UnsafePathError,
                                _write_private_file)
from shield.common.models import Event


# ============================================================ P2-01 helpers

def _events(s: Store, n: int, *, start: float, prefix: str = "ordinary", pad: int = 600) -> None:
    for i in range(n):
        s.insert_event(Event(start + i * 1e-3, "test", "process_exec", {"pad": "x" * pad, "i": i},
                             event_id=f"{prefix}-{i}"))
    s.conn.commit()


def _incident(s: Store, name: str, refs: list[str]) -> str:
    inc = s.open_or_update_incident(correlation_id=name, subject=f"host-{name}", title=name,
                                    severity="critical", evidence_refs=refs)
    return inc["incident_id"]


def _event_exists(s: Store, event_id: str) -> bool:
    return s.conn.execute("SELECT 1 FROM events WHERE event_id=?", (event_id,)).fetchone() is not None


def _dangling_evidence(s: Store) -> list[str]:
    rows = s.conn.execute(
        "SELECT r.ref_id FROM incident_refs r WHERE r.ref_kind='evidence' AND NOT EXISTS "
        "(SELECT 1 FROM events e WHERE e.event_id = r.ref_id)").fetchall()
    return [r[0] for r in rows]


def _maintain(s: Store, cap: int) -> dict:
    return s.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=cap)


# ============================================================ P2-01 tests

def test_p2_01_codex_scenario_oldest_event_referenced_by_one_incident(tmp_path):
    """Codex's exact reproduction: before R1 the event was deleted, the ref left dangling."""
    s = Store(tmp_path / "shield.db", allow_migration=True)
    base = time.time() - 7200
    s.insert_event(Event(base, "test", "process_exec", {"pad": "L" * 1500}, event_id="linked-oldest"))
    for i in range(6000):
        s.insert_event(Event(base + i + 1, "test", "process_exec", {"pad": "x" * 1500, "i": i},
                             event_id=f"ordinary-{i}"))
    s.conn.commit()
    incident_id = _incident(s, "qa", ["linked-oldest"])
    before_pages = s.database_page_bytes()
    cap = int(before_pages * 0.70)
    result = _maintain(s, cap)
    try:
        assert _event_exists(s, "linked-oldest")
        assert s.incident_refs(incident_id, "evidence") == [{"ref_kind": "evidence", "ref_id": "linked-oldest"}]
        assert result["events_trimmed_for_size"] > 0                 # ordinary telemetry still trimmed
        assert not _event_exists(s, "ordinary-0")                    # ... oldest ELIGIBLE first
        assert s.database_page_bytes() <= cap and result["size_cap_stalled"] is False
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_event_referenced_by_several_incidents_survives(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 1, start=time.time() - 7200, prefix="shared")
    _events(s, 4000, start=time.time() - 3600)
    ids = [_incident(s, f"inc{i}", ["shared-0"]) for i in range(3)]
    result = _maintain(s, int(s.database_page_bytes() * 0.6))
    try:
        assert result["events_trimmed_for_size"] > 0
        assert _event_exists(s, "shared-0")
        for incident_id in ids:
            assert s.incident_refs(incident_id, "evidence") == [{"ref_kind": "evidence", "ref_id": "shared-0"}]
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_mixed_referenced_and_unreferenced_events(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 5000, start=time.time() - 3600)
    protected = [f"ordinary-{i}" for i in range(0, 2000, 97)]       # scattered among the OLDEST
    _incident(s, "mixed", protected)
    result = _maintain(s, int(s.database_page_bytes() * 0.6))
    try:
        assert result["events_trimmed_for_size"] >= 1000
        assert all(_event_exists(s, e) for e in protected)
        unprotected_old = [f"ordinary-{i}" for i in range(1000) if f"ordinary-{i}" not in protected]
        assert not any(_event_exists(s, e) for e in unprotected_old)
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_all_remaining_events_protected_terminates_truthfully(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 300, start=time.time() - 3600)
    _incident(s, "all", [f"ordinary-{i}" for i in range(300)])
    cap = 64 * 1024                                                    # far below what evidence needs
    started = time.monotonic()
    result = _maintain(s, cap)
    took = time.monotonic() - started
    try:
        assert result["events_trimmed_for_size"] == 0
        assert s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 300
        assert result["size_cap_stalled"] is True
        detail = result["size_cap_stall_detail"]
        assert detail["reason"] == "no_eligible_telemetry" and detail["protected_evidence_refs"] == 300
        assert detail["page_bytes_after"] > cap                       # cap honestly NOT met
        assert result["more_work"] is False                           # does not loop back for more
        assert took < 10
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_reference_created_while_trim_is_pending_is_honoured(tmp_path, monkeypatch):
    """Race: the linker has checked that the event exists; the size cap must not delete it
    before the reference row is inserted (the linker holds the connection lock)."""
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 3000, start=time.time() - 3600)
    cap = int(s.database_page_bytes() * 0.5)
    target = "ordinary-0"                                             # the very first trim victim
    trim_done = threading.Event()
    results: dict = {}

    def trim():
        results["r"] = _maintain(s, cap)
        trim_done.set()

    real_execute = s.conn.execute
    state = {"armed": True}

    def hooked(sql, params=()):
        out = real_execute(sql, params)
        # The validation point: R1's separate existence SELECT, or (R2) the conditional
        # INSERT ... WHERE EXISTS that validates and inserts in one statement.
        validated = (sql.startswith("SELECT 1 FROM events WHERE event_id=") and params == (target,)) or (
            sql.startswith("INSERT OR IGNORE INTO incident_refs") and target in params)
        if state["armed"] and validated:
            state["armed"] = False
            threading.Thread(target=trim, daemon=True).start()
            # Give the trim every chance to run between the check and the insert.
            results["trim_finished_inside_window"] = trim_done.wait(1.0)
        return out

    monkeypatch.setattr(s.conn, "execute", hooked)
    incident_id = _incident(s, "race", [target])
    monkeypatch.setattr(s.conn, "execute", real_execute)
    assert trim_done.wait(60)
    try:
        assert results["trim_finished_inside_window"] is False        # trim was held off
        assert results["r"]["events_trimmed_for_size"] > 0
        assert _event_exists(s, target)
        assert s.incident_refs(incident_id, "evidence") == [{"ref_kind": "evidence", "ref_id": target}]
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_reference_committed_by_another_connection_just_before_trim(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    _events(s, 3000, start=time.time() - 3600)
    incident_id = _incident(s, "other", ["ordinary-1500"])
    other = sqlite3.connect(db)
    other.execute("INSERT INTO incident_refs(incident_id, ref_kind, ref_id, ts) VALUES (?,?,?,?)",
                  (incident_id, "evidence", "ordinary-3", time.time()))
    other.commit()
    other.close()
    result = _maintain(s, int(s.database_page_bytes() * 0.5))
    try:
        assert result["events_trimmed_for_size"] > 0
        assert _event_exists(s, "ordinary-3") and _event_exists(s, "ordinary-1500")
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_large_population_with_scattered_evidence(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 20000, start=time.time() - 3600, pad=300)
    protected = [f"ordinary-{i}" for i in range(0, 20000, 100)]      # 200 refs across the table
    for k in range(0, len(protected), 50):
        _incident(s, f"bulk{k}", protected[k:k + 50])
    cap = int(s.database_page_bytes() * 0.5)
    result = _maintain(s, cap)
    try:
        assert result["events_trimmed_for_size"] > 5000
        assert all(_event_exists(s, e) for e in protected)
        assert s.database_page_bytes() <= cap or result["more_work"] or result["size_cap_stalled"]
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_repeated_passes_converge_without_touching_evidence(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 12000, start=time.time() - 3600, pad=300)
    protected = [f"ordinary-{i}" for i in range(0, 6000, 250)]
    _incident(s, "repeat", protected)
    cap = int(s.database_page_bytes() * 0.4)
    passes = []
    for _ in range(20):
        r = s.maintain(event_days=3650, alert_days=3650, snapshot_days=3650,
                       database_max_bytes=cap)
        passes.append(r)
        if not r["more_work"]:
            break
    try:
        assert not passes[-1]["more_work"]
        assert s.database_page_bytes() <= cap and not passes[-1]["size_cap_stalled"]
        assert all(_event_exists(s, e) for e in protected)
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_pinned_wal_without_page_pressure_deletes_nothing(tmp_path):
    db = tmp_path / "shield.db"
    s = Store(db, allow_migration=True)
    _events(s, 2000, start=time.time() - 3600)
    _incident(s, "wal", ["ordinary-0"])
    s.checkpoint_wal("TRUNCATE")
    pages = s.database_page_bytes()
    pin = sqlite3.connect(db)
    pin.execute("BEGIN")
    pin.execute("SELECT COUNT(*) FROM events").fetchone()              # pins the WAL
    try:
        for i in range(400):
            s.set_baseline(f"k{i}", "v" * 2000)                          # WAL frames, few pages
        wal = os.path.getsize(str(db) + "-wal")
        cap = s.database_page_bytes() + 256 * 1024                       # pages under cap, pages+WAL over
        assert s.database_page_bytes() + wal > cap
        before = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        result = _maintain(s, cap)
        after = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        pin.rollback()
        pin.close()
    try:
        assert pages > 0 and result["events_trimmed_for_size"] == 0 and before == after
        assert result["size_cap_stalled"] is False
        assert _event_exists(s, "ordinary-0") and _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_non_convergence_stops_and_never_reaches_evidence(tmp_path, monkeypatch):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 3000, start=time.time() - 3600)
    protected = [f"ordinary-{i}" for i in range(50)]                 # the oldest 50 are evidence
    _incident(s, "stall", protected)
    monkeypatch.setattr(s, "database_page_bytes", lambda: 10**12)       # nothing ever reclaims
    result = _maintain(s, 2**20)
    monkeypatch.undo()
    try:
        assert result["size_cap_stalled"] is True
        assert result["size_cap_stall_detail"]["reason"] == "no_progress"
        assert result["events_trimmed_for_size"] <= store_module.SIZE_CAP_DELETE_CHUNK
        assert result["more_work"] is False
        assert all(_event_exists(s, e) for e in protected)
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_no_dangling_evidence_after_full_maintenance(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    _events(s, 6000, start=time.time() - 3600)
    for k in range(10):
        _incident(s, f"full{k}", [f"ordinary-{k * 7}", f"ordinary-{k * 500 + 3}"])
    refs_before = s.conn.execute("SELECT COUNT(*) FROM incident_refs WHERE ref_kind='evidence'").fetchone()[0]
    for _ in range(10):
        r = _maintain(s, int(6000 * 600 * 0.3))
        if not r["more_work"]:
            break
    try:
        refs_after = s.conn.execute("SELECT COUNT(*) FROM incident_refs WHERE ref_kind='evidence'").fetchone()[0]
        assert refs_after == refs_before                               # refs NOT deleted/rewritten
        assert _dangling_evidence(s) == []
    finally:
        s.close()


def test_p2_01_no_eligible_stall_alert_text_is_truthful():
    import inspect

    from shield.agent import __main__ as agent

    source = inspect.getsource(agent.maintenance_loop)
    assert '"no_eligible_telemetry"' in source
    assert "only protected evidence remains" in source


# ============================================================ P2-02 helpers

def _inventory(directory: Path) -> dict:
    out = {}
    for p in sorted(directory.rglob("*")):
        rel = str(p.relative_to(directory))
        if p.is_symlink():
            out[rel] = ("symlink", os.readlink(p))
        elif p.is_dir():
            out[rel] = ("dir", oct(p.stat().st_mode & 0o7777))
        else:
            out[rel] = ("file", hashlib.sha256(p.read_bytes()).hexdigest(), oct(p.stat().st_mode & 0o7777))
    return out


@pytest.fixture
def fs(tmp_path):
    """`root` = trusted state root; `outside` = sentinels that must never change."""
    root = tmp_path / "state"
    root.mkdir(mode=0o750)
    root.chmod(0o750)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "sentinel").write_bytes(b"SENTINEL-UNCHANGED")
    (outside / "sub").mkdir()
    (outside / "sub" / "sentinel2").write_bytes(b"SENTINEL-2")
    return root, outside, _inventory(outside)


def _temps(directory: Path) -> list[str]:
    return [p.name for p in directory.rglob("*") if p.name.endswith(".tmp")]


# ============================================================ P2-02 tests

def test_p2_02_symlink_in_an_ancestor_of_the_target_is_refused(fs):
    root, outside, before = fs
    (root / "via").symlink_to(outside, target_is_directory=True)
    with pytest.raises(UnsafePathError):
        _write_private_file(root / "via" / "sub" / "escaped-nested", b"ESCAPED", root=root)
    with pytest.raises(UnsafePathError):
        _write_private_file(root / "via" / "escaped-direct", b"ESCAPED", root=root)
    assert _inventory(outside) == before


def test_p2_02_symlink_in_an_ancestor_of_the_trusted_root_is_refused(fs, tmp_path):
    root, outside, before = fs
    (tmp_path / "linkedroot").symlink_to(outside, target_is_directory=True)
    with pytest.raises(UnsafePathError):
        _write_private_file(tmp_path / "linkedroot" / "sub" / "x.json", b"ESCAPED",
                            root=tmp_path / "linkedroot" / "sub")
    assert _inventory(outside) == before


def test_p2_02_symlink_as_the_final_parent_is_refused(fs):
    root, outside, before = fs
    (root / "forensic").symlink_to(outside / "sub", target_is_directory=True)
    with pytest.raises(UnsafePathError):
        _write_private_file(root / "forensic" / "checkpoint.json", b"ESCAPED", root=root)
    assert _inventory(outside) == before and not (outside / "sub" / "checkpoint.json").exists()


def test_p2_02_symlink_at_the_destination_name_is_replaced_not_followed(fs):
    root, outside, before = fs
    (root / "checkpoint.json").symlink_to(outside / "sentinel")
    _write_private_file(root / "checkpoint.json", b"SAFE", root=root)
    assert _inventory(outside) == before
    assert not (root / "checkpoint.json").is_symlink() and (root / "checkpoint.json").read_bytes() == b"SAFE"
    assert stat.S_IMODE((root / "checkpoint.json").stat().st_mode) == 0o600


def test_p2_02_planted_historical_fixed_temp_symlinks_receive_nothing(fs):
    root, outside, before = fs
    for name in ("checkpoint.tmp", "checkpoint.json.tmp", ".checkpoint.json.tmp"):
        (root / name).symlink_to(outside / "sentinel")
    _write_private_file(root / "checkpoint.json", b"SAFE", root=root)
    assert _inventory(outside) == before
    assert (root / "checkpoint.json").read_bytes() == b"SAFE"


def test_p2_02_hardlink_at_the_final_name_is_replaced_not_written_through(fs):
    root, outside, before = fs
    os.link(outside / "sentinel", root / "checkpoint.json")
    _write_private_file(root / "checkpoint.json", b"REPLACEMENT", root=root)
    assert _inventory(outside) == before
    assert (root / "checkpoint.json").read_bytes() == b"REPLACEMENT"
    assert os.stat(root / "checkpoint.json").st_ino != os.stat(outside / "sentinel").st_ino


@pytest.mark.parametrize("which", ["final-parent", "trusted-root", "ancestor"])
def test_p2_02_untrusted_owner_is_refused(fs, tmp_path, monkeypatch, which):
    """chown needs privilege, so the owner is substituted in the fstat result for
    exactly ONE directory inode; the real ownership check is what refuses it."""
    root, outside, before = fs
    (root / "forensic").mkdir()
    victim = {"final-parent": root / "forensic", "trusted-root": root, "ancestor": tmp_path}[which]
    foreign_ino = os.stat(victim).st_ino
    foreign_uid = os.geteuid() + 4242
    real_fstat = os.fstat

    def fake_fstat(fd):
        st = real_fstat(fd)
        if st.st_ino == foreign_ino:
            values = list(st)
            values[stat.ST_UID] = foreign_uid
            return os.stat_result(values)
        return st

    monkeypatch.setattr(store_module.os, "fstat", fake_fstat)
    with pytest.raises(UnsafePathError, match=f"uid {foreign_uid}"):
        _write_private_file(root / "forensic" / "checkpoint.json", b"X", root=root)
    monkeypatch.undo()
    assert not (root / "forensic" / "checkpoint.json").exists() and _temps(root) == []
    assert _inventory(outside) == before


@pytest.mark.parametrize("case", ["world-writable-parent", "world-writable-root",
                                  "group-writable-ancestor-no-sticky"])
def test_p2_02_unsafe_permissions_are_refused(fs, tmp_path, case):
    root, outside, before = fs
    (root / "forensic").mkdir()
    victim, mode = {"world-writable-parent": (root / "forensic", 0o777),
                    "world-writable-root": (root, 0o777),
                    "group-writable-ancestor-no-sticky": (tmp_path, 0o770)}[case]
    original = stat.S_IMODE(victim.stat().st_mode)
    victim.chmod(mode)
    try:
        with pytest.raises(UnsafePathError):
            _write_private_file(root / "forensic" / "checkpoint.json", b"X", root=root)
    finally:
        victim.chmod(original)
    assert not (root / "forensic" / "checkpoint.json").exists() and _temps(root) == []
    assert _inventory(outside) == before


def test_p2_02_group_writable_state_root_and_sticky_ancestor_are_accepted(fs, tmp_path):
    """Deployed shape: StateDirectoryMode=0770 (group shield) under root-owned ancestors;
    a world-writable ancestor is acceptable only with the sticky bit (like /tmp)."""
    root, outside, before = fs
    original = stat.S_IMODE(tmp_path.stat().st_mode)
    root.chmod(0o770)
    tmp_path.chmod(0o1777)
    try:
        _write_private_file(root / "checkpoint.json", b"OK", root=root)
    finally:
        tmp_path.chmod(original)
    assert (root / "checkpoint.json").read_bytes() == b"OK" and _inventory(outside) == before


def test_p2_02_directory_replaced_during_traversal_cannot_redirect_the_write(fs, monkeypatch):
    root, outside, before = fs
    (root / "forensic").mkdir()
    real_open_component = store_module._open_dir_component

    def racing(parent_fd, name):
        fd = real_open_component(parent_fd, name)
        if name == "forensic":
            # Attacker swaps the directory for a symlink right after it was opened.
            os.rename(root / "forensic", root / "forensic-moved")
            (root / "forensic").symlink_to(outside / "sub", target_is_directory=True)
        return fd

    monkeypatch.setattr(store_module, "_open_dir_component", racing)
    _write_private_file(root / "forensic" / "checkpoint.json", b"PINNED", root=root)
    monkeypatch.undo()
    assert _inventory(outside) == before
    assert (root / "forensic-moved" / "checkpoint.json").read_bytes() == b"PINNED"   # the opened inode


def test_p2_02_concurrent_final_name_replacement_is_harmless(fs, monkeypatch):
    root, outside, before = fs
    real_rename = os.rename

    def racing_rename(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        os.symlink(outside / "sentinel", dst, dir_fd=dst_dir_fd)       # planted just before rename
        return real_rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(store_module.os, "rename", racing_rename)
    _write_private_file(root / "checkpoint.json", b"NEW", root=root)
    monkeypatch.undo()
    assert _inventory(outside) == before
    assert not (root / "checkpoint.json").is_symlink() and (root / "checkpoint.json").read_bytes() == b"NEW"


def test_p2_02_file_write_failure_leaves_previous_file_and_no_temp(fs, monkeypatch):
    root, outside, before = fs
    (root / "checkpoint.json").write_bytes(b"PREVIOUS")
    real_write = os.write

    def failing(fd, data):
        real_write(fd, bytes(data[:3]))
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(store_module.os, "write", failing)
    with pytest.raises(OSError) as info:
        _write_private_file(root / "checkpoint.json", b"NEW CONTENT", root=root)
    monkeypatch.undo()
    assert info.value.errno == errno.ENOSPC and not isinstance(info.value, PublicationIndeterminateError)
    assert (root / "checkpoint.json").read_bytes() == b"PREVIOUS" and _temps(root) == []
    assert _inventory(outside) == before


def _fsync_failing_on(kind: str, err: int):
    real_fsync = os.fsync

    def fake(fd):
        is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
        if (kind == "dir") == is_dir:
            raise OSError(err, os.strerror(err))
        return real_fsync(fd)

    return fake


def test_p2_02_file_fsync_failure_publishes_nothing(fs, monkeypatch):
    root, outside, before = fs
    (root / "checkpoint.json").write_bytes(b"PREVIOUS")
    monkeypatch.setattr(store_module.os, "fsync", _fsync_failing_on("file", errno.EIO))
    with pytest.raises(OSError) as info:
        _write_private_file(root / "checkpoint.json", b"NEW", root=root)
    monkeypatch.undo()
    assert info.value.errno == errno.EIO and not isinstance(info.value, PublicationIndeterminateError)
    assert (root / "checkpoint.json").read_bytes() == b"PREVIOUS" and _temps(root) == []
    assert _inventory(outside) == before


@pytest.mark.parametrize("err", [errno.EIO, errno.EINVAL])
def test_p2_02_directory_fsync_failure_is_indeterminate_not_success(fs, monkeypatch, err):
    """EIO = real I/O error; EINVAL = filesystem that cannot sync a directory. Both are
    reported as indeterminate publication, never as a durable success."""
    root, outside, before = fs
    (root / "checkpoint.json").write_bytes(b"PREVIOUS")
    monkeypatch.setattr(store_module.os, "fsync", _fsync_failing_on("dir", err))
    with pytest.raises(PublicationIndeterminateError) as info:
        _write_private_file(root / "checkpoint.json", b"NEW", root=root)
    monkeypatch.undo()
    exc = info.value
    assert exc.published is True and exc.errno == err
    assert isinstance(exc.__cause__, OSError) and exc.__cause__.errno == err   # underlying error kept
    assert "indeterminate" in str(exc)
    # The rename already happened: the new file is visible and is NOT rolled back/deleted.
    assert (root / "checkpoint.json").read_bytes() == b"NEW" and _temps(root) == []
    assert _inventory(outside) == before


def test_p2_02_forensic_checkpoint_never_claims_durability_after_directory_fsync_failure(tmp_path, monkeypatch):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    s.add_forensic_record("one", {"n": 1})
    monkeypatch.setattr(store_module.os, "fsync", _fsync_failing_on("dir", errno.EIO))
    try:
        with pytest.raises(PublicationIndeterminateError):
            s.create_forensic_checkpoint(tmp_path / "shield.db.checkpoint.json")
    finally:
        monkeypatch.undo()
        s.close()


def test_p2_02_guardian_records_an_indeterminate_state_write_as_a_finding(tmp_path, monkeypatch):
    from shield.guardian import __main__ as guardian

    db = tmp_path / "shield.db"
    Store(db, allow_migration=True).close()
    # No host queries: systemd, dpkg and the code-tree scan are stubbed.
    monkeypatch.setattr(guardian, "unit_state", dict)
    monkeypatch.setattr(guardian, "systemctl", lambda *a, **k: (1, ""))
    monkeypatch.setattr(guardian, "installed_package_version", lambda *a, **k: "")
    monkeypatch.setattr(guardian, "check_installation_integrity", lambda *a, **k: ([], {}))
    monkeypatch.setattr(store_module.os, "fsync", _fsync_failing_on("dir", errno.EIO))
    result = guardian.run_once(db_path=db, state_file=tmp_path / "guardian-state.json", root=tmp_path / "code")
    monkeypatch.undo()
    failed = [f for f in result["findings"] if f["rule_id"] == "GUARDIAN_CHECK_FAILED"
              and f["evidence"]["check"] == "state_write"]
    assert failed and failed[0]["evidence"]["verified"] is False
    assert "indeterminate" in failed[0]["detail"]


@pytest.mark.parametrize("where", ["during-write", "before-rename"])
def test_p2_02_interrupted_publication_keeps_previous_file(fs, monkeypatch, where):
    root, outside, before = fs
    (root / "checkpoint.json").write_bytes(b"PREVIOUS")

    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(store_module.os, "write" if where == "during-write" else "rename", interrupt)
    with pytest.raises(KeyboardInterrupt):
        _write_private_file(root / "checkpoint.json", b"NEW", root=root)
    monkeypatch.undo()
    assert (root / "checkpoint.json").read_bytes() == b"PREVIOUS" and _temps(root) == []
    assert _inventory(outside) == before


def test_p2_02_legitimate_fresh_checkpoint_creation(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    s.add_forensic_record("one", {"n": 1})
    nested = tmp_path / "forensic" / "daily" / "checkpoint.json"         # sub-dirs created safely
    try:
        checkpoint = s.create_forensic_checkpoint(nested)
        assert json.loads(nested.read_text())["record_id"] == checkpoint["record_id"]
        assert stat.S_IMODE(nested.stat().st_mode) == 0o600
        assert stat.S_IMODE((tmp_path / "forensic").stat().st_mode) == 0o700
        assert s.verify_forensic_checkpoint(nested)[0]
        assert _temps(tmp_path) == []
    finally:
        s.close()


def test_p2_02_legitimate_replacement_of_an_existing_checkpoint(tmp_path):
    s = Store(tmp_path / "shield.db", allow_migration=True)
    path = tmp_path / "shield.db.checkpoint.json"
    try:
        s.add_forensic_record("one", {"n": 1})
        first = s.create_forensic_checkpoint(path)
        first_ino = os.stat(path).st_ino
        s.add_forensic_record("two", {"n": 2})
        second = s.create_forensic_checkpoint(path)
        assert second["record_id"] > first["record_id"]
        assert json.loads(path.read_text())["record_id"] == second["record_id"]
        assert os.stat(path).st_ino != first_ino                          # atomic rename, new inode
        assert s.verify_forensic_checkpoint(path)[0]
        assert _temps(tmp_path) == []
    finally:
        s.close()


def test_p2_02_checkpoint_outside_the_state_root_is_refused_without_mkdir(tmp_path):
    (tmp_path / "db").mkdir()
    s = Store(tmp_path / "db" / "shield.db", allow_migration=True)
    try:
        with pytest.raises(UnsafePathError, match="outside the trusted state root"):
            s.create_forensic_checkpoint(tmp_path / "elsewhere" / "new" / "checkpoint.json")
        with pytest.raises(UnsafePathError):
            s.create_forensic_checkpoint(tmp_path / "db" / ".." / "escape.json")
        assert not (tmp_path / "elsewhere").exists() and not (tmp_path / "escape.json").exists()
    finally:
        s.close()


def test_p2_02_missing_trusted_root_is_not_created(tmp_path):
    from shield.guardian import __main__ as guardian

    missing = tmp_path / "not-provisioned"
    with pytest.raises(FileNotFoundError):
        guardian.write_state(missing / "guardian-state.json", {"a": 1})
    assert not missing.exists()
