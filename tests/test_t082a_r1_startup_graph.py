"""Task 082-A-R1 — startup graph key-format reconciliation keeps incident assets.

Codex (Task 082-A review §9): `Store.reconcile_graph_key_formats` -> `EvidenceGraph.
drop_entities_of_type` deleted every entity of a re-keyed type, including one that an
incident references as an asset, leaving a dangling `incident_refs` row, and reported a
complete rebuild. Reachable on the first agent start of an existing database with
service graph data and no recorded `graph_key_format:service`, and on any later version
bump.

Real `Store`, real listener-derived service nodes, real incident asset references and the
real startup reconciliation call, on disposable WAL databases. Tests 1 ... 17 of the
coordinator's list are named `test_r1_NN_*`.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent.store import IncidentLinkError, Store
from shield.common.models import Event
from shield.evidence.resolver import GRAPH_KEY_FORMATS


def _store(tmp_path: Path) -> Store:
    return Store(tmp_path / "shield.db", allow_migration=True)


def _listener(s: Store, port: int) -> str:
    ev = Event(time.time() - 60, "endpoint", "listener_observed", {
        "protocol": "tcp4", "ip": "0.0.0.0", "port": port, "inode": str(port),
        "owners": [{"pid": 700 + port % 100, "start_ticks": "9"}], "resolution": "resolved"})
    s.insert_event(ev)
    s.graph_ingest_event(ev)
    s.conn.commit()
    return s.conn.execute("SELECT entity_id FROM graph_entities WHERE entity_type='service' "
                          "AND canonical_key LIKE ?", (f"%:{port}",)).fetchone()[0]


def _baseline_without_format(s: Store) -> None:
    """An approved-baseline database: graph data present, no recorded key format."""
    s.conn.execute("DELETE FROM baseline WHERE key LIKE 'graph_key_format%'")
    s.conn.commit()


def _incident(s: Store, name: str, assets: list[str]) -> str:
    return s.open_or_update_incident(correlation_id=name, subject=f"h-{name}", title=name,
                                     severity="warning", asset_refs=assets)["incident_id"]


def _exists(s: Store, entity_id: str) -> bool:
    return s.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (entity_id,)).fetchone() is not None


def _dangling_assets(s: Store) -> list[str]:
    return [r[0] for r in s.conn.execute(
        "SELECT ref_id FROM incident_refs r WHERE ref_kind='asset' AND NOT EXISTS "
        "(SELECT 1 FROM graph_entities g WHERE g.entity_id = r.ref_id)")]


def _refs(s: Store) -> list[tuple]:
    return s.conn.execute("SELECT incident_id, ref_kind, ref_id, ts FROM incident_refs "
                          "ORDER BY incident_id, ref_id").fetchall()


# ============================================================ 1-5 the Codex counterexample

def test_r1_01_codex_counterexample_first_start_without_recorded_format(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    _baseline_without_format(s)
    incident_id = _incident(s, "svc", [referenced])
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exists(s, referenced)                                   # baseline: deleted
        assert _dangling_assets(s) == []                                # baseline: 1 dangling
        assert s.incident_refs(incident_id, "asset") == [{"ref_kind": "asset", "ref_id": referenced}]
        assert records[0]["entities_protected"] == 1
        assert records[0]["status"] == "deferred_protected"             # not "complete"
    finally:
        s.close()


def test_r1_02_reference_to_a_service_entity_of_the_previous_format(tmp_path):
    """A recorded older version (1 -> 2) with a referenced service entity."""
    s = _store(tmp_path)
    referenced = _listener(s, 22)
    s.conn.execute("INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES('graph_key_format:service','1',0)")
    s.conn.commit()
    _incident(s, "old", [referenced])
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert records[0]["old_format"] == 1 and records[0]["new_format"] == GRAPH_KEY_FORMATS["service"]
        assert _exists(s, referenced) and _dangling_assets(s) == []
    finally:
        s.close()


def test_r1_03_referenced_entity_and_its_edges_survive_a_later_observation_merges(tmp_path):
    """Task 082-A-R2 (Codex R1 closure §5): R1 asserted here that the referenced
    entity's edges were dropped (`touching == 0`) - that was the provenance-loss
    defect. The edges are now kept unchanged and a later observation merges into them."""
    s = _store(tmp_path)
    referenced = _listener(s, 443)
    _baseline_without_format(s)
    _incident(s, "keep", [referenced])
    sql = "SELECT * FROM graph_edges WHERE src_id=? OR dst_id=? ORDER BY edge_id"
    before = s.conn.execute(sql, (referenced, referenced)).fetchall()
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exists(s, referenced)
        assert len(before) == 2
        assert s.conn.execute(sql, (referenced, referenced)).fetchall() == before   # kept, unchanged
        _listener(s, 443)                                               # next observation merges
        after = s.conn.execute(sql, (referenced, referenced)).fetchall()
        assert [r[0] for r in after] == [r[0] for r in before]
        assert all(r[11] == 2 for r in after)                           # observation_count 1 -> 2
    finally:
        s.close()


def test_r1_04_incident_reference_row_is_unchanged_and_valid(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 3389)
    _baseline_without_format(s)
    _incident(s, "row", [referenced])
    before = _refs(s)
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _refs(s) == before                                       # id, kind, ref and ts unchanged
        assert _dangling_assets(s) == []
    finally:
        s.close()


def test_r1_05_unreferenced_entities_are_still_rebuilt(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    plain = [_listener(s, port) for port in (8080, 8443, 9000)]
    _baseline_without_format(s)
    _incident(s, "mix", [referenced])
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert records[0]["entities_removed"] == 3 and records[0]["entities_protected"] == 1
        assert not any(_exists(s, e) for e in plain) and _exists(s, referenced)
        ids = {r[0] for r in s.conn.execute("SELECT entity_id FROM graph_entities")}
        assert [r for r in s.conn.execute("SELECT src_id, dst_id FROM graph_edges")
                if r[0] not in ids or r[1] not in ids] == []            # no orphan edges
    finally:
        s.close()


# ============================================================ 6-7

def test_r1_06_several_incidents_referencing_one_entity(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    _baseline_without_format(s)
    ids = [_incident(s, f"m{i}", [referenced]) for i in range(3)]
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exists(s, referenced) and records[0]["entities_protected"] == 1
        assert sorted(r[0] for r in _refs(s)) == sorted(ids) and _dangling_assets(s) == []
    finally:
        s.close()


def test_r1_07_closed_incident_assets_stay_protected(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    _baseline_without_format(s)
    incident_id = _incident(s, "closed", [referenced])
    s.set_incident_state(incident_id, "resolved")
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exists(s, referenced) and _dangling_assets(s) == []
    finally:
        s.close()


# ============================================================ 8-10 restarts and failure

def test_r1_08_consecutive_starts_are_quiet_and_keep_reporting(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    _baseline_without_format(s)
    _incident(s, "restarts", [referenced])
    try:
        assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)          # first start rebuilds
        for _ in range(4):
            assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS) == []   # no destructive loop
            assert _exists(s, referenced) and _dangling_assets(s) == []
            assert s.graph_key_format_deferred()["service"]["pending"] == 1
        audits = [r for r in s.recent_audit_logs(limit=50) if r["action_id"] == "graph_key_format_rebuild"]
        assert len(audits) == 1
    finally:
        s.close()


def test_r1_09_interrupted_reconciliation_then_restart(tmp_path, monkeypatch):
    """A crash inside the reconciliation transaction commits nothing; the next start
    performs the complete reconciliation once."""
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    plain = _listener(s, 8080)
    _baseline_without_format(s)
    _incident(s, "interrupted", [referenced])
    real = s._record_graph_format_deferred

    def crash(*a, **k):
        raise KeyboardInterrupt("process killed mid-reconciliation")

    monkeypatch.setattr(s, "_record_graph_format_deferred", crash)
    with pytest.raises(KeyboardInterrupt):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.setattr(s, "_record_graph_format_deferred", real)
    try:
        assert not s.conn.in_transaction
        assert _exists(s, plain) and _exists(s, referenced)             # nothing committed
        assert s.graph_key_formats() == {}                              # version not recorded
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)      # restart
        assert records[0]["entities_removed"] == 1 and not _exists(s, plain)
        assert _exists(s, referenced) and _dangling_assets(s) == []
    finally:
        s.close()


def test_r1_10_failure_rolls_back_and_a_later_commit_publishes_nothing(tmp_path, monkeypatch):
    s = _store(tmp_path)
    plain = _listener(s, 8080)
    _baseline_without_format(s)
    other = Store(s.path)

    def failing(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(s, "_record_graph_format_deferred", failing)
    with pytest.raises(sqlite3.OperationalError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        s.add_audit_log("unrelated", {}, "ok")                          # unrelated commit
        assert _exists(other, plain)                                    # deletion was rolled back
        assert other.graph_key_formats() == {}
        assert other.conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0] > 0
    finally:
        other.close()
        s.close()


# ============================================================ 11-13 cross-Store

def test_r1_11_reference_commits_first_on_another_store(tmp_path):
    a = _store(tmp_path)
    referenced = _listener(a, 445)
    _baseline_without_format(a)
    b = Store(a.path)
    try:
        _incident(b, "first", [referenced])                             # B commits the reference
        a.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)                # A reconciles afterwards
        assert _exists(a, referenced) and _dangling_assets(a) == []
    finally:
        a.close()
        b.close()


def test_r1_12_reconciliation_commits_first_then_linking_is_refused(tmp_path):
    a = _store(tmp_path)
    plain = _listener(a, 8080)
    _baseline_without_format(a)
    b = Store(a.path)
    try:
        a.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        with pytest.raises(IncidentLinkError):
            _incident(b, "late", [plain])                               # entity already gone
        assert a.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0
        assert _dangling_assets(a) == []
    finally:
        a.close()
        b.close()


def test_r1_13_contention_is_bounded_in_both_directions(tmp_path, monkeypatch):
    a = _store(tmp_path)
    referenced = _listener(a, 445)
    plain = _listener(a, 8080)
    _baseline_without_format(a)
    b = Store(a.path)
    _incident(b, "kept", [referenced])                                  # protected before the start
    b.conn.execute("PRAGMA busy_timeout=250")
    a.conn.execute("PRAGMA busy_timeout=250")
    real = a.conn.execute
    seen: dict = {}

    def hooked(sql, params=()):
        out = real(sql, params)
        if "fired" not in seen and sql.startswith("DELETE FROM graph_entities WHERE entity_type="):
            seen["fired"] = True
            t0 = time.monotonic()
            try:
                _incident(b, "racing", [plain])
                seen["link"] = "linked"
            except sqlite3.OperationalError:
                seen["link"] = "busy"
            seen["wait"] = time.monotonic() - t0
        return out

    monkeypatch.setattr(a.conn, "execute", hooked)
    a.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)                    # B tries to link mid-delete
    monkeypatch.undo()
    try:
        assert seen["link"] == "busy" and seen["wait"] < 2              # bounded, no partial link
        with pytest.raises(IncidentLinkError):
            _incident(b, "racing", [plain])                             # retry re-validates: gone
        # Reverse: a write reservation is held elsewhere; A's reconciliation waits, bounded,
        # and commits nothing.
        a.conn.execute("DELETE FROM baseline WHERE key LIKE 'graph_key_format%'")
        a.conn.commit()
        raw = sqlite3.connect(a.path, isolation_level=None)
        raw.execute("BEGIN IMMEDIATE")
        t0 = time.monotonic()
        with pytest.raises(sqlite3.OperationalError):
            a.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        waited = time.monotonic() - t0
        raw.execute("ROLLBACK")
        raw.close()
        assert waited < 2 and not a.conn.in_transaction and a.graph_key_formats() == {}
        assert _exists(a, referenced) and _dangling_assets(a) == []
    finally:
        a.close()
        b.close()


# ============================================================ 14-17

def test_r1_14_current_format_needs_no_reconciliation(tmp_path):
    s = _store(tmp_path)                                                # fresh: formats recorded
    s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    entity = _listener(s, 445)
    _incident(s, "current", [entity])
    before = s.conn.execute("SELECT COUNT(*) FROM graph_entities").fetchone()[0]
    try:
        assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS) == []
        assert s.conn.execute("SELECT COUNT(*) FROM graph_entities").fetchone()[0] == before
        assert s.graph_key_format_deferred() == {}
    finally:
        s.close()


def test_r1_15_the_protection_is_type_generic(tmp_path):
    """Source review: the destructive path is generic over GRAPH_KEY_FORMATS (today only
    `service`). A future bump of another type (here `ip`) is protected the same way."""
    s = _store(tmp_path)
    for ip in ("192.0.2.10", "192.0.2.11"):
        ev = Event(time.time() - 60, "kernel", "socket_connect", {
            "pid": 4000 + int(ip.rsplit(".", 1)[1]), "start_ticks": "1", "comm": "x",
            "remote_ip": ip, "remote_port": 443})
        s.insert_event(ev)
        s.graph_ingest_event(ev)
    s.conn.commit()
    referenced = s.entity_ids_for_key("192.0.2.10")[0]
    plain = s.entity_ids_for_key("192.0.2.11")[0]
    _incident(s, "ip", [referenced])
    try:
        records = s.reconcile_graph_key_formats({"ip": 2})
        assert records[0]["entity_type"] == "ip" and records[0]["entities_protected"] == 1
        assert _exists(s, referenced) and not _exists(s, plain) and _dangling_assets(s) == []
    finally:
        s.close()


def test_r1_16_deferred_status_is_reported_truthfully(tmp_path):
    s = _store(tmp_path)
    referenced = _listener(s, 445)
    _listener(s, 8080)
    _baseline_without_format(s)
    _incident(s, "report", [referenced])
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert records[0]["status"] == "deferred_protected" and records[0]["entities_pending"] == 1
        deferred = s.graph_key_format_deferred()
        assert deferred["service"]["pending"] == 1 and deferred["service"]["entity_ids"] == [referenced]
        audit = [r for r in s.recent_audit_logs(limit=20) if r["action_id"] == "graph_key_format_rebuild"][0]
        assert audit["params"]["entities_protected"] == 1 and audit["params"]["status"] == "deferred_protected"
        # Without any referenced entity the rebuild is complete and nothing is pending.
        t = Store(tmp_path / "other.db", allow_migration=True)
        _listener(t, 8080)
        _baseline_without_format(t)
        done = t.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert done[0]["status"] == "complete" and t.graph_key_format_deferred() == {}
        t.close()
    finally:
        s.close()


def test_r1_17_no_dangling_asset_reference_after_a_completed_startup(tmp_path):
    """Reconciliation followed by a maintenance pass (the agent's startup order)."""
    s = _store(tmp_path)
    refs = [_listener(s, p) for p in (22, 80, 443)]
    plain = [_listener(s, p) for p in (8080, 9090)]
    _baseline_without_format(s)
    _incident(s, "a", refs[:2])
    _incident(s, "b", refs[1:])
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        s.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=0)
        assert _dangling_assets(s) == []
        assert all(_exists(s, r) for r in refs) and not any(_exists(s, p) for p in plain)
        assert s.graph_key_format_deferred()["service"]["pending"] == 3
    finally:
        s.close()
