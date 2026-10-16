"""Task 082-A-R2 — startup graph reconciliation keeps incident assets' relationship rows.

Codex (R1 closure review §5, P2): `_drop_entities_of_type` kept the incident-referenced
entity but deleted every edge touching it first - relation, endpoints, evidence_refs,
trust, derivation, first/last seen, confidence and observation count. A later
observation rebuilds only the current relationship.

Invariants tested (coordinator F1-F6): every edge touching an incident asset (of any
type) survives byte-for-byte; every entity it needs as an endpoint survives; ordinary
legacy entities and edges are still removed; retained state is reported as pending; all
of it inside one SQLite write transaction. Real `Store`, real resolver events, real
incident references and the real startup call, on disposable WAL databases. Tests 1 ...
20 of the coordinator's matrix (task §9) are named `test_r2_NN_*`.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent.store import IncidentLinkError, Store
from shield.common.models import Event
from shield.evidence.graph import EvidenceGraph
from shield.evidence.models import Edge
from shield.evidence.resolver import GRAPH_KEY_FORMATS

COLS = ("edge_id", "src_id", "relation", "dst_id", "evidence_refs", "evidence_kind", "trust",
        "derived_by", "first_seen", "last_seen", "confidence", "observation_count", "attributes")
# Field level: SQLite storage class AND the exact stored value of every column.
_EXACT = "SELECT " + ",".join(f"typeof({c})||':'||quote({c})" for c in COLS) + " FROM graph_edges"


def _store(tmp_path: Path, name: str = "shield.db") -> Store:
    return Store(tmp_path / name, allow_migration=True)


def _ingest(s: Store, ev: Event) -> None:
    s.insert_event(ev)
    s.graph_ingest_event(ev)
    s.conn.commit()


def _listener(s: Store, port: int, *, event_id: str = "", ts: float = 0.0, pid: int = 0) -> str:
    _ingest(s, Event(ts or time.time() - 60, "endpoint", "listener_observed", {
        "protocol": "tcp4", "ip": "0.0.0.0", "port": port, "inode": str(port),
        "owners": [{"pid": pid or 700 + port % 100, "start_ticks": "9"}], "resolution": "resolved"},
        event_id=event_id))
    return s.conn.execute("SELECT entity_id FROM graph_entities WHERE entity_type='service' "
                          "AND canonical_key LIKE ?", (f"%:{port}",)).fetchone()[0]


def _exec(s: Store, pid: int, ppid: int, *, ts: float = 0.0, event_id: str = "") -> str:
    """process_exec: child `pid` spawned by `ppid` (edges parent-spawned->child, *-ran_on->host)."""
    _ingest(s, Event(ts or time.time() - 60, "kernel", "process_exec", {
        "pid": pid, "start_ticks": "5", "ppid": ppid, "parent_start_ticks": "5",
        "comm": f"p{pid}", "exe": f"/usr/bin/p{pid}", "uid": 0}, event_id=event_id))
    return _process_id(s, pid)


def _process_id(s: Store, pid: int) -> str:
    return s.conn.execute("SELECT entity_id FROM graph_entities WHERE entity_type='process' "
                          "AND canonical_key LIKE ?", (f"%:{pid}:5",)).fetchone()[0]


def _connect(s: Store, pid: int, ip: str) -> None:
    _ingest(s, Event(time.time() - 60, "kernel", "socket_connect", {
        "pid": pid, "start_ticks": "5", "comm": f"p{pid}", "remote_ip": ip, "remote_port": 443}))


def _legacy(s: Store) -> None:
    """An approved-baseline database: graph data present, no recorded key format."""
    s.conn.execute("DELETE FROM baseline WHERE key LIKE 'graph_key_format%'")
    s.conn.commit()


def _incident(s: Store, name: str, assets: list[str]) -> str:
    return s.open_or_update_incident(correlation_id=name, subject=f"h-{name}", title=name,
                                     severity="warning", asset_refs=assets)["incident_id"]


def _exact(s: Store, entity_id: str) -> list[tuple]:
    return s.conn.execute(_EXACT + " WHERE src_id=? OR dst_id=? ORDER BY edge_id",
                          (entity_id, entity_id)).fetchall()


def _rows(s: Store, entity_id: str) -> list[dict]:
    return [dict(zip(COLS, r, strict=True)) for r in s.conn.execute(
        "SELECT " + ",".join(COLS) + " FROM graph_edges WHERE src_id=? OR dst_id=? ORDER BY edge_id",
        (entity_id, entity_id))]


def _exists(s: Store, entity_id: str) -> bool:
    return s.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (entity_id,)).fetchone() is not None


def _edge_count(s: Store, entity_id: str) -> int:
    return s.conn.execute("SELECT COUNT(*) FROM graph_edges WHERE src_id=? OR dst_id=?",
                          (entity_id, entity_id)).fetchone()[0]


def _dangling(s: Store) -> dict:
    return {
        "asset_refs": s.conn.execute(
            "SELECT COUNT(*) FROM incident_refs r WHERE ref_kind='asset' AND NOT EXISTS "
            "(SELECT 1 FROM graph_entities g WHERE g.entity_id = r.ref_id)").fetchone()[0],
        "edge_endpoints": s.conn.execute(
            "SELECT COUNT(*) FROM graph_edges e WHERE "
            "NOT EXISTS (SELECT 1 FROM graph_entities g WHERE g.entity_id = e.src_id) OR "
            "NOT EXISTS (SELECT 1 FROM graph_entities g WHERE g.entity_id = e.dst_id)").fetchone()[0],
    }


_CLEAN = {"asset_refs": 0, "edge_endpoints": 0}


def _historical_service(s: Store) -> str:
    """The Codex fixture: two listener observations (edge-old-1 @1000, edge-old-2 @2000)."""
    _listener(s, 445, event_id="edge-old-1", ts=1000.0, pid=745)
    return _listener(s, 445, event_id="edge-old-2", ts=2000.0, pid=745)


# ============================================================ 1-2 the Codex counterexample

def test_r2_01_codex_two_edge_counterexample(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    _legacy(s)
    _incident(s, "svc", [svc])
    before = _rows(s, svc)
    try:
        assert len(before) == 2                                         # ran_on + listens_on
        for row in before:
            assert row["evidence_refs"] == '["event:edge-old-1", "event:edge-old-2"]'
            assert (row["first_seen"], row["last_seen"], row["observation_count"]) == (1000.0, 2000.0, 2)
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _rows(s, svc) == before                                  # R1: [] (both deleted)
        assert records[0]["edges_retained"] == 2 and records[0]["status"] == "deferred_protected"
        assert _exists(s, svc) and _dangling(s) == _CLEAN
    finally:
        s.close()


def test_r2_02_every_historical_field_is_preserved_exactly(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    proc = s.conn.execute("SELECT src_id FROM graph_edges WHERE dst_id=?", (svc,)).fetchone()[0]
    s.graph.record_evidence("intel:feed-17", evidence_kind="external_intel", ts=1500.0)
    custom = Edge(src_id=proc, relation="connected_to", dst_id=svc,
                  evidence_refs=("event:edge-old-1", "intel:feed-17"), trust="unauthenticated",
                  derived_by="detector.r2_fixture", evidence_kind="inferred",
                  first_seen=1100.25, last_seen=1900.75, confidence=0.37,
                  attributes={"note": "historical", "port": 445})
    EvidenceGraph(s.conn).upsert_edge(custom)
    s.conn.commit()
    _legacy(s)
    _incident(s, "exact", [svc])
    before = _exact(s, svc)
    try:
        assert len(before) == 3
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exact(s, svc) == before                                 # type + value, all 13 columns
        row = [r for r in _rows(s, svc) if r["relation"] == "connected_to"][0]
        assert (row["trust"], row["evidence_kind"], row["derived_by"], row["confidence"]) == \
            ("unauthenticated", "inferred", "detector.r2_fixture", 0.37)
    finally:
        s.close()


# ============================================================ 3-6 endpoints

def test_r2_03_incident_reference_to_the_source_endpoint(tmp_path):
    s = _store(tmp_path)
    parent = _exec(s, 100, 1)
    child = _exec(s, 101, 100)                                          # parent -spawned-> child
    _legacy(s)
    _incident(s, "src", [parent])
    spawned = [r for r in _rows(s, parent) if r["relation"] == "spawned" and r["src_id"] == parent]
    try:
        records = s.reconcile_graph_key_formats({"process": 2})
        assert [r for r in _rows(s, parent) if r["relation"] == "spawned" and r["src_id"] == parent] == spawned
        assert _exists(s, parent) and _exists(s, child)                 # child kept as endpoint
        assert records[0]["entities_protected"] == 1 and records[0]["entities_endpoint_retained"] >= 1
        deferred = s.graph_key_format_deferred()["process"]
        assert child in deferred["endpoint_ids"] and parent not in deferred["endpoint_ids"]
        assert _dangling(s) == _CLEAN
    finally:
        s.close()


def test_r2_04_incident_reference_to_the_destination_endpoint(tmp_path):
    s = _store(tmp_path)
    parent = _exec(s, 100, 1)
    child = _exec(s, 101, 100)
    _legacy(s)
    _incident(s, "dst", [child])
    edge = s.conn.execute(_EXACT + " WHERE src_id=? AND relation='spawned' AND dst_id=?",
                          (parent, child)).fetchall()
    try:
        s.reconcile_graph_key_formats({"process": 2})
        assert len(edge) == 1 and s.conn.execute(
            _EXACT + " WHERE src_id=? AND relation='spawned' AND dst_id=?", (parent, child)).fetchall() == edge
        assert _exists(s, parent) and _exists(s, child) and _dangling(s) == _CLEAN
        # The kept source endpoint keeps no edges that do not touch the asset.
        assert s.conn.execute("SELECT COUNT(*) FROM graph_edges WHERE (src_id=? OR dst_id=?) "
                              "AND src_id!=? AND dst_id!=?", (parent, parent, child, child)).fetchone()[0] == 0
    finally:
        s.close()


def test_r2_05_both_endpoints_protected(tmp_path):
    s = _store(tmp_path)
    parent = _exec(s, 100, 1)
    child = _exec(s, 101, 100)
    _legacy(s)
    _incident(s, "a", [parent])
    _incident(s, "b", [child])
    before = {e: _exact(s, e) for e in (parent, child)}
    try:
        records = s.reconcile_graph_key_formats({"process": 2})
        assert {e: _exact(s, e) for e in (parent, child)} == before
        assert records[0]["entities_protected"] == 2
        assert set(s.graph_key_format_deferred()["process"]["endpoint_ids"]).isdisjoint({parent, child})
        assert _dangling(s) == _CLEAN
    finally:
        s.close()


def test_r2_06_protected_endpoint_connected_to_another_legacy_entity(tmp_path):
    """The asset is a HOST (another type); its edges to legacy-format services and
    processes are its context: kept, and so are those legacy endpoints."""
    s = _store(tmp_path)
    svc = _listener(s, 445)
    host = s.conn.execute("SELECT dst_id FROM graph_edges WHERE src_id=? AND relation='ran_on'",
                          (svc,)).fetchone()[0]
    _legacy(s)
    _incident(s, "host", [host])
    before = _exact(s, host)
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exact(s, host) == before and _exists(s, svc)
        assert records[0]["entities_protected"] == 0 and records[0]["entities_endpoint_retained"] == 1
        assert s.graph_key_format_deferred()["service"]["endpoint_ids"] == [svc]
        # The service's own edge not touching the asset (process -listens_on-> svc) is gone.
        assert s.conn.execute("SELECT COUNT(*) FROM graph_edges WHERE dst_id=? AND relation='listens_on'",
                              (svc,)).fetchone()[0] == 0
        assert _dangling(s) == _CLEAN
    finally:
        s.close()


# ============================================================ 7-11

def test_r2_07_unprotected_legacy_entities_are_still_reconciled(tmp_path):
    """Liveness: protection is not a reason to skip the ordinary rebuild."""
    s = _store(tmp_path)
    svc = _historical_service(s)
    plain = [_listener(s, port) for port in (8080, 8443, 9000)]
    _legacy(s)
    _incident(s, "mix", [svc])
    plain_edges = sum(_edge_count(s, p) for p in plain)
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert not any(_exists(s, p) for p in plain) and sum(_edge_count(s, p) for p in plain) == 0
        assert records[0]["entities_removed"] == 3 and records[0]["edges_removed"] == plain_edges == 6
        assert records[0]["entities_protected"] == 1 and records[0]["edges_retained"] == 2
        assert _dangling(s) == _CLEAN
    finally:
        s.close()


def test_r2_08_multiple_incidents_reference_one_entity(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    _legacy(s)
    for i in range(3):
        _incident(s, f"m{i}", [svc])
    before = _exact(s, svc)
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exact(s, svc) == before and records[0]["entities_protected"] == 1
        assert s.graph_key_format_deferred()["service"]["pending"] == 1
    finally:
        s.close()


def test_r2_09_open_and_closed_incidents(tmp_path):
    s = _store(tmp_path)
    open_svc = _listener(s, 22)
    closed_svc = _listener(s, 3389)
    _legacy(s)
    _incident(s, "open", [open_svc])
    s.set_incident_state(_incident(s, "closed", [closed_svc]), "resolved")
    before = {e: _exact(s, e) for e in (open_svc, closed_svc)}
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert {e: _exact(s, e) for e in (open_svc, closed_svc)} == before
        assert all(before.values()) and _dangling(s) == _CLEAN
    finally:
        s.close()


def test_r2_10_several_relationship_types(tmp_path):
    s = _store(tmp_path)
    _exec(s, 100, 1)
    proc = _exec(s, 101, 100)                                           # spawned, ran_on
    _connect(s, 101, "192.0.2.50")                                      # connected_to
    _listener(s, 8081, pid=101)                                         # owner start_ticks 9: other node
    _ingest(s, Event(time.time() - 60, "endpoint", "listener_observed", {
        "protocol": "tcp4", "ip": "0.0.0.0", "port": 8082, "inode": "8082",
        "owners": [{"pid": 101, "start_ticks": "5"}], "resolution": "resolved"}))   # listens_on
    _legacy(s)
    _incident(s, "rel", [proc])
    before = _exact(s, proc)
    relations = {r["relation"] for r in _rows(s, proc)}
    try:
        assert relations == {"spawned", "ran_on", "connected_to", "listens_on"}
        s.reconcile_graph_key_formats({"process": 2})
        assert _exact(s, proc) == before and _dangling(s) == _CLEAN
    finally:
        s.close()


def test_r2_11_multiple_evidence_refs(tmp_path):
    s = _store(tmp_path)
    for i, ts in enumerate((1000.0, 1500.0, 2000.0), 1):
        svc = _listener(s, 445, event_id=f"multi-{i}", ts=ts, pid=745)
    _legacy(s)
    _incident(s, "refs", [svc])
    try:
        refs = {r["evidence_refs"] for r in _rows(s, svc)}
        assert refs == {'["event:multi-1", "event:multi-2", "event:multi-3"]'}
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert {r["evidence_refs"] for r in _rows(s, svc)} == refs
        assert all(r["observation_count"] == 3 for r in _rows(s, svc))
    finally:
        s.close()


# ============================================================ 12-15 later observations, restarts

def test_r2_12_no_new_observation_history_stays_readable(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    _legacy(s)
    _incident(s, "quiet", [svc])
    before = _exact(s, svc)
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        assert _exact(s, svc) == before
        # Investigation traversal still reaches the historical relationships.
        neighbours = EvidenceGraph(s.conn).neighbors(svc)
        assert len(neighbours) == 2
        assert s.graph_key_format_deferred()["service"]["edges_retained"] == 2
    finally:
        s.close()


def test_r2_13_one_new_observation_extends_never_replaces_history(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    _legacy(s)
    _incident(s, "later", [svc])
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        _listener(s, 445, event_id="edge-new-3", ts=3000.0, pid=745)
        rows = _rows(s, svc)
        assert len(rows) == 2
        for row in rows:                                                # R1: refs [new-3], 3000/3000, 1
            assert row["evidence_refs"] == '["event:edge-old-1", "event:edge-old-2", "event:edge-new-3"]'
            assert (row["first_seen"], row["last_seen"], row["observation_count"]) == (1000.0, 3000.0, 3)
    finally:
        s.close()


def test_r2_14_repeated_startup_without_a_version_change(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    _legacy(s)
    _incident(s, "restart", [svc])
    before = _exact(s, svc)
    try:
        assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        for _ in range(3):
            assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS) == []
            assert _exact(s, svc) == before
            assert s.graph_key_format_deferred()["service"]["pending"] == 1
        assert s.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action_id='graph_key_format_rebuild'"
                              ).fetchone()[0] == 1
    finally:
        s.close()


def test_r2_15_later_format_version_bump(tmp_path):
    """Also the Codex P3: an entity retained from an unknown format (0) keeps that
    origin across a 2 -> 3 bump instead of being described as version 2."""
    s = _store(tmp_path)
    svc = _historical_service(s)
    plain = _listener(s, 8080)
    _legacy(s)
    _incident(s, "bump", [svc])
    before = _exact(s, svc)
    try:
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)                # unknown -> 2
        assert not _exists(s, plain)
        later = _listener(s, 9443)                                      # a current-format node
        records = s.reconcile_graph_key_formats({"service": 3})         # 2 -> 3
        assert _exact(s, svc) == before and not _exists(s, later)
        assert records[0]["old_format"] == 2 and records[0]["status"] == "deferred_protected"
        deferred = s.graph_key_format_deferred()["service"]
        assert deferred["origin_formats"] == {svc: 0}                   # R1: overwritten to 2
        assert (deferred["old_format"], deferred["new_format"]) == (2, 3)
        assert _dangling(s) == _CLEAN
    finally:
        s.close()


# ============================================================ 16-19 failure, cross-Store, contention

def test_r2_16_failure_after_the_edge_delete_rolls_everything_back(tmp_path, monkeypatch):
    s = _store(tmp_path)
    svc = _historical_service(s)
    plain = _listener(s, 8080)
    _legacy(s)
    _incident(s, "fail", [svc])
    other = Store(s.path)
    everything = s.conn.execute(_EXACT + " ORDER BY edge_id").fetchall()
    entities = s.conn.execute("SELECT * FROM graph_entities ORDER BY entity_id").fetchall()

    def failing(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(s, "_record_graph_format_deferred", failing)
    with pytest.raises(sqlite3.OperationalError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        assert not s.conn.in_transaction
        s.add_audit_log("unrelated", {}, "ok")                          # a later unrelated commit
        assert other.conn.execute(_EXACT + " ORDER BY edge_id").fetchall() == everything
        assert other.conn.execute("SELECT * FROM graph_entities ORDER BY entity_id").fetchall() == entities
        assert other.graph_key_formats() == {} and other.graph_key_format_deferred() == {}
        assert _exists(other, plain)
    finally:
        other.close()
        s.close()


def test_r2_17_reference_commits_first_on_another_store(tmp_path):
    a = _store(tmp_path)
    svc = _historical_service(a)
    _legacy(a)
    b = Store(a.path)
    before = _exact(a, svc)
    try:
        _incident(b, "first", [svc])                                    # B commits the reference
        a.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)                # A reconciles afterwards
        assert _exact(a, svc) == before and _exact(b, svc) == before
        assert _dangling(a) == _CLEAN
    finally:
        a.close()
        b.close()


def test_r2_18_reconciliation_commits_first_on_another_store(tmp_path):
    a = _store(tmp_path)
    svc = _historical_service(a)
    _legacy(a)
    b = Store(a.path)
    try:
        a.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)                # unreferenced: removed
        assert not _exists(b, svc) and _edge_count(b, svc) == 0
        with pytest.raises(IncidentLinkError):
            _incident(b, "late", [svc])                                 # refused, nothing linked
        assert b.reconcile_graph_key_formats(GRAPH_KEY_FORMATS) == []   # B re-reads the version
        assert _dangling(b) == _CLEAN
    finally:
        a.close()
        b.close()


def test_r2_19_busy_writer_bounds_the_wait_and_changes_nothing(tmp_path):
    s = _store(tmp_path)
    svc = _historical_service(s)
    _legacy(s)
    _incident(s, "busy", [svc])
    s.conn.execute("PRAGMA busy_timeout=250")
    everything = s.conn.execute(_EXACT + " ORDER BY edge_id").fetchall()
    history = _exact(s, svc)
    raw = sqlite3.connect(s.path, isolation_level=None)
    raw.execute("BEGIN IMMEDIATE")
    t0 = time.monotonic()
    try:
        with pytest.raises(sqlite3.OperationalError):
            s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        waited = time.monotonic() - t0
        raw.execute("ROLLBACK")
        assert 0.2 <= waited < 2 and not s.conn.in_transaction
        assert s.conn.execute(_EXACT + " ORDER BY edge_id").fetchall() == everything
        assert s.graph_key_formats() == {}
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)      # free again: completes
        assert records[0]["edges_retained"] == 2 and _exact(s, svc) == history and len(history) == 2
    finally:
        raw.close()
        s.close()


# ============================================================ 20

def test_r2_20_no_dangling_asset_or_endpoint_after_a_mixed_startup(tmp_path):
    """Several types, several incidents, protected and plain entities, then the agent's
    startup order (reconciliation, then a maintenance pass)."""
    s = _store(tmp_path)
    services = [_listener(s, p) for p in (22, 80, 443, 8080, 9090)]
    parent = _exec(s, 200, 1)
    child = _exec(s, 201, 200)
    _connect(s, 201, "192.0.2.60")
    _connect(s, 200, "192.0.2.61")
    ip_ref = s.entity_ids_for_key("192.0.2.60")[0]
    ip_plain = s.entity_ids_for_key("192.0.2.61")[0]
    _legacy(s)
    _incident(s, "a", services[:2] + [child])
    _incident(s, "b", [services[2], ip_ref])
    protected = services[:3] + [child, ip_ref]
    before = {e: _exact(s, e) for e in protected}
    try:
        s.reconcile_graph_key_formats({"ip": 2, "process": 2, "service": 2})
        s.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=0)
        assert {e: _exact(s, e) for e in protected} == before
        assert _dangling(s) == _CLEAN
        assert not any(_exists(s, e) for e in services[3:])
        assert not _exists(s, ip_plain)
        assert _exists(s, parent)                                       # endpoint of child's spawned edge
    finally:
        s.close()
