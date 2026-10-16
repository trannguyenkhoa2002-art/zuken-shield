"""Task 082-A — evidence-safe day retention (R-B1, R-B2, R-B3).

Day retention deleted, while the incident was still open: the referenced evidence event
(31 d), the contributing alert (91 d, via `incident_alerts.alert_id`) and the graph
entity referenced as the incident asset. Every reference then dangled.

Rules under test (contract §2): referenced rows are excluded from automatic deletion in
the SAME single DELETE statement (no Python read-then-delete window); unknown linkage
fails closed; ordinary expired rows are still deleted; counts are truthful.
Real `Store` instances on disposable WAL databases. Tests B-T1 ... B-T13.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from shield.agent.store import IncidentLinkError, Store
from shield.common.models import Alert, Event

DAY = 86400


def _store(tmp_path: Path) -> Store:
    return Store(tmp_path / "shield.db", allow_migration=True)


def _event(s: Store, event_id: str, age_days: float, *, graph: bool = False, ip: str = "") -> Event:
    data = {"i": event_id}
    kind, source = "process_exec", "qa"
    if graph:
        kind, source = "socket_connect", "kernel"
        data = {"pid": abs(hash(event_id)) % 30000 + 100, "start_ticks": "1", "comm": "x",
                "remote_ip": ip or "192.0.2.10", "remote_port": 443}
    ev = Event(time.time() - age_days * DAY, source, kind, data, event_id=event_id)
    s.insert_event(ev)
    if graph:
        s.graph_ingest_event(ev)
    s.conn.commit()
    return ev


def _alert(s: Store, rule: str, age_days: float, subject: str = "host") -> Alert:
    stored = s.insert_alert(Alert(time.time() - age_days * DAY, rule, "warning", "t", "d", subject),
                            dedupe_window_s=0)
    s.conn.commit()
    return stored


def _incident(s: Store, name: str, *, events=(), alerts=(), assets=()) -> str:
    contributing = [{"rule_id": a.rule_id, "ts": a.ts, "severity": a.severity, "alert_id": a.alert_id}
                    for a in alerts]
    return s.open_or_update_incident(correlation_id=name, subject=f"h-{name}", title=name, severity="warning",
                                     contributing=contributing, evidence_refs=list(events),
                                     asset_refs=list(assets))["incident_id"]


def _maintain(s: Store, cap: int = 0) -> dict:
    result = s.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=cap)
    for _ in range(10):
        if not result.get("more_work"):
            break
        result = s.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=cap)
    return result


def _dangling(s: Store) -> dict:
    q = s.conn.execute
    return {
        "evidence": [r[0] for r in q("SELECT ref_id FROM incident_refs r WHERE ref_kind='evidence' AND NOT EXISTS "
                                     "(SELECT 1 FROM events e WHERE e.event_id=r.ref_id AND e.event_id!='')")],
        "asset": [r[0] for r in q("SELECT ref_id FROM incident_refs r WHERE ref_kind='asset' AND NOT EXISTS "
                                  "(SELECT 1 FROM graph_entities g WHERE g.entity_id=r.ref_id)")],
        "alert": [r[0] for r in q("SELECT alert_id FROM incident_alerts ia WHERE alert_id > 0 AND NOT EXISTS "
                                  "(SELECT 1 FROM alerts a WHERE a.id=ia.alert_id)")],
    }


NO_DANGLING = {"evidence": [], "asset": [], "alert": []}


def _exists(s: Store, table: str, column: str, value) -> bool:
    return s.conn.execute(f"SELECT 1 FROM {table} WHERE {column}=?", (value,)).fetchone() is not None


# ============================================================ B-T1 (R-B1, R-B2, R-B3)

def test_b_t1_referenced_expired_event_alert_and_asset_survive_retention(tmp_path):
    s = _store(tmp_path)
    _event(s, "ev-old-linked", 31, graph=True)
    old_alert = _alert(s, "R_OLD", 91)
    assets = s.entity_ids_for_key("192.0.2.10")
    assert assets
    inc = _incident(s, "b1", events=["ev-old-linked"], alerts=[old_alert], assets=assets[:1])
    try:
        result = _maintain(s)
        assert _exists(s, "events", "event_id", "ev-old-linked")
        assert _exists(s, "alerts", "id", old_alert.alert_id)
        assert _exists(s, "graph_entities", "entity_id", assets[0])
        assert _dangling(s) == NO_DANGLING
        assert s.incident(inc)["state"] == "open"
        assert result["events_retention_protected"] == 1 and result["alerts_retention_protected"] == 1
        assert result["retention_status"] == "protected_backlog"
    finally:
        s.close()


def test_b_t1b_closed_incident_evidence_stays_protected(tmp_path):
    """DEC-1: protection lasts while the reference exists, including closed incidents."""
    s = _store(tmp_path)
    _event(s, "ev-closed", 45)
    a = _alert(s, "R_C", 120)
    inc = _incident(s, "b1b", events=["ev-closed"], alerts=[a])
    s.set_incident_state(inc, "resolved")                     # a closed state
    try:
        _maintain(s)
        assert _exists(s, "events", "event_id", "ev-closed") and _exists(s, "alerts", "id", a.alert_id)
        assert _dangling(s) == NO_DANGLING
    finally:
        s.close()


# ============================================================ B-T2 / B-T3

def test_b_t2_ordinary_expired_rows_are_still_deleted_with_exact_counts(tmp_path):
    s = _store(tmp_path)
    for i in range(7):
        _event(s, f"old-{i}", 31)
    for i in range(3):
        _event(s, f"new-{i}", 1)
    old = [_alert(s, f"OLD{i}", 91) for i in range(4)]
    new = _alert(s, "NEW", 1)
    try:
        result = _maintain(s)
        assert result["events_deleted"] == 7 and result["alerts_deleted"] == 4
        assert result["events_retention_protected"] == 0 and result["alerts_retention_protected"] == 0
        assert result["retention_status"] == "ok"
        assert s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3
        assert [r[0] for r in s.conn.execute("SELECT id FROM alerts")] == [new.alert_id]
        assert not any(_exists(s, "alerts", "id", a.alert_id) for a in old)
    finally:
        s.close()


def test_b_t3_mixed_population_with_one_percent_referenced(tmp_path):
    s = _store(tmp_path)
    base = time.time() - 40 * DAY
    for i in range(5000):
        s.insert_event(Event(base + i, "qa", "x", {"i": i}, event_id=f"m-{i}"))
    for i in range(500):
        s.insert_event(Event(time.time() - 1000 + i, "qa", "x", {"i": i}, event_id=f"fresh-{i}"))
    s.conn.commit()
    protected = [f"m-{i}" for i in range(0, 5000, 100)]          # 50 = 1 %
    _incident(s, "b3", events=protected)
    try:
        result = _maintain(s)
        assert s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 500 + 50
        assert all(_exists(s, "events", "event_id", ref) for ref in protected)
        assert result["events_retention_protected"] == 50
        assert result["more_work"] is False                     # protected rows do not loop
        assert _dangling(s) == NO_DANGLING
    finally:
        s.close()


# ============================================================ B-T4 / B-T5 fail closed

def test_b_t4_unknown_reference_kind_suspends_retention_and_the_size_cap(tmp_path):
    s = _store(tmp_path)
    _event(s, "old-unknown-target", 31)
    _event(s, "old-plain", 31)
    old_alert = _alert(s, "OLD", 91)
    inc = _incident(s, "b4")
    raw = sqlite3.connect(s.path)
    raw.execute("INSERT INTO incident_refs(incident_id,ref_kind,ref_id,ts) VALUES (?,?,?,?)",
                (inc, "future_kind", "old-unknown-target", time.time()))
    raw.commit()
    raw.close()
    try:
        result = _maintain(s, cap=64 * 1024)
        assert result["retention_status"] == "protection_unverifiable"
        assert "unknown_ref_kinds" in result["retention_unverifiable"]
        assert result["events_deleted"] == 0 and result["alerts_deleted"] == 0
        assert result["events_trimmed_for_size"] == 0
        assert result["size_cap_stall_detail"]["reason"] == "protection_unverifiable"
        assert _exists(s, "events", "event_id", "old-plain") and _exists(s, "alerts", "id", old_alert.alert_id)
    finally:
        s.close()


def test_b_t5_zero_alert_id_link_suspends_alert_retention_only(tmp_path):
    s = _store(tmp_path)
    _event(s, "old-ev", 31)
    old_alert = _alert(s, "OLD", 91)
    # A legacy/unlinked contributing row (alert_id 0): which alert it means is unknowable.
    s.open_or_update_incident(correlation_id="b5", subject="h", title="t", severity="warning",
                              contributing=[{"rule_id": "OLD", "ts": old_alert.ts}])
    try:
        result = _maintain(s)
        assert result["retention_status"] == "protection_unverifiable"
        assert "zero_alert_ids" in result["retention_unverifiable"]
        assert result["alerts_deleted"] == 0 and _exists(s, "alerts", "id", old_alert.alert_id)
        assert result["events_deleted"] == 1                    # events are still governed normally
    finally:
        s.close()


# ============================================================ B-T6 ... B-T9 cross-Store

def _pair(tmp_path: Path) -> tuple[Store, Store]:
    a = Store(tmp_path / "shield.db", allow_migration=True)
    b = Store(a.path)
    a.conn.execute("PRAGMA busy_timeout=250")
    return a, b


def test_b_t6_retention_commits_first_then_the_link_is_refused(tmp_path):
    a, b = _pair(tmp_path)
    _event(a, "ev-exp", 31)
    try:
        _maintain(a)
        assert not _exists(a, "events", "event_id", "ev-exp")
        with pytest.raises(IncidentLinkError):
            _incident(b, "b6", events=["ev-exp"])
        assert _dangling(a) == NO_DANGLING and a.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0
    finally:
        a.close()
        b.close()


def test_b_t7_link_commits_first_then_retention_keeps_the_event(tmp_path):
    a, b = _pair(tmp_path)
    _event(a, "ev-exp", 31)
    try:
        _incident(b, "b7", events=["ev-exp"])
        _maintain(a)
        assert _exists(a, "events", "event_id", "ev-exp") and _dangling(a) == NO_DANGLING
    finally:
        a.close()
        b.close()


def test_b_t8_retention_inside_the_link_reservation_is_bounded_busy(tmp_path, monkeypatch):
    a, b = _pair(tmp_path)
    _event(a, "ev-exp", 31)
    real = b.conn.execute
    seen: dict = {}

    def hooked(sql, params=()):
        out = real(sql, params)
        if "fired" not in seen and sql.startswith("INSERT OR IGNORE INTO incident_refs"):
            seen["fired"] = True
            t0 = time.monotonic()
            try:
                a.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=0)
                seen["retention"] = "ran"
            except sqlite3.OperationalError:
                seen["retention"] = "busy"
            seen["wait"] = time.monotonic() - t0
        return out

    monkeypatch.setattr(b.conn, "execute", hooked)
    _incident(b, "b8", events=["ev-exp"])
    monkeypatch.undo()
    try:
        assert seen["retention"] == "busy" and seen["wait"] < 2
        _maintain(a)
        assert _exists(a, "events", "event_id", "ev-exp") and _dangling(a) == NO_DANGLING
    finally:
        a.close()
        b.close()


def test_b_t9_alert_link_and_alert_retention_in_both_orders(tmp_path, monkeypatch):
    a, b = _pair(tmp_path)
    first = _alert(a, "EXP1", 91)
    second = _alert(a, "EXP2", 91)
    third = _alert(a, "EXP3", 91)
    try:
        _incident(b, "b9-link-first", alerts=[first])            # link first
        real = b.conn.execute
        seen: dict = {}

        def hooked(sql, params=()):
            out = real(sql, params)
            if "fired" not in seen and sql.startswith("INSERT OR IGNORE INTO incident_alerts"):
                seen["fired"] = True
                try:
                    a.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=0)
                    seen["retention"] = "ran"
                except sqlite3.OperationalError:
                    seen["retention"] = "busy"
            return out

        monkeypatch.setattr(b.conn, "execute", hooked)
        _incident(b, "b9-inside", alerts=[second])                # retention inside the reservation
        monkeypatch.undo()
        result = _maintain(a)                                     # retention first for `third`
        with pytest.raises(IncidentLinkError):
            _incident(b, "b9-after", alerts=[third])
        assert seen["retention"] == "busy"
        assert _exists(a, "alerts", "id", first.alert_id) and _exists(a, "alerts", "id", second.alert_id)
        assert not _exists(a, "alerts", "id", third.alert_id)
        assert result["alerts_retention_protected"] == 2
        assert _dangling(a) == NO_DANGLING
    finally:
        a.close()
        b.close()


# ============================================================ B-T10 graph

def test_b_t10_asset_entity_survives_orphan_prune_while_edges_go(tmp_path):
    s = _store(tmp_path)
    _event(s, "ev-asset", 31, graph=True, ip="192.0.2.77")
    _event(s, "ev-plain", 31, graph=True, ip="192.0.2.88")
    asset = s.entity_ids_for_key("192.0.2.77")[0]
    plain = s.entity_ids_for_key("192.0.2.88")[0]
    _incident(s, "b10", assets=[asset])
    edges_before = s.conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
    try:
        _maintain(s)
        assert _exists(s, "graph_entities", "entity_id", asset)             # referenced node kept
        assert not _exists(s, "graph_entities", "entity_id", plain)         # ordinary orphan removed
        assert s.conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0] < edges_before
        assert _dangling(s) == NO_DANGLING
    finally:
        s.close()


def test_b_t10b_full_prune_variant_also_keeps_asset_entities(tmp_path):
    from shield.evidence.graph import EvidenceGraph

    s = _store(tmp_path)
    _event(s, "ev-asset", 31, graph=True, ip="192.0.2.77")
    asset = s.entity_ids_for_key("192.0.2.77")[0]
    _incident(s, "b10b", assets=[asset])
    s.conn.execute("DELETE FROM events WHERE event_id='ev-asset'")
    s.conn.commit()
    try:
        with s.conn:
            EvidenceGraph(s.conn).prune()                       # max_edges=0: the full-scan variant
        assert _exists(s, "graph_entities", "entity_id", asset)
    finally:
        s.close()


# ============================================================ B-T11 repeated maintenance

def test_b_t11_repeated_maintenance_with_concurrent_incidents_never_dangles(tmp_path):
    a, b = _pair(tmp_path)
    try:
        for rnd in range(20):
            _event(a, f"r{rnd}-old", 31 + rnd)
            _event(a, f"r{rnd}-old2", 31 + rnd)
            al = _alert(a, f"RA{rnd}", 91 + rnd)
            if rnd % 2 == 0:
                _incident(b, f"inc{rnd}", events=[f"r{rnd}-old"], alerts=[al])
                _maintain(a)
            else:
                _maintain(a)
                with pytest.raises(IncidentLinkError):
                    _incident(b, f"inc{rnd}", events=[f"r{rnd}-old"], alerts=[al])
            assert _dangling(a) == NO_DANGLING, rnd
        assert a.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 10
    finally:
        a.close()
        b.close()


# ============================================================ B-T12 size cap preserved

def test_b_t12_size_cap_and_graph_convergence_unchanged(tmp_path):
    s = _store(tmp_path)
    base = time.time() - 3600
    for i in range(3000):
        s.insert_event(Event(base + i, "qa", "x", {"pad": "p" * 600}, event_id=f"c-{i}"))
    s.conn.commit()
    _incident(s, "b12", events=["c-0"])
    cap = int(s.database_page_bytes() * 0.5)
    try:
        result = _maintain(s, cap)
        assert result["events_trimmed_for_size"] > 0 and _exists(s, "events", "event_id", "c-0")
        assert s.database_page_bytes() <= cap or result["size_cap_stalled"]
        assert _dangling(s) == NO_DANGLING
    finally:
        s.close()


# ============================================================ B-T13 truthful counts

def test_b_t13_reported_counts_match_the_database(tmp_path):
    s = _store(tmp_path)
    for i in range(6):
        _event(s, f"o-{i}", 35)
    alerts = [_alert(s, f"A{i}", 100) for i in range(5)]
    _incident(s, "b13", events=["o-0", "o-1"], alerts=alerts[:3])
    ev_before = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    al_before = s.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    try:
        result = _maintain(s)
        ev_after = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        al_after = s.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        assert result["events_deleted"] == ev_before - ev_after == 4
        assert result["alerts_deleted"] == al_before - al_after == 2
        assert result["events_retention_protected"] == 2 and result["alerts_retention_protected"] == 3
    finally:
        s.close()


# ============================================================ lock-hold bound

def test_b_t14_retention_lock_hold_per_chunk_is_bounded(tmp_path, record_property):
    """30,000 expired events (1 % referenced) + 3,000 expired alerts: retention deletes in
    short chunks, releasing the connection lock between them (Task 081 bound ~0.05 s)."""
    s = _store(tmp_path)
    old = time.time() - 40 * DAY
    with s.conn:
        for i in range(30000):
            s._insert_event_row(Event(old + i, "qa", "x", {"i": i, "pad": "p" * 200}, event_id=f"h-{i}"))
    alerts = [_alert(s, f"H{i}", 100, subject=f"s{i}") for i in range(3000)]
    _incident(s, "b14", events=[f"h-{i}" for i in range(0, 30000, 100)], alerts=alerts[:30])
    s.conn.drain_lock_stats()
    try:
        result = s.maintain(event_days=30, alert_days=90, snapshot_days=30, database_max_bytes=0)
        hold = s.conn.drain_lock_stats()["max_hold_s"]
        record_property("retention_max_lock_hold_s", round(hold, 4))
        assert result["events_deleted"] == 29700 and result["alerts_deleted"] == 2970
        assert hold < 0.05
        assert _dangling(s) == NO_DANGLING
    finally:
        s.close()
