"""Task 082-A — incident creation/update atomicity (R-A1, R-A2, R-A3).

R-A1: a failed `open_or_update_incident` left its `incidents` / `incident_alerts` writes
in the shared connection's open implicit transaction; the next unrelated commit
published an incident without its evidence (or a failed severity/risk update).
R-A2: an incident-link refusal escaped the agent's alert consumer.
R-A3: agent-created incidents recorded `incident_alerts.alert_id = 0`.

Real `Store` instances on disposable WAL databases; concurrency via deterministic
statement hooks. Contract: SHIELD_TASK082_INCIDENT_RETENTION_ATOMICITY_CONTRACT.md
(IA-1 ... IA-8, tests A-T1 ... A-T13).
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from shield.agent.store import IncidentLinkError, Store, StoreLockTimeout
from shield.common.models import Alert, Event

_real_sleep = asyncio.sleep


def _db(tmp_path: Path) -> Path:
    return tmp_path / "shield.db"


def _events(s: Store, ids: list[str], ts: float | None = None) -> None:
    base = time.time() - 100 if ts is None else ts
    for i, event_id in enumerate(ids):
        s.insert_event(Event(base + i, "qa", "process_exec", {"i": i}, event_id=event_id))
    s.conn.commit()


def _alert(s: Store, rule: str = "R1", subject: str = "host", ts: float | None = None) -> Alert:
    stored = s.insert_alert(Alert(time.time() if ts is None else ts, rule, "warning", "t", "d", subject),
                            dedupe_window_s=0)
    s.conn.commit()
    assert stored.alert_id > 0
    return stored


def _visible_incidents(s: Store, correlation_id: str) -> list[tuple]:
    return s.conn.execute(
        "SELECT incident_id, severity, risk_score, alert_count FROM incidents WHERE correlation_id=?",
        (correlation_id,)).fetchall()


def _counts(s: Store) -> dict:
    return {t: s.conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("incidents", "incident_alerts", "incident_refs", "incident_correlation_reasons")}


def _contrib(alert: Alert) -> dict:
    return {"rule_id": alert.rule_id, "ts": alert.ts, "severity": alert.severity,
            "detail": alert.detail, "alert_id": alert.alert_id}


# ============================================================ A-T1 / A-T2 (R-A1)

def test_a_t1_failed_creation_is_never_published_by_an_unrelated_commit(tmp_path):
    db = _db(tmp_path)
    agent = Store(db, allow_migration=True)
    _events(agent, ["ev-0", "ev-1"])
    other = Store(db)
    contributing = _alert(agent)
    refs = agent.existing_event_ids(["ev-0", "ev-1"])           # agent-side filtering
    other.conn.execute("DELETE FROM events WHERE event_id='ev-1'")
    other.conn.commit()                                        # trimmed in between
    try:
        with pytest.raises(IncidentLinkError):
            agent.open_or_update_incident(correlation_id="c1", subject="host", title="t", severity="critical",
                                          contributing=[_contrib(contributing)], evidence_refs=refs)
        assert agent.conn.in_transaction is False               # IA-4: nothing left open
        assert _visible_incidents(agent, "c1") == []            # not even on the same connection
        agent.insert_event(Event(time.time(), "qa", "x", {}, event_id="unrelated"))   # unrelated commit
        assert _visible_incidents(other, "c1") == [] and _visible_incidents(agent, "c1") == []
        assert _counts(other) == {"incidents": 0, "incident_alerts": 0, "incident_refs": 0,
                                  "incident_correlation_reasons": 0}
    finally:
        agent.close()
        other.close()


def test_a_t2_failed_update_leaves_every_incident_field_unchanged(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    first = _alert(s, "R1")
    s.open_or_update_incident(correlation_id="c2", subject="h2", title="t", severity="warning", risk_score=10,
                              contributing=[_contrib(first)], evidence_refs=["ev-0"])
    before = s.conn.execute("SELECT severity, risk_score, confidence, alert_count, last_seen, mitre_techniques "
                            "FROM incidents WHERE correlation_id='c2'").fetchall()
    before_counts = _counts(s)
    second = _alert(s, "R2")
    try:
        with pytest.raises(IncidentLinkError):
            s.open_or_update_incident(correlation_id="c2", subject="h2", title="t", severity="critical",
                                      risk_score=99, mitre_techniques=["T1059"],
                                      contributing=[_contrib(second)], evidence_refs=["ev-missing"])
        s.add_audit_log("unrelated_action", {}, "ok")           # unrelated commit
        after = s.conn.execute("SELECT severity, risk_score, confidence, alert_count, last_seen, mitre_techniques "
                               "FROM incidents WHERE correlation_id='c2'").fetchall()
        assert after == before
        assert _counts(s) == before_counts
    finally:
        s.close()


# ============================================================ A-T3 / A-T4

def test_a_t3_correlation_reason_failure_rolls_back_the_whole_operation(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    try:
        with pytest.raises(ValueError, match="trường lạ"):
            s.open_or_update_incident(correlation_id="c3", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(a)], evidence_refs=["ev-0"],
                                      reason={"reason_kind": "threshold_count", "rule_id": "R1", "bogus": 1})
        assert s.conn.in_transaction is False
        s.add_audit_log("unrelated_action", {}, "ok")
        assert _counts(s) == {"incidents": 0, "incident_alerts": 0, "incident_refs": 0,
                              "incident_correlation_reasons": 0}
    finally:
        s.close()


def test_a_t4_missing_asset_reference_fails_without_persisting_anything(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    try:
        with pytest.raises(IncidentLinkError) as raised:
            s.open_or_update_incident(correlation_id="c4", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(a)], evidence_refs=["ev-0"],
                                      asset_refs=["ip:pruned-meanwhile"])
        assert raised.value.kind == "asset" and raised.value.ref == "ip:pruned-meanwhile"
        s.add_audit_log("unrelated_action", {}, "ok")
        assert _counts(s)["incidents"] == 0 and _counts(s)["incident_refs"] == 0
    finally:
        s.close()


# ============================================================ A-T5 / A-T6 caller-owned

def test_a_t5_failure_inside_a_caller_transaction_keeps_the_callers_work_only(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    other = Store(s.path)
    try:
        s.conn.execute("BEGIN")
        s.conn.execute("INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES('caller-row','1',0)")
        with pytest.raises(IncidentLinkError):
            s.open_or_update_incident(correlation_id="c5", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(a)], evidence_refs=["ev-missing"])
        assert s.conn.in_transaction is True                    # still the caller's transaction
        assert s.conn.execute("SELECT 1 FROM baseline WHERE key='caller-row'").fetchone() is not None
        assert _visible_incidents(s, "c5") == []                # SAVEPOINT rolled back
        assert other.conn.execute("SELECT 1 FROM baseline WHERE key='caller-row'").fetchone() is None
        s.conn.commit()                                         # the caller decides
        assert other.conn.execute("SELECT 1 FROM baseline WHERE key='caller-row'").fetchone() is not None
        assert _visible_incidents(other, "c5") == []
    finally:
        other.close()
        s.close()


def test_a_t6_success_inside_a_caller_transaction_is_not_committed_by_the_method(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    other = Store(s.path)
    try:
        s.conn.execute("BEGIN")
        s.open_or_update_incident(correlation_id="c6", subject="h", title="t", severity="warning",
                                  contributing=[_contrib(a)], evidence_refs=["ev-0"])
        assert s.conn.in_transaction is True
        assert _visible_incidents(other, "c6") == []            # invisible until the caller commits
        s.conn.commit()
        assert len(_visible_incidents(other, "c6")) == 1
        assert _counts(other)["incident_refs"] == 1 and _counts(other)["incident_alerts"] == 1
    finally:
        other.close()
        s.close()


# ============================================================ A-T7 audit-before-data

def test_a_t7_audit_write_after_a_failure_cannot_publish_the_failed_incident(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    other = Store(s.path)
    try:
        with pytest.raises(IncidentLinkError):
            s.open_or_update_incident(correlation_id="c7", subject="h", title="t", severity="critical",
                                      contributing=[_contrib(a)], evidence_refs=["ev-missing"])
        s.add_audit_log_within(1.0, "investigation_query", {"q": "x"}, "allowed")   # Sprint 5 path
        assert other.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action_id='investigation_query'"
                                  ).fetchone()[0] == 1
        assert _visible_incidents(other, "c7") == []
    finally:
        other.close()
        s.close()


# ============================================================ A-T8 two Stores, same incident

def test_a_t8_two_stores_creating_the_same_incident_produce_one_consistent_row(tmp_path, monkeypatch):
    """Store B pauses inside its own incident transaction (after its merge SELECT); Store A
    tries the same (correlation_id, subject). A must wait (bounded BUSY) instead of
    creating a second row; afterwards A merges into B's incident."""
    db = _db(tmp_path)
    a = Store(db, allow_migration=True)
    _events(a, ["ev-0", "ev-1"])
    b = Store(db)
    alert_a = _alert(a, "RA")
    alert_b = _alert(a, "RB")
    a.conn.execute("PRAGMA busy_timeout=250")
    real = b.conn.execute
    seen: dict = {}

    def hooked(sql, params=()):
        out = real(sql, params)
        if "fired" not in seen and sql.startswith("SELECT incident_id, alert_count"):
            seen["fired"] = True
            seen["in_tx"] = b.conn.in_transaction
            t0 = time.monotonic()
            try:
                a.open_or_update_incident(correlation_id="same", subject="h", title="t", severity="warning",
                                          contributing=[_contrib(alert_a)], evidence_refs=["ev-0"])
                seen["a"] = "created"
            except sqlite3.OperationalError as exc:
                seen["a"] = f"busy:{exc}"
            seen["a_wait"] = time.monotonic() - t0
        return out

    monkeypatch.setattr(b.conn, "execute", hooked)
    b.open_or_update_incident(correlation_id="same", subject="h", title="t", severity="warning",
                              contributing=[_contrib(alert_b)], evidence_refs=["ev-1"])
    monkeypatch.undo()
    a.open_or_update_incident(correlation_id="same", subject="h", title="t", severity="critical",
                              contributing=[_contrib(alert_a)], evidence_refs=["ev-0"])   # retry merges
    try:
        assert seen["in_tx"] is True                            # merge decision inside the reservation
        assert seen["a"].startswith("busy") and seen["a_wait"] < 2
        rows = a.conn.execute("SELECT incident_id, alert_count, severity FROM incidents "
                              "WHERE correlation_id='same'").fetchall()
        assert len(rows) == 1 and rows[0][1] == 2 and rows[0][2] == "critical"
        refs = sorted(r[0] for r in a.conn.execute("SELECT ref_id FROM incident_refs").fetchall())
        assert refs == ["ev-0", "ev-1"]
        assert not a.conn.in_transaction and not b.conn.in_transaction
    finally:
        a.close()
        b.close()


# ============================================================ A-T10 alert-id linkage (Store level)

def test_a_t10a_positive_alert_id_must_exist_and_zero_rows_is_a_refusal(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    good = _alert(s)
    try:
        with pytest.raises(IncidentLinkError) as raised:
            s.open_or_update_incident(correlation_id="c10", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(good), {"rule_id": "RX", "ts": 5.0, "alert_id": 987654}],
                                      evidence_refs=["ev-0"])
        assert raised.value.kind == "alert" and raised.value.ref == "987654"
        assert _counts(s)["incidents"] == 0 and _counts(s)["incident_alerts"] == 0
        with pytest.raises(IncidentLinkError):
            s.open_or_update_incident(correlation_id="c10", subject="h", title="t", severity="warning",
                                      contributing=[{"rule_id": "RX", "ts": 5.0, "alert_id": -3}])
    finally:
        s.close()


def test_a_t10b_strict_mode_refuses_unlinked_contributing_alerts(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    try:
        with pytest.raises(IncidentLinkError) as raised:
            s.open_or_update_incident(correlation_id="c10b", subject="h", title="t", severity="warning",
                                      contributing=[{"rule_id": "RX", "ts": 5.0}], require_alert_ids=True)
        assert raised.value.kind == "alert"
        assert _counts(s)["incidents"] == 0
    finally:
        s.close()


def test_a_t10c_cross_store_alert_deletion_and_linking(tmp_path, monkeypatch):
    """Link first: B's reservation blocks A's alert deletion (bounded BUSY).
    Delete first: B's link of the deleted alert is refused, nothing persisted."""
    db = _db(tmp_path)
    a = Store(db, allow_migration=True)
    b = Store(db)
    kept = _alert(a, "RK")
    gone = _alert(a, "RG")
    a.conn.execute("PRAGMA busy_timeout=250")
    real = b.conn.execute
    seen: dict = {}

    def hooked(sql, params=()):
        out = real(sql, params)
        if "fired" not in seen and sql.startswith("INSERT OR IGNORE INTO incident_alerts"):
            seen["fired"] = True
            try:
                a.conn.execute("DELETE FROM alerts WHERE id=?", (kept.alert_id,))
                a.conn.commit()
                seen["delete"] = "committed"
            except sqlite3.OperationalError:
                seen["delete"] = "busy"
                if a.conn.in_transaction:
                    a.conn.execute("ROLLBACK")
        return out

    monkeypatch.setattr(b.conn, "execute", hooked)
    b.open_or_update_incident(correlation_id="ck", subject="h", title="t", severity="warning",
                              contributing=[_contrib(kept)])
    monkeypatch.undo()
    a.conn.execute("DELETE FROM alerts WHERE id=?", (gone.alert_id,))
    a.conn.commit()
    try:
        assert seen["delete"] == "busy"
        assert a.conn.execute("SELECT 1 FROM alerts WHERE id=?", (kept.alert_id,)).fetchone() is not None
        with pytest.raises(IncidentLinkError):
            b.open_or_update_incident(correlation_id="cg", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(gone)])
        assert _visible_incidents(a, "cg") == []
        dangling = a.conn.execute("SELECT COUNT(*) FROM incident_alerts ia WHERE NOT EXISTS "
                                  "(SELECT 1 FROM alerts x WHERE x.id = ia.alert_id)").fetchone()[0]
        assert dangling == 0
    finally:
        a.close()
        b.close()


def test_a_t10d_existing_incident_update_keeps_valid_links(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0", "ev-1"])
    first = _alert(s, "R1")
    second = _alert(s, "R2")
    try:
        inc = s.open_or_update_incident(correlation_id="cu", subject="h", title="t", severity="warning",
                                        contributing=[_contrib(first)], evidence_refs=["ev-0"])["incident_id"]
        s.open_or_update_incident(correlation_id="cu", subject="h", title="t", severity="critical",
                                  contributing=[_contrib(second)], evidence_refs=["ev-1"])
        assert sorted(s.incident_alert_ids(inc)) == sorted([first.alert_id, second.alert_id])
        assert [r["ref_id"] for r in s.incident_refs(inc, "evidence")] == ["ev-0", "ev-1"]
    finally:
        s.close()


# ============================================================ A-T9 / A-T10 agent consumer

class _Ipc:
    def __init__(self):
        self.sent = []

    async def broadcast(self, kind, data):
        self.sent.append((kind, data))
        return 1


def _consumer_rules(monkeypatch, agent):
    from shield.security.correlation import CorrelationRule

    threshold = CorrelationRule(id="T082_CORR", required_rules=frozenset({"T082_R"}), window_s=3600,
                                severity="warning", title="T082 correlation", min_count=2)
    combination = CorrelationRule(id="T082_COMBO", required_rules=frozenset({"T082_A", "T082_B"}),
                                  window_s=3600, severity="warning", title="T082 combination")
    monkeypatch.setattr(agent.CorrelationRule, "load_all", staticmethod(lambda *a, **k: [threshold, combination]))


def _run_consumer(agent, s, ipc, alerts, until):
    from shield.agent.bus import Bus

    async def scenario():
        bus = Bus(max_queue_size=64)
        queue = bus.subscribe()
        task = asyncio.create_task(agent.run_alert_consumer(bus, s, ipc, None, queue=queue))
        for alert in alerts:
            await bus.publish(alert)
        for _ in range(400):
            await _real_sleep(0.005)
            if until():
                break
        alive = not task.done()
        exc = task.exception() if task.done() and not task.cancelled() else None
        task.cancel()
        # Await the cancellation (Codex 082-A review §4): an unawaited task can keep
        # the interpreter from exiting in some environments.
        await asyncio.gather(task, return_exceptions=True)
        return alive, exc

    return asyncio.run(scenario())


def test_a_t9_consumer_survives_an_expected_incident_link_refusal(tmp_path, monkeypatch, caplog):
    import logging

    from shield.agent import __main__ as agent

    _consumer_rules(monkeypatch, agent)
    s = Store(_db(tmp_path), allow_migration=True)
    real_filter = s.existing_event_ids
    calls = {"n": 0}

    def racing_filter(refs):
        # The filter succeeds, then the event is trimmed before linking (first incident only).
        calls["n"] += 1
        return ["trimmed-meanwhile"] if calls["n"] == 1 else real_filter(refs)

    monkeypatch.setattr(s, "existing_event_ids", racing_filter)
    ipc = _Ipc()
    now = time.time()
    alerts = [Alert(now, "T082_R", "warning", "a1", "d", "victim"),
              Alert(now + 1, "T082_R", "warning", "a2", "d", "victim"),
              Alert(now + 2, "T082_LATER", "warning", "later", "d", "other")]
    with caplog.at_level(logging.WARNING):
        alive, exc = _run_consumer(agent, s, ipc, alerts, until=lambda: s.conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE rule_id='T082_LATER'").fetchone()[0] == 1)
    try:
        assert alive and exc is None                            # consumer still running
        assert s.conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_id='T082_LATER'").fetchone()[0] == 1
        assert s.conn.execute("SELECT COUNT(*) FROM alerts WHERE rule_id='T082_R'").fetchone()[0] >= 1
        assert _counts(s)["incidents"] == 0                     # the refused incident does not exist
        assert not any(kind == "incidents_updated" for kind, _ in ipc.sent)
        assert any("incident_refused" in r.getMessage() for r in caplog.records)
        health = s.conn.execute("SELECT value, state FROM system_health WHERE metric='incident_linking'").fetchone()
        assert health is not None and health[0] >= 1 and health[1] == "degraded"
    finally:
        s.close()


def test_a_t9b_unexpected_failure_still_escalates(tmp_path, monkeypatch):
    """No broad `except Exception`: an unexpected error type still ends the consumer."""
    from shield.agent import __main__ as agent

    _consumer_rules(monkeypatch, agent)
    s = Store(_db(tmp_path), allow_migration=True)

    def broken(*a, **k):
        raise RuntimeError("unexpected programming error")

    monkeypatch.setattr(s, "open_or_update_incident", broken)
    now = time.time()
    alerts = [Alert(now, "T082_R", "warning", "a1", "d", "victim"),
              Alert(now + 1, "T082_R", "warning", "a2", "d", "victim")]
    holder: dict = {}
    alive, exc = _run_consumer(agent, s, _Ipc(), alerts, until=lambda: holder.get("x", False))
    s.close()
    assert alive is False and isinstance(exc, RuntimeError)


def test_a_t10_agent_correlation_links_the_persisted_alert_ids(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    _consumer_rules(monkeypatch, agent)
    s = Store(_db(tmp_path), allow_migration=True)
    now = time.time()
    # Two different rules -> two distinct persisted rows (no dedupe merge).
    alerts = [Alert(now, "T082_A", "warning", "a1", "d", "victim"),
              Alert(now + 1, "T082_B", "warning", "a2", "d", "victim")]
    alive, exc = _run_consumer(agent, s, _Ipc(), alerts, until=lambda: s.conn.execute(
        "SELECT COUNT(*) FROM incident_alerts").fetchone()[0] >= 2)
    try:
        assert alive and exc is None
        linked = sorted(r[0] for r in s.conn.execute("SELECT alert_id FROM incident_alerts").fetchall())
        persisted = sorted(r[0] for r in s.conn.execute(
            "SELECT id FROM alerts WHERE rule_id IN ('T082_A','T082_B')").fetchall())
        assert 0 not in linked
        assert linked == persisted and len(persisted) == 2      # each persisted row, by its own id
    finally:
        s.close()


def test_a_t10e_deduplicated_alert_links_the_existing_row_id(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent

    _consumer_rules(monkeypatch, agent)
    s = Store(_db(tmp_path), allow_migration=True)
    now = time.time()
    # Same rule/subject/detail inside the dedupe window: the second merges into the first row.
    alerts = [Alert(now, "T082_R", "warning", "same", "d", "victim"),
              Alert(now + 1, "T082_R", "warning", "same", "d", "victim")]
    alive, exc = _run_consumer(agent, s, _Ipc(), alerts, until=lambda: s.conn.execute(
        "SELECT COUNT(*) FROM incident_alerts").fetchone()[0] >= 1)
    try:
        rows = s.conn.execute("SELECT id FROM alerts WHERE rule_id='T082_R'").fetchall()
        linked = {r[0] for r in s.conn.execute("SELECT alert_id FROM incident_alerts").fetchall()}
        assert alive and len(rows) == 1                         # deduplicated into one row
        assert linked == {rows[0][0]}                           # the existing persisted id, never 0
    finally:
        s.close()


def test_a_t2_r_a2_old_consumer_failure_propagates_through_gather():
    """R-A2 mechanism (no production agent): a task raising inside `asyncio.gather` without
    `return_exceptions` ends the gather - which is how the agent's main loop exits."""
    async def failing():
        raise ValueError("tham chiếu evidence treo")

    async def forever():
        await _real_sleep(3600)

    async def main():
        tasks = [asyncio.create_task(failing()), asyncio.create_task(forever())]
        try:
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=5)
        except ValueError:
            return "gather_raised"
        finally:
            for t in tasks:
                t.cancel()
        return "gather_survived"

    assert asyncio.run(main()) == "gather_raised"


# ============================================================ A-T11 gray-zone promotion

def _gray_entry(s: Store) -> str:
    from shield.security.gray_zone import GrayZoneStore

    alert = s.insert_alert(Alert(time.time(), "GZ_RULE", "warning", "near miss", "d", "gz-host"), dedupe_window_s=0)
    s.conn.commit()
    return GrayZoneStore(s.conn).record(alert, "below_threshold", "near miss")["entry_id"]


def test_a_t11_gray_zone_promotion_is_atomic(tmp_path, monkeypatch):
    from shield.agent import __main__ as agent
    from shield.security import gray_zone

    s = Store(_db(tmp_path), allow_migration=True)
    entry_id = _gray_entry(s)
    sent: list = []

    class Ipc:
        async def send_to(self, client_id, kind, data):
            sent.append((kind, data))

        async def broadcast(self, kind, data):
            sent.append((kind, data))

    real_decide = gray_zone.GrayZoneStore.decide

    def failing_decide(self, *a, **k):
        real_decide(self, *a, **k)                              # writes inside the transaction ...
        raise ValueError("injected decide failure")             # ... then fails

    monkeypatch.setattr(gray_zone.GrayZoneStore, "decide", failing_decide)
    msg = {"cmd": "gray_zone_decide", "entry_id": entry_id, "decision": "promote", "note": "n"}
    asyncio.run(agent.gray_zone_decide_command(store=s, ipc=Ipc(), client_id=1, msg=msg, principal="uid=1000"))
    monkeypatch.undo()
    other = Store(s.path)
    try:
        assert any(kind == "command_error" for kind, _ in sent)
        assert _counts(other)["incidents"] == 0                 # no orphan incident
        state = other.conn.execute("SELECT state, incident_id FROM gray_zone WHERE entry_id=?",
                                   (entry_id,)).fetchone()
        assert state == ("open", "")
        assert not s.conn.in_transaction
        # Success path: both commit together.
        sent.clear()
        asyncio.run(agent.gray_zone_decide_command(store=s, ipc=Ipc(), client_id=1, msg=msg, principal="uid=1000"))
        state = other.conn.execute("SELECT state, incident_id FROM gray_zone WHERE entry_id=?",
                                   (entry_id,)).fetchone()
        assert state[0] == "promoted" and state[1]
        assert other.conn.execute("SELECT COUNT(*) FROM incidents WHERE incident_id=?", (state[1],)).fetchone()[0] == 1
    finally:
        other.close()
        s.close()


def test_a_t11b_concurrent_second_decision_is_refused_without_an_incident(tmp_path):
    from shield.agent import __main__ as agent

    s = Store(_db(tmp_path), allow_migration=True)
    entry_id = _gray_entry(s)
    sent: list = []

    class Ipc:
        async def send_to(self, client_id, kind, data):
            sent.append((kind, data))

        async def broadcast(self, kind, data):
            sent.append((kind, data))

    other = Store(s.path)
    other.conn.execute("UPDATE gray_zone SET state='dismissed' WHERE entry_id=?", (entry_id,))
    other.conn.commit()
    msg = {"cmd": "gray_zone_decide", "entry_id": entry_id, "decision": "promote", "note": ""}
    asyncio.run(agent.gray_zone_decide_command(store=s, ipc=Ipc(), client_id=1, msg=msg, principal="uid=1000"))
    try:
        assert any(kind == "command_error" for kind, _ in sent)
        assert _counts(other)["incidents"] == 0
    finally:
        other.close()
        s.close()


# ============================================================ A-T12 bounded contention

def test_a_t12_contention_is_bounded_busy_with_no_partial_state(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    s.conn.execute("PRAGMA busy_timeout=250")
    raw = sqlite3.connect(s.path, isolation_level=None)
    raw.execute("BEGIN IMMEDIATE")
    t0 = time.monotonic()
    try:
        with pytest.raises(sqlite3.OperationalError):
            s.open_or_update_incident(correlation_id="c12", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(a)], evidence_refs=["ev-0"])
        waited = time.monotonic() - t0
        assert waited < 2 and not s.conn.in_transaction
    finally:
        raw.execute("ROLLBACK")
        raw.close()
    try:
        assert _counts(s)["incidents"] == 0
        s.open_or_update_incident(correlation_id="c12", subject="h", title="t", severity="warning",
                                  contributing=[_contrib(a)], evidence_refs=["ev-0"])     # retry validates again
        assert _counts(s)["incidents"] == 1
    finally:
        s.close()


def test_a_t12b_stale_read_snapshot_cannot_become_partial_success(tmp_path):
    """Caller holds a deferred read transaction; another connection then commits. The
    incident write must fail with SQLITE_BUSY(_SNAPSHOT), not act on the stale snapshot."""
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    other = Store(s.path)
    try:
        s.conn.execute("BEGIN")
        s.conn.execute("SELECT COUNT(*) FROM events").fetchone()          # snapshot established
        other.conn.execute("DELETE FROM events WHERE event_id='ev-0'")
        other.conn.commit()
        with pytest.raises(sqlite3.OperationalError):
            s.open_or_update_incident(correlation_id="c12b", subject="h", title="t", severity="warning",
                                      contributing=[_contrib(a)], evidence_refs=["ev-0"])
        assert s.conn.in_transaction is True                    # caller's read transaction kept
        s.conn.execute("ROLLBACK")
        assert _counts(other)["incidents"] == 0 and _counts(other)["incident_refs"] == 0
    finally:
        other.close()
        s.close()


# ============================================================ A-T13 lock-hold measurement

def test_a_t13_incident_transaction_lock_hold_with_50_references(tmp_path, record_property):
    s = Store(_db(tmp_path), allow_migration=True)
    ids = [f"ev-{i}" for i in range(50)]
    _events(s, ids)
    contributing = [_contrib(_alert(s, f"R{i}")) for i in range(5)]
    holds = []
    try:
        for n in range(40):
            t0 = time.perf_counter()
            s.open_or_update_incident(correlation_id=f"lh{n}", subject="h", title="t", severity="warning",
                                      contributing=contributing, evidence_refs=ids)
            holds.append(time.perf_counter() - t0)
        holds.sort()
        p99 = holds[int(len(holds) * 0.99) - 1]
        record_property("incident_tx_p50_ms", round(holds[len(holds) // 2] * 1000, 3))
        record_property("incident_tx_p99_ms", round(p99 * 1000, 3))
        record_property("incident_tx_max_ms", round(holds[-1] * 1000, 3))
        assert p99 < 0.050
    finally:
        s.close()


def test_a_t13b_audit_before_data_writer_is_not_starved_by_incident_transactions(tmp_path):
    s = Store(_db(tmp_path), allow_migration=True)
    ids = [f"ev-{i}" for i in range(50)]
    _events(s, ids)
    contributing = [_contrib(_alert(s, "RX"))]
    stop = threading.Event()
    errors: list = []

    def churn():
        n = 0
        while not stop.is_set():
            s.open_or_update_incident(correlation_id=f"ch{n}", subject="h", title="t", severity="warning",
                                      contributing=contributing, evidence_refs=ids)
            n += 1

    worker = threading.Thread(target=churn, daemon=True)
    worker.start()
    try:
        for _ in range(50):
            try:
                s.add_audit_log_within(0.5, "investigation_query", {}, "allowed")
            except (StoreLockTimeout, sqlite3.Error) as exc:
                errors.append(repr(exc))
    finally:
        stop.set()
        worker.join(10)
    try:
        assert errors == []
        assert s.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action_id='investigation_query'"
                              ).fetchone()[0] == 50
    finally:
        s.close()


def test_a_reason_json_is_unchanged_for_successful_incidents(tmp_path):
    """Non-regression: the reason row of a successful incident is written as before."""
    s = Store(_db(tmp_path), allow_migration=True)
    _events(s, ["ev-0"])
    a = _alert(s)
    try:
        inc = s.open_or_update_incident(
            correlation_id="cr", subject="h", title="t", severity="warning", contributing=[_contrib(a)],
            evidence_refs=["ev-0"], reason={"reason_kind": "threshold_count", "rule_id": "R1",
                                            "required_rules": ["R1"], "observed_rules": ["R1"]})["incident_id"]
        reasons = s.incident_correlation_reasons(inc)
        assert reasons[0]["required_rules"] == ["R1"] and json.dumps(reasons[0])
    finally:
        s.close()
