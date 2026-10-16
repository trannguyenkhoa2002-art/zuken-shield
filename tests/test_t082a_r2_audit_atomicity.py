"""Task 082-A-R2 — graph reconciliation never commits without its audit record.

Codex (R1 closure review §6, P2): the graph drop, format version and deferred record
committed inside `atomic_write`, and `add_audit_log()` ran AFTER the commit. An audit
failure left a recorded version, the next start skipped reconciliation, and the required
`graph_key_format_rebuild` audit record never existed.

The audit row and its forensic-ledger entry are now written inside the same transaction
(`Store._insert_audit_log`, which never commits). Every failure is injected
deterministically; every check reads graph, version, deferred and audit/ledger state,
also from a second Store and after a later unrelated commit. Tests 1 ... 12 of the
coordinator's list (task §8) are named `test_r2a_NN_*`.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

import pytest

from shield.agent.store import Store
from shield.common.models import Event
from shield.evidence.resolver import GRAPH_KEY_FORMATS

_TRIGGER = ("CREATE TEMP TRIGGER inject_audit_failure BEFORE INSERT ON {table} "
            "BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END")


def _store(tmp_path: Path) -> Store:
    return Store(tmp_path / "shield.db", allow_migration=True)


def _listener(s: Store, port: int, ts: float = 0.0, event_id: str = "") -> str:
    ev = Event(ts or time.time() - 60, "endpoint", "listener_observed", {
        "protocol": "tcp4", "ip": "0.0.0.0", "port": port, "inode": str(port),
        "owners": [{"pid": 700 + port % 100, "start_ticks": "9"}], "resolution": "resolved"},
        event_id=event_id)
    s.insert_event(ev)
    s.graph_ingest_event(ev)
    s.conn.commit()
    return s.conn.execute("SELECT entity_id FROM graph_entities WHERE entity_type='service' "
                          "AND canonical_key LIKE ?", (f"%:{port}",)).fetchone()[0]


def _legacy(s: Store) -> None:
    s.conn.execute("DELETE FROM baseline WHERE key LIKE 'graph_key_format%'")
    s.conn.commit()


def _incident(s: Store, name: str, assets: list[str]) -> str:
    return s.open_or_update_incident(correlation_id=name, subject=f"h-{name}", title=name,
                                     severity="warning", asset_refs=assets)["incident_id"]


def _snapshot(s: Store) -> dict:
    """Everything a reconciliation could change, read through `s`'s connection."""
    q = s.conn.execute
    return {
        "entities": q("SELECT * FROM graph_entities ORDER BY entity_id").fetchall(),
        "edges": q("SELECT * FROM graph_edges ORDER BY edge_id").fetchall(),
        "format": q("SELECT key, value FROM baseline WHERE key LIKE 'graph_key_format%' ORDER BY key").fetchall(),
        "rebuild_audit": q("SELECT COUNT(*) FROM audit_log WHERE action_id='graph_key_format_rebuild'").fetchone()[0],
        "rebuild_ledger": q("SELECT COUNT(*) FROM forensic_ledger WHERE category='audit' "
                            "AND payload LIKE '%graph_key_format_rebuild%'").fetchone()[0],
    }


def _protected_fixture(tmp_path: Path) -> tuple[Store, str, str]:
    s = _store(tmp_path)
    svc = _listener(s, 445)
    plain = _listener(s, 8080)
    _legacy(s)
    _incident(s, "audit", [svc])
    return s, svc, plain


def _fail_audit_sql(s: Store, monkeypatch, exc: Exception) -> None:
    real = s.conn.execute

    def hooked(sql, params=()):
        if sql.startswith("INSERT INTO audit_log"):
            raise exc
        return real(sql, params)

    monkeypatch.setattr(s.conn, "execute", hooked)


def _assert_nothing_published(s: Store, before: dict) -> None:
    other = Store(s.path)
    try:
        assert not s.conn.in_transaction
        assert _snapshot(s) == before
        assert _snapshot(other) == before
        assert other.graph_key_formats() == {} and other.graph_key_format_deferred() == {}
    finally:
        other.close()


# ============================================================ 1-3 injected audit failures

def test_r2a_01_audit_write_fails_before_the_transaction_commits(tmp_path, monkeypatch):
    s, _svc, _plain = _protected_fixture(tmp_path)
    before = _snapshot(s)

    def failing(*a, **k):
        raise RuntimeError("audit sink unavailable")

    monkeypatch.setattr(s, "_insert_audit_log", failing)
    with pytest.raises(RuntimeError, match="audit sink unavailable"):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        _assert_nothing_published(s, before)
    finally:
        s.close()


def test_r2a_02_audit_sql_raises_operational_error(tmp_path, monkeypatch):
    s, _svc, _plain = _protected_fixture(tmp_path)
    before = _snapshot(s)
    _fail_audit_sql(s, monkeypatch, sqlite3.OperationalError("database or disk is full"))
    with pytest.raises(sqlite3.OperationalError, match="disk is full"):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        _assert_nothing_published(s, before)
    finally:
        s.close()


@pytest.mark.parametrize("table", ["audit_log", "forensic_ledger"])
def test_r2a_03_audit_row_violates_an_injected_constraint(tmp_path, table):
    s, _svc, _plain = _protected_fixture(tmp_path)
    before = _snapshot(s)
    s.conn.execute(_TRIGGER.format(table=table))
    with pytest.raises(sqlite3.IntegrityError, match="injected audit failure"):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    s.conn.execute("DROP TRIGGER inject_audit_failure")
    try:
        _assert_nothing_published(s, before)
    finally:
        s.close()


# ============================================================ 4-5 later unrelated commits

def test_r2a_04_a_later_unrelated_event_insert_publishes_nothing(tmp_path):
    s, _svc, _plain = _protected_fixture(tmp_path)
    s.conn.execute(_TRIGGER.format(table="audit_log"))
    before = _snapshot(s)
    with pytest.raises(sqlite3.IntegrityError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    s.conn.execute("DROP TRIGGER inject_audit_failure")
    try:
        events = s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        s.insert_event(Event(time.time(), "endpoint", "unrelated_kind", {"x": 1}))   # commits
        assert s.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == events + 1
        _assert_nothing_published(s, before)
    finally:
        s.close()


def test_r2a_05_a_later_unrelated_audit_publishes_only_itself(tmp_path, monkeypatch):
    s, _svc, _plain = _protected_fixture(tmp_path)
    before = _snapshot(s)
    _fail_audit_sql(s, monkeypatch, sqlite3.OperationalError("injected"))
    with pytest.raises(sqlite3.OperationalError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        s.add_audit_log("unrelated", {"n": 1}, "ok")                    # commits
        assert [r["action_id"] for r in s.recent_audit_logs(limit=50)].count("unrelated") == 1
        _assert_nothing_published(s, before)
        assert s.verify_forensic_ledger()[0]
    finally:
        s.close()


# ============================================================ 6-9 retry and both rebuild kinds

def test_r2a_06_the_next_startup_retries_after_an_audit_failure(tmp_path):
    s, svc, plain = _protected_fixture(tmp_path)
    s.conn.execute(_TRIGGER.format(table="audit_log"))
    with pytest.raises(sqlite3.IntegrityError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    s.conn.execute("DROP TRIGGER inject_audit_failure")
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)      # R1: [] (skipped forever)
        assert len(records) == 1 and records[0]["status"] == "deferred_protected"
        assert s.graph_key_formats() == {"service": GRAPH_KEY_FORMATS["service"]}
        assert s.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (plain,)).fetchone() is None
        assert s.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (svc,)).fetchone()
    finally:
        s.close()


def test_r2a_07_a_successful_retry_writes_exactly_the_required_audit_history(tmp_path, monkeypatch):
    s, _svc, _plain = _protected_fixture(tmp_path)
    _fail_audit_sql(s, monkeypatch, sqlite3.OperationalError("injected"))
    with pytest.raises(sqlite3.OperationalError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
        for _ in range(2):
            assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS) == []
        snap = _snapshot(s)
        assert snap["rebuild_audit"] == 1 and snap["rebuild_ledger"] == 1
        audit = [r for r in s.recent_audit_logs(limit=50) if r["action_id"] == "graph_key_format_rebuild"][0]
        assert audit["params"] == records[0]                            # the audited record IS the result
        assert s.verify_forensic_ledger()[0]
    finally:
        s.close()


def test_r2a_08_an_unprotected_rebuild_cannot_commit_without_its_audit(tmp_path):
    s = _store(tmp_path)
    plain = [_listener(s, p) for p in (8080, 8443)]
    _legacy(s)
    before = _snapshot(s)
    s.conn.execute(_TRIGGER.format(table="audit_log"))
    with pytest.raises(sqlite3.IntegrityError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    s.conn.execute("DROP TRIGGER inject_audit_failure")
    try:
        _assert_nothing_published(s, before)
        assert all(s.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (p,)).fetchone() for p in plain)
        assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)[0]["status"] == "complete"
        assert _snapshot(s)["rebuild_audit"] == 1
    finally:
        s.close()


def test_r2a_09_a_deferred_rebuild_cannot_commit_without_its_audit(tmp_path):
    s, svc, _plain = _protected_fixture(tmp_path)
    before = _snapshot(s)
    s.conn.execute(_TRIGGER.format(table="forensic_ledger"))
    with pytest.raises(sqlite3.IntegrityError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    s.conn.execute("DROP TRIGGER inject_audit_failure")
    try:
        _assert_nothing_published(s, before)                            # no deferred record either
        assert s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)[0]["status"] == "deferred_protected"
        assert s.graph_key_format_deferred()["service"]["entity_ids"] == [svc]
    finally:
        s.close()


# ============================================================ 10-12 ownership, concurrency, truth

def test_r2a_10_a_caller_owned_transaction_keeps_its_ownership(tmp_path):
    s, svc, plain = _protected_fixture(tmp_path)
    before = _snapshot(s)
    other = Store(s.path)
    try:
        # Failure inside the caller's transaction: only the reconciliation is undone.
        with s.conn.locked():
            s.conn.execute("BEGIN")
            s.conn.execute("INSERT INTO baseline(key,value,set_ts) VALUES('caller_marker','1',0)")
            s.conn.execute(_TRIGGER.format(table="audit_log"))
            with pytest.raises(sqlite3.IntegrityError):
                s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
            s.conn.execute("DROP TRIGGER inject_audit_failure")
            assert s.conn.in_transaction                                # neither committed nor rolled back
            assert s.get_baseline("caller_marker") == "1"
            assert {k: v for k, v in _snapshot(s).items() if k != "format"} == \
                {k: v for k, v in before.items() if k != "format"}
            s.conn.execute("ROLLBACK")
        # Success inside the caller's transaction: invisible until the caller commits.
        with s.conn.locked():
            s.conn.execute("BEGIN")
            records = s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
            assert records and s.conn.in_transaction
            assert _snapshot(other) == before                           # not published yet
            s.conn.execute("ROLLBACK")                                  # the caller decides
        assert _snapshot(other) == before and _snapshot(s) == before
        with s.conn.locked():
            s.conn.execute("BEGIN")
            s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
            s.conn.commit()
        after = _snapshot(other)
        assert after["rebuild_audit"] == 1 and after["rebuild_ledger"] == 1
        assert other.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (plain,)).fetchone() is None
        assert other.conn.execute("SELECT 1 FROM graph_entities WHERE entity_id=?", (svc,)).fetchone()
    finally:
        other.close()
        s.close()


def test_r2a_11_concurrent_store_operations_do_not_bypass_audit_ordering(tmp_path, monkeypatch):
    """Mid-reconciliation (after the entity DELETE, before the audit): another Store's
    audit write is refused with a bounded busy error, and a thread on the SAME Store
    waits for the connection lock. Both land strictly after the rebuild audit, and the
    ledger hash chain verifies."""
    s, _svc, _plain = _protected_fixture(tmp_path)
    b = Store(s.path)
    b.conn.execute("PRAGMA busy_timeout=200")
    real = s.conn.execute
    seen: dict = {}
    thread = threading.Thread(target=lambda: s.add_audit_log("same_store_thread", {}, "ok"))

    def hooked(sql, params=()):
        out = real(sql, params)
        if "fired" not in seen and sql.startswith("DELETE FROM graph_entities WHERE entity_type="):
            seen["fired"] = True
            try:
                b.add_audit_log("other_store", {}, "ok")
                seen["other"] = "written"
            except sqlite3.OperationalError:
                seen["other"] = "busy"
            thread.start()
            thread.join(0.3)
            seen["thread_blocked"] = thread.is_alive()
        return out

    monkeypatch.setattr(s.conn, "execute", hooked)
    s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    thread.join(5)
    try:
        assert seen == {"fired": True, "other": "busy", "thread_blocked": True}
        b.add_audit_log("other_store", {}, "ok")                        # retry after the commit
        order = [r[0] for r in s.conn.execute("SELECT action_id FROM audit_log ORDER BY id")]
        assert order.index("graph_key_format_rebuild") < order.index("same_store_thread")
        assert order.index("graph_key_format_rebuild") < order.index("other_store")
        assert s.verify_forensic_ledger()[0] and b.verify_forensic_ledger()[0]
    finally:
        b.close()
        s.close()


def test_r2a_12_no_false_successful_format_version_is_published(tmp_path, monkeypatch):
    """While reconciliation runs, and after it fails, no reader sees a recorded
    version, a deferred record or a 'complete' state."""
    s, _svc, _plain = _protected_fixture(tmp_path)
    reader = Store(s.path)
    real = s.conn.execute
    seen: dict = {}

    def hooked(sql, params=()):
        if sql.startswith("INSERT INTO audit_log"):
            seen["mid"] = (reader.graph_key_formats(), reader.graph_key_format_deferred())
            raise sqlite3.OperationalError("injected")
        return real(sql, params)

    monkeypatch.setattr(s.conn, "execute", hooked)
    with pytest.raises(sqlite3.OperationalError):
        s.reconcile_graph_key_formats(GRAPH_KEY_FORMATS)
    monkeypatch.undo()
    try:
        assert seen["mid"] == ({}, {})                                  # uncommitted: invisible
        assert reader.graph_key_formats() == {} and reader.graph_key_format_deferred() == {}
        assert s.graph_key_formats() == {} and s.graph_key_format_deferred() == {}
        assert _snapshot(reader)["rebuild_audit"] == 0
    finally:
        reader.close()
        s.close()
