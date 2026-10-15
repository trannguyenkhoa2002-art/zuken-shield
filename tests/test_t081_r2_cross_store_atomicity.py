"""Task 081-R2 — incident evidence references are atomic across SQLite connections.

Codex (Task 081-R1 closure review) made Store B validate an event, paused it, let
Store A's real size cap delete and commit that event, then let Store B insert and
commit the reference: a successful, dangling `incident_refs` row. The R1 Python lock
is per connection, so it cannot stop a second Store.

R2 validates and inserts with one conditional `INSERT ... SELECT ... WHERE EXISTS`
inside a transaction holding the SQLite write reservation (`BEGIN IMMEDIATE`, or a
SAVEPOINT inside a caller-owned write transaction). These tests drive the real Store
methods from separate Store instances / connections on one disposable WAL database,
and pause at fixed statement boundaries instead of relying on thread timing. Every
wait is bounded. Measurements are attached to the JUnit report (`record_property`).
"""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from shield.agent.store import Store
from shield.common import sqlite_errors
from shield.common.models import Event

SHORT_BUSY_MS = 250            # bounded wait used where a correct reservation blocks the other side
JOIN_S = 60                    # hard upper bound for any helper thread


# ============================================================ helpers

def _fill(s: Store, n: int, *, start: float, prefix: str = "ev", pad: int = 1500) -> None:
    for i in range(n):
        s.insert_event(Event(start + i, "qa", "process_exec", {"pad": "y" * pad, "i": i},
                             event_id=f"{prefix}-{i}"))
    s.conn.commit()


def _pair(tmp_path: Path, n: int = 1500, *, prefix: str = "ev") -> tuple[Store, Store, str]:
    """Store A (trims) and Store B (links): two instances, two connections, one WAL file."""
    db = tmp_path / "shield.db"
    a = Store(db, allow_migration=True)
    _fill(a, n, start=time.time() - 7 * 86400 + 3600, prefix=prefix)
    incident_id = a.open_or_update_incident(correlation_id="race", subject="host", title="race",
                                            severity="critical")["incident_id"]
    b = Store(db, allow_migration=False)
    assert a.conn is not b.conn and a.conn.locked() is not b.conn.locked()
    for s in (a, b):
        assert s.conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    return a, b, incident_id


def _short_busy(s: Store) -> None:
    s.conn.execute(f"PRAGMA busy_timeout={SHORT_BUSY_MS}")


def _event_exists(s: Store, event_id: str) -> bool:
    return s.conn.execute("SELECT 1 FROM events WHERE event_id=?", (event_id,)).fetchone() is not None


def _refs(s: Store, incident_id: str | None = None) -> list[tuple]:
    sql = "SELECT incident_id, ref_kind, ref_id, ts FROM incident_refs WHERE ref_kind='evidence'"
    params: tuple = ()
    if incident_id is not None:
        sql += " AND incident_id=?"
        params = (incident_id,)
    return s.conn.execute(sql + " ORDER BY incident_id, ref_id", params).fetchall()


def _dangling(s: Store) -> list[str]:
    rows = s.conn.execute(
        "SELECT r.ref_id FROM incident_refs r WHERE r.ref_kind='evidence' AND NOT EXISTS "
        "(SELECT 1 FROM events e WHERE e.event_id = r.ref_id AND e.event_id != '')").fetchall()
    return [r[0] for r in rows]


def _trim(s: Store, cap: int) -> tuple[object, float]:
    """Store's real size cap. Returns (trimmed | 'BUSY' | 'ERR:<kind>', seconds)."""
    started = time.monotonic()
    try:
        out: object = s._enforce_size_cap(cap, batch=500, max_batches=4)
    except sqlite3.OperationalError as exc:
        out = "BUSY" if sqlite_errors.classify(exc) == sqlite_errors.BUSY else f"ERR:{sqlite_errors.classify(exc)}"
    return out, time.monotonic() - started


def _link(s: Store, incident_id: str, refs: list[str]) -> tuple[str, float]:
    started = time.monotonic()
    try:
        s._link_incident_refs(incident_id, "evidence", refs, time.time())
        out = "inserted"
    except ValueError:
        out = "refused"
    except sqlite3.OperationalError as exc:
        out = "BUSY" if sqlite_errors.classify(exc) == sqlite_errors.BUSY else f"ERR:{sqlite_errors.classify(exc)}"
    return out, time.monotonic() - started


def _hook(monkeypatch, s: Store, when, action) -> dict:
    """Run `action()` once, right after the first statement on `s` matching `when(sql, params)`."""
    real = s.conn.execute
    seen: dict = {}

    def hooked(sql, params=()):
        result = real(sql, params)
        if "fired" not in seen and when(sql, params):
            seen["fired"] = True
            seen["in_tx"] = s.conn.in_transaction
            seen["result"] = action()
        return result

    monkeypatch.setattr(s.conn, "execute", hooked)
    return seen


def _after_begin(sql, params):
    return sql == "BEGIN IMMEDIATE"


def _after_conditional_insert(sql, params):
    return sql.startswith("INSERT OR IGNORE INTO incident_refs")


def _close(*stores: Store) -> None:
    for s in stores:
        s.close()


# ============================================================ 1. original Codex race

@pytest.mark.parametrize("pause", [_after_begin, _after_conditional_insert], ids=["after-begin", "after-insert"])
def test_r2_01_codex_check_delete_insert_race_cannot_create_a_dangling_reference(tmp_path, monkeypatch,
                                                                                 pause, record_property):
    """Codex's interleaving, at every point of R2's reference transaction: Store B is
    paused inside its validation/insert; Store A runs the real size cap. A cannot delete
    and commit in between (bounded BUSY); afterwards B's committed reference protects it."""
    a, b, incident_id = _pair(tmp_path)
    target = "ev-0"                                           # the oldest event: first trim victim
    cap = int(a.database_page_bytes() * 0.55)
    _short_busy(a)
    seen = _hook(monkeypatch, b, pause, lambda: _trim(a, cap))
    outcome, link_s = _link(b, incident_id, [target])
    monkeypatch.undo()
    trim_during, trim_wait = seen["result"]
    after, _ = _trim(a, cap)
    try:
        assert seen["in_tx"] is True                          # paused INSIDE the reservation
        assert trim_during == "BUSY"                          # the delete could not commit in between
        assert trim_wait < 5
        assert outcome == "inserted"
        assert isinstance(after, int) and after > 0           # ordinary telemetry still trimmed
        assert _event_exists(a, target)
        assert [r[2] for r in _refs(a, incident_id)] == [target]
        assert _dangling(a) == []
        assert not b.conn.in_transaction and not a.conn.in_transaction
        record_property("link_tx_s", round(link_s, 4))
        record_property("trim_lock_wait_s", round(trim_wait, 4))
        record_property("trimmed_after", after)
    finally:
        _close(a, b)


def test_r2_01b_codex_original_hook_point_has_no_window_left(tmp_path, monkeypatch):
    """Codex's literal hook fired after `SELECT 1 FROM events WHERE event_id=?`. R2 no longer
    runs a separate existence SELECT before inserting, so that window is gone entirely."""
    a, b, incident_id = _pair(tmp_path, 800)
    seen = _hook(monkeypatch, b, lambda sql, p: sql.startswith("SELECT 1 FROM events WHERE event_id="),
                 lambda: _trim(a, int(a.database_page_bytes() * 0.55)))
    outcome, _ = _link(b, incident_id, ["ev-0"])
    monkeypatch.undo()
    try:
        assert outcome == "inserted" and "fired" not in seen
        assert _event_exists(a, "ev-0") and _dangling(a) == []
    finally:
        _close(a, b)


# ============================================================ 2./3. both transaction orders

def test_r2_02_evidence_insertion_commits_first_then_trim_preserves_it(tmp_path, record_property):
    a, b, incident_id = _pair(tmp_path)
    outcome, link_s = _link(b, incident_id, ["ev-0", "ev-1"])
    trimmed, trim_s = _trim(a, int(a.database_page_bytes() * 0.55))
    try:
        assert outcome == "inserted"
        assert isinstance(trimmed, int) and trimmed > 0
        assert _event_exists(a, "ev-0") and _event_exists(a, "ev-1")
        assert not _event_exists(a, "ev-2")                  # unprotected neighbour was trimmed
        assert _dangling(a) == []
        record_property("link_tx_s", round(link_s, 4))
        record_property("trimmed", trimmed)
        record_property("trim_s", round(trim_s, 4))
    finally:
        _close(a, b)


def test_r2_03_trim_commits_first_then_linking_is_refused_without_a_reference(tmp_path):
    a, b, incident_id = _pair(tmp_path)
    trimmed, _ = _trim(a, int(a.database_page_bytes() * 0.55))
    assert isinstance(trimmed, int) and trimmed > 0 and not _event_exists(a, "ev-0")
    outcome, _ = _link(b, incident_id, ["ev-0"])
    try:
        assert outcome == "refused"                           # never a false success
        assert _refs(a, incident_id) == [] and _dangling(a) == []
        assert not b.conn.in_transaction                      # nothing left open on B
    finally:
        _close(a, b)


# ============================================================ 4./5. instances and connections

def test_r2_04_two_store_instances_alternate_on_one_wal_database(tmp_path, record_property):
    a, b, incident_id = _pair(tmp_path, 600)
    base = time.time() - 6 * 86400
    inserted = refused = trimmed_total = 0
    try:
        for rnd in range(6):
            _fill(a, 300, start=base + rnd * 1000, prefix=f"r{rnd}")
            oldest = [r[0] for r in a.conn.execute(
                "SELECT event_id FROM events WHERE event_id NOT IN (SELECT ref_id FROM incident_refs) "
                "ORDER BY ts LIMIT 3").fetchall()]
            first, _ = _link(b, incident_id, oldest[:1])    # B links before A trims: protected
            assert first == "inserted"
            inserted += 1
            trimmed, _ = _trim(a, int(a.database_page_bytes() * 0.6))
            trimmed_total += trimmed if isinstance(trimmed, int) else 0
            assert _event_exists(a, oldest[0])
            for ref in oldest[1:]:                            # A trimmed them first: B must refuse
                outcome, _ = _link(b, incident_id, [ref])
                inserted += outcome == "inserted"
                refused += outcome == "refused"
                assert outcome in ("inserted", "refused")
                assert (outcome == "inserted") == _event_exists(a, ref)
            assert _dangling(a) == [] and _dangling(b) == []
        assert inserted > 0 and refused > 0 and trimmed_total > 0
        record_property("inserted", inserted)
        record_property("refused_missing", refused)
        record_property("trimmed", trimmed_total)
    finally:
        _close(a, b)


def _oldest_unprotected(s: Store) -> str | None:
    row = s.conn.execute("SELECT event_id FROM events WHERE event_id != '' AND event_id NOT IN "
                         "(SELECT ref_id FROM incident_refs WHERE ref_kind='evidence') "
                         "ORDER BY ts LIMIT 1").fetchone()
    return row[0] if row else None


def _churn(a: Store, passes: int, cap: int, stats: dict, lock: threading.Lock, start: threading.Barrier):
    """A: refill with newer telemetry and trim back to the cap, `passes` times."""
    start.wait(JOIN_S)
    base = time.time() - 86400
    for n in range(passes):
        _fill(a, 60, start=base + n * 100, prefix=f"refill{n}", pad=1500)
        out, _ = _trim(a, cap)
        with lock:
            stats["trim_passes"] += 1
            if out == "BUSY":
                stats["trim_busy"] += 1
            elif isinstance(out, int):
                stats["trimmed"] += out
            else:
                stats["errors"].append(out)


def _link_oldest(b: Store, incident_id: str, rounds: int, stats: dict, lock: threading.Lock,
                 start: threading.Barrier):
    """B: always reference the event the trimmer will delete NEXT."""
    start.wait(JOIN_S)
    for _ in range(rounds):
        target = _oldest_unprotected(b)
        if target is None:
            continue
        outcome, took = _link(b, incident_id, [target])
        with lock:
            stats["max_link_s"] = max(stats["max_link_s"], took)
            if outcome == "inserted":
                stats["inserted"].append(target)
            elif outcome == "refused":
                stats["refused"] += 1
            elif outcome == "BUSY":
                stats["link_busy"] += 1
            else:
                stats["errors"].append(outcome)


def _new_stats() -> dict:
    return {"trim_passes": 0, "trimmed": 0, "trim_busy": 0, "inserted": [], "refused": 0,
            "link_busy": 0, "max_link_s": 0.0, "errors": []}


def test_r2_05_separate_connections_under_concurrent_operations(tmp_path, record_property):
    """Real threads, separate connections: A keeps refilling and trimming, B keeps linking
    the oldest unprotected event (A's next victim). Assertions are invariants, not timings:
    every reported success has its event at the end, and no dangling row ever exists."""
    a, b, incident_id = _pair(tmp_path, 1500)
    cap = int(a.database_page_bytes() * 0.5)
    stats, lock, start = _new_stats(), threading.Lock(), threading.Barrier(2)
    threads = [threading.Thread(target=_churn, args=(a, 40, cap, stats, lock, start), daemon=True),
               threading.Thread(target=_link_oldest, args=(b, incident_id, 300, stats, lock, start), daemon=True)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(JOIN_S)
    try:
        assert not any(t.is_alive() for t in threads), "deadlock or unbounded wait"
        assert stats["errors"] == []
        assert stats["trimmed"] > 0 and stats["inserted"]
        assert all(_event_exists(a, ref) for ref in stats["inserted"])
        assert len(_refs(a, incident_id)) == len(stats["inserted"])
        assert _dangling(a) == []
        assert stats["max_link_s"] < 10
        for key in ("trim_passes", "trimmed", "trim_busy", "refused", "link_busy"):
            record_property(key, stats[key])
        record_property("inserted", len(stats["inserted"]))
        record_property("max_link_s", round(stats["max_link_s"], 4))
    finally:
        _close(a, b)



# ============================================================ 6./7./8. protection semantics

def test_r2_06_multiple_incidents_from_different_stores_reference_one_event(tmp_path):
    a, b, first = _pair(tmp_path)
    c = Store(a.path, allow_migration=False)
    second = b.open_or_update_incident(correlation_id="r2", subject="h2", title="t", severity="warning",
                                       evidence_refs=["ev-0"])["incident_id"]
    third = c.open_or_update_incident(correlation_id="r3", subject="h3", title="t", severity="warning",
                                      evidence_refs=["ev-0"])["incident_id"]
    assert _link(a, first, ["ev-0"])[0] == "inserted"
    trimmed, _ = _trim(a, int(a.database_page_bytes() * 0.55))
    try:
        assert isinstance(trimmed, int) and trimmed > 0
        assert _event_exists(a, "ev-0")
        assert sorted(r[0] for r in _refs(a) if r[2] == "ev-0") == sorted([first, second, third])
        assert _dangling(a) == []
    finally:
        _close(a, b, c)


def test_r2_07_ordinary_unrelated_events_remain_eligible_for_trim(tmp_path, record_property):
    a, b, incident_id = _pair(tmp_path)
    protected = ["ev-0", "ev-5", "ev-10"]
    assert _link(b, incident_id, protected)[0] == "inserted"
    before = a.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    trimmed, _ = _trim(a, int(a.database_page_bytes() * 0.55))
    after = a.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    try:
        assert isinstance(trimmed, int) and trimmed > 0 and after == before - trimmed
        assert all(_event_exists(a, p) for p in protected)
        survivors_below = a.conn.execute(
            "SELECT COUNT(*) FROM events WHERE ts < (SELECT ts FROM events WHERE event_id='ev-10') "
            "AND event_id NOT IN ('ev-0','ev-5')").fetchone()[0]
        assert survivors_below == 0                           # oldest unprotected all trimmed
        record_property("trimmed", trimmed)
    finally:
        _close(a, b)


def test_r2_08_protected_only_events_report_the_cap_as_unmet(tmp_path):
    db = tmp_path / "shield.db"
    a = Store(db, allow_migration=True)
    _fill(a, 200, start=time.time() - 3600, pad=600)
    b = Store(db, allow_migration=False)
    b.open_or_update_incident(correlation_id="all", subject="h", title="t", severity="critical",
                              evidence_refs=[f"ev-{i}" for i in range(200)])
    result = a.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=64 * 1024)
    try:
        assert result["events_trimmed_for_size"] == 0
        assert a.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 200
        assert result["size_cap_stalled"] is True
        assert result["size_cap_stall_detail"]["reason"] == "no_eligible_telemetry"
        assert result["size_cap_stall_detail"]["protected_evidence_refs"] == 200
        assert result["more_work"] is False
        assert _dangling(a) == []
    finally:
        _close(a, b)


# ============================================================ 9. bounded BUSY

def test_r2_09_contention_produces_bounded_busy_in_both_directions(tmp_path, monkeypatch, record_property):
    a, b, incident_id = _pair(tmp_path)
    cap = int(a.database_page_bytes() * 0.55)
    # (i) B holds its reservation (paused inside the link); A's maintenance gets BUSY, bounded.
    _short_busy(a)
    seen = _hook(monkeypatch, b, _after_conditional_insert,
                 lambda: _timed_maintain(a, cap))
    assert _link(b, incident_id, ["ev-0"])[0] == "inserted"
    monkeypatch.undo()
    kind, waited = seen["result"]
    assert kind == sqlite_errors.BUSY and waited < 2
    # (ii) A holds a write reservation; B's linking gets BUSY, bounded, inserts nothing,
    # leaves no transaction open, and a retry re-validates from scratch.
    _short_busy(b)
    raw = sqlite3.connect(a.path, isolation_level=None)
    raw.execute("BEGIN IMMEDIATE")
    raw.execute("DELETE FROM events WHERE event_id='ev-1'")
    outcome, link_wait = _link(b, incident_id, ["ev-1"])
    raw.execute("COMMIT")
    raw.close()
    retry, _ = _link(b, incident_id, ["ev-1"])
    try:
        assert outcome == "BUSY" and link_wait < 2
        assert not b.conn.in_transaction
        assert retry == "refused"                             # retry validates again: event is gone
        assert [r[2] for r in _refs(a, incident_id)] == ["ev-0"]
        assert _dangling(a) == []
        record_property("maintain_busy_wait_s", round(waited, 4))
        record_property("link_busy_wait_s", round(link_wait, 4))
    finally:
        _close(a, b)


def _timed_maintain(s: Store, cap: int) -> tuple[str, float]:
    started = time.monotonic()
    try:
        s.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=cap)
        return "completed", time.monotonic() - started
    except sqlite3.OperationalError as exc:
        return sqlite_errors.classify(exc), time.monotonic() - started


# ============================================================ 10./11. truthful outcome, rollback

def test_r2_10_zero_row_conditional_insert_never_reports_success(tmp_path):
    a, b, incident_id = _pair(tmp_path, 300)
    a.conn.execute("DELETE FROM events WHERE event_id='ev-7'")
    a.conn.commit()
    try:
        # Missing target: zero rows inserted -> refused, and the whole call is atomic.
        with pytest.raises(ValueError, match="ev-7"):
            b._link_incident_refs(incident_id, "evidence", ["ev-3", "ev-7"], time.time())
        assert _refs(a, incident_id) == []                    # ev-3 was not half-applied either
        # Duplicate of an existing reference: zero rows, but the post-condition (reference
        # and event both present) already holds; the original row is not rewritten.
        b._link_incident_refs(incident_id, "evidence", ["ev-3"], 111.0)
        b._link_incident_refs(incident_id, "evidence", ["ev-3"], 222.0)
        assert _refs(a, incident_id) == [(incident_id, "evidence", "ev-3", 111.0)]
        # Empty reference: refused before any SQL.
        with pytest.raises(ValueError):
            b._link_incident_refs(incident_id, "evidence", [""], time.time())
        assert not b.conn.in_transaction
    finally:
        _close(a, b)


def test_r2_11_database_failure_rolls_back_incomplete_reference_creation(tmp_path, monkeypatch):
    a, b, incident_id = _pair(tmp_path, 300)
    real = b.conn.execute
    calls = {"n": 0}

    def failing(sql, params=()):
        if sql.startswith("INSERT OR IGNORE INTO incident_refs"):
            calls["n"] += 1
            if calls["n"] == 2:
                raise sqlite3.OperationalError("disk I/O error")
        return real(sql, params)

    monkeypatch.setattr(b.conn, "execute", failing)
    # (i) Linker-owned transaction: nothing of the call survives, nothing left open.
    with pytest.raises(sqlite3.OperationalError):
        b._link_incident_refs(incident_id, "evidence", ["ev-1", "ev-2"], time.time())
    assert not b.conn.in_transaction
    assert _refs(a, incident_id) == []
    # (ii) Caller-owned transaction: only the references roll back (SAVEPOINT); the
    # caller's own uncommitted work is neither committed nor discarded by the linker.
    calls["n"] = 0
    real("BEGIN")
    real("INSERT OR REPLACE INTO baseline(key, value, set_ts) VALUES('r2-caller-work', '1', 0)")
    with pytest.raises(sqlite3.OperationalError):
        b._link_incident_refs(incident_id, "evidence", ["ev-1", "ev-2"], time.time())
    monkeypatch.undo()
    try:
        assert b.conn.in_transaction                          # still the caller's transaction
        assert a.conn.execute("SELECT 1 FROM baseline WHERE key='r2-caller-work'").fetchone() is None
        assert b.conn.execute("SELECT 1 FROM baseline WHERE key='r2-caller-work'").fetchone() is not None
        assert b.conn.execute("SELECT COUNT(*) FROM incident_refs WHERE incident_id=?",
                              (incident_id,)).fetchone()[0] == 0
        b.conn.commit()                                       # the caller decides
        assert a.conn.execute("SELECT 1 FROM baseline WHERE key='r2-caller-work'").fetchone() is not None
        assert _refs(a, incident_id) == [] and _dangling(a) == []
    finally:
        _close(a, b)


def test_r2_11b_caller_owned_transaction_is_not_committed_by_a_successful_link(tmp_path):
    a, b, incident_id = _pair(tmp_path, 300)
    b.conn.execute("BEGIN")
    b.conn.execute("INSERT OR REPLACE INTO baseline(key, value, set_ts) VALUES('r2-caller', '1', 0)")
    b._link_incident_refs(incident_id, "evidence", ["ev-1"], time.time())
    try:
        assert b.conn.in_transaction                          # no commit of caller-owned work
        assert _refs(a, incident_id) == []                    # not visible to others yet
        b.conn.commit()
        assert [r[2] for r in _refs(a, incident_id)] == ["ev-1"]
    finally:
        _close(a, b)


# ============================================================ 12./13. maintenance

def test_r2_12_graph_cleanup_continues_when_telemetry_cannot_be_trimmed(tmp_path):
    from tests.test_maintenance_bounds import _edges

    db = tmp_path / "shield.db"
    a = Store(db, allow_migration=True)
    _edges(a, 300)                                            # orphaned graph edges
    _fill(a, 150, start=time.time() - 3600, pad=300)
    b = Store(db, allow_migration=False)
    b.open_or_update_incident(correlation_id="all", subject="h", title="t", severity="critical",
                              evidence_refs=[f"ev-{i}" for i in range(150)])
    edges_before = a.conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
    result = a.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=1)
    try:
        assert edges_before > 0
        assert a.conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0] < edges_before
        assert a.conn.execute("SELECT COUNT(*) FROM events WHERE event_id LIKE 'ev-%'").fetchone()[0] == 150
        assert result["events_trimmed_for_size"] == 0
        assert _dangling(a) == []
    finally:
        _close(a, b)


def test_r2_13_repeated_maintenance_never_creates_dangling_evidence(tmp_path, monkeypatch, record_property):
    a, b, incident_id = _pair(tmp_path, 400)
    _short_busy(a)
    stats = {"passes": 0, "busy": 0, "inserted": 0, "refused": 0, "trimmed": 0}
    base = time.time() - 5 * 86400
    try:
        for rnd in range(8):
            _fill(a, 250, start=base + rnd * 1000, prefix=f"m{rnd}")
            cap = int(a.database_page_bytes() * 0.6)
            oldest = a.conn.execute("SELECT event_id FROM events WHERE event_id NOT IN "
                                    "(SELECT ref_id FROM incident_refs) ORDER BY ts LIMIT 1").fetchone()[0]
            # Alternate: the trim tries to run inside B's reservation, or after it.
            if rnd % 2 == 0:
                seen = _hook(monkeypatch, b, _after_conditional_insert,
                             lambda cap=cap: _timed_maintain(a, cap))
                outcome, _ = _link(b, incident_id, [oldest])
                monkeypatch.undo()
                stats["busy"] += seen["result"][0] == sqlite_errors.BUSY
            else:
                outcome, _ = _link(b, incident_id, [oldest])
            stats["inserted"] += outcome == "inserted"
            stats["refused"] += outcome == "refused"
            result = a.maintain(event_days=3650, alert_days=3650, snapshot_days=3650, database_max_bytes=cap)
            stats["passes"] += 1
            stats["trimmed"] += result["events_trimmed_for_size"]
            assert _event_exists(a, oldest) == (outcome == "inserted")
            assert _dangling(a) == []
        assert stats["inserted"] == 8 and stats["busy"] == 4 and stats["trimmed"] > 0
        checkpoint = a.checkpoint_wal("TRUNCATE")              # no reservation leaked
        assert checkpoint.get("busy") == 0, checkpoint
        for key, value in stats.items():
            record_property(key, value)
        record_property("final_truncate_checkpoint", str(checkpoint))
    finally:
        _close(a, b)


# ============================================================ 14. no deadlock

def test_r2_14_concurrent_incident_linking_does_not_deadlock(tmp_path, record_property):
    """Two linker Stores, two threads sharing one Store (same RLock) and a refill/trim
    Store, all on one WAL file and all aiming at the same next trim victim. Every thread
    must finish within a hard bound."""
    a, b, incident_id = _pair(tmp_path, 1200)
    c = Store(a.path, allow_migration=False)
    other = c.open_or_update_incident(correlation_id="r14", subject="h14", title="t",
                                      severity="warning")["incident_id"]
    cap = int(a.database_page_bytes() * 0.5)
    stats, lock, start = _new_stats(), threading.Lock(), threading.Barrier(4)
    threads = [threading.Thread(target=_link_oldest, args=(b, incident_id, 150, stats, lock, start), daemon=True),
               threading.Thread(target=_link_oldest, args=(b, other, 150, stats, lock, start), daemon=True),
               threading.Thread(target=_link_oldest, args=(c, other, 150, stats, lock, start), daemon=True),
               threading.Thread(target=_churn, args=(a, 30, cap, stats, lock, start), daemon=True)]
    started = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join(JOIN_S)
    took = time.monotonic() - started
    try:
        assert not any(t.is_alive() for t in threads), "deadlock or unbounded wait"
        assert stats["errors"] == []
        assert stats["inserted"] and stats["trimmed"] > 0
        assert all(_event_exists(a, ref) for ref in stats["inserted"])
        assert _dangling(a) == []
        assert not b.conn.in_transaction and not c.conn.in_transaction
        record_property("elapsed_s", round(took, 3))
        for key in ("trim_passes", "trimmed", "trim_busy", "refused", "link_busy"):
            record_property(key, stats[key])
        record_property("inserted", len(stats["inserted"]))
    finally:
        _close(a, b, c)



# ============================================================ 15. immutability

def test_r2_15_existing_event_ids_and_incident_references_remain_unchanged(tmp_path):
    a, b, incident_id = _pair(tmp_path)
    b._link_incident_refs(incident_id, "evidence", ["ev-0", "ev-9"], 1000.0)

    def snapshot():
        rows = a.conn.execute("SELECT id, event_id, ts, source, kind, data FROM events "
                              "WHERE event_id IN ('ev-0','ev-9') ORDER BY id").fetchall()
        return hashlib.sha256(repr(rows).encode()).hexdigest(), _refs(a)

    before = snapshot()
    # Re-linking, linking from another Store, a refused link and several trims.
    b._link_incident_refs(incident_id, "evidence", ["ev-0"], 2000.0)
    a._link_incident_refs(incident_id, "evidence", ["ev-9"], 3000.0)
    _trim(a, int(a.database_page_bytes() * 0.55))
    assert _link(b, incident_id, ["ev-2"])[0] == "refused"    # trimmed meanwhile
    _trim(a, int(a.database_page_bytes() * 0.5))
    try:
        assert snapshot() == before
        assert _refs(a) == [(incident_id, "evidence", "ev-0", 1000.0),
                            (incident_id, "evidence", "ev-9", 1000.0)]
        assert _dangling(a) == []
    finally:
        _close(a, b)
