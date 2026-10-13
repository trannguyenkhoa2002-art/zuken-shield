"""Sprint 5 remediation round 3 — S5-R2-QA2: the SQL→audit handoff fence.

A read stuck past the shutdown grace must not keep an idle audit thread alive
or be mistaken for an active audit write; a read finishing after the fence must
never create an audit, a Store access or a successful result. Only a genuinely
active protected audit write may justify the approved open-ended wait.

Real `InvestigationQueryService`, real disposable WAL Store, the real agent
shutdown helper where it exists. Stuck reads use a test-only SQLite user
function (`test_hold`) registered by a test connector — SQLite cannot
interrupt a Python UDF mid-call, so this is a genuinely non-interruptible read.
Every gate is finite and released in a `finally`.
"""

from __future__ import annotations

import asyncio
import random
import sqlite3
import threading
import time

import pytest

import shield.evidence.query_service as qs
from shield.agent.store import Store
from shield.evidence.queries import QueryTimeout
from shield.evidence.query_service import (
    QUERY_QUEUE_LIMIT,
    InvestigationQueryService,
    QueryBusy,
    QueryCancelled,
    read_only_connector,
)

LIMIT_S = 10.0
LOCK_TIMEOUT = 0.3
GRACE = 0.2
SQL_BUDGET = 0.1
CAPACITY = 1 + QUERY_QUEUE_LIMIT


@pytest.fixture(autouse=True)
def short_constants(monkeypatch):
    monkeypatch.setattr(qs, "AUDIT_LOCK_TIMEOUT_S", LOCK_TIMEOUT, raising=False)
    monkeypatch.setattr(qs, "AUDIT_GRACE_S", GRACE, raising=False)


@pytest.fixture
def thread_errors(monkeypatch):
    errors: list[BaseException] = []
    monkeypatch.setattr(threading, "excepthook", lambda args: errors.append(args.exc_value))
    return errors


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "fence.db", allow_migration=True)


@pytest.fixture
def services():
    created: list[InvestigationQueryService] = []
    gates: list[threading.Event] = []
    yield created, gates
    for gate in gates:
        gate.set()
    for service in created:
        service.close(join_timeout_s=5)
        auditor = getattr(service, "_auditor", None)
        if auditor is not None and auditor.is_alive():      # Round 2 may strand it
            service._audit_jobs.put(None)
            auditor.join(5)


def _audit_rows(path) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action_id='expert_search_events'").fetchone()[0]
    finally:
        conn.close()


def _agent_audit(store):
    """The production audit shape (`shield.agent.__main__` audit callable)."""
    def audit(_value, last, context):
        store.add_audit_log_within(context.remaining(), "expert_search_events",
                                   {"principal": "t", "scope": {}, "rows": 0}, "0 rows",
                                   on_locked=context.mark_writing)
    return audit


def _held_connector(path, gate, entered):
    base = read_only_connector(path)

    def connect():
        conn = base()

        def test_hold():
            entered.set()
            gate.wait(LIMIT_S)
            return 1

        conn.create_function("test_hold", 0, test_hold)
        return conn
    return connect


def _stuck_sql(queries):
    return queries.conn.execute("SELECT test_hold()").fetchall()


def _new(store, services, connect=None, timeout_s=SQL_BUDGET):
    service = InvestigationQueryService(connect or read_only_connector(store.path),
                                        timeout_s=timeout_s)
    services[0].append(service)
    return service


def _gate(services):
    gate = threading.Event()
    services[1].append(gate)
    return gate


async def _settle(service):
    """The production controlling path when present (Round 3), else the
    Round 2 sequence the agent ran: aclose() then, if the auditor lives,
    wait_until_store_safe()."""
    from shield.agent import __main__ as agent

    helper = getattr(agent, "settle_query_service", None)
    if helper is not None:
        return await helper(service)
    report = await service.aclose()
    if report.audit_thread_alive:
        report = await service.wait_until_store_safe()
    return report


def _bound(service):
    return service.default_grace_s() + LOCK_TIMEOUT + GRACE + 1.0


# ===================================================== A. stuck read past grace


def test_a_a_stuck_read_gets_a_bounded_truthful_nonclean_outcome(store, services, thread_errors):
    gate, entered = _gate(services), threading.Event()
    service = _new(store, services, _held_connector(store.path, gate, entered))
    future = service.submit("t", _stuck_sql, _agent_audit(store))
    assert entered.wait(5)
    started = time.monotonic()
    report = asyncio.run(asyncio.wait_for(_settle(service), timeout=_bound(service)))
    took = time.monotonic() - started
    assert took < _bound(service), f"no bounded controlling outcome ({took:.2f}s)"
    assert not report.clean and report.sql_thread_alive
    assert not report.audit_thread_alive and report.audit_phase != "writing"
    assert report.store_safe_to_close and report.handoff_closed
    assert report.in_flight == 1                         # the stuck read still holds its slot
    store.close()                                         # Store teardown BEFORE the read ends
    gate.set()
    with pytest.raises(QueryCancelled):
        future.result(5)
    deadline = time.monotonic() + 5
    while service.alive and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not service.alive and service.in_flight() == 0
    assert service.stats["connections_opened"] == service.stats["connections_closed"] == 1
    assert _audit_rows(store.path) == 0 and thread_errors == []


def test_a_a_read_that_succeeds_after_the_fence_creates_no_audit_and_no_result(
        store, services, thread_errors):
    """The read's SQL completes, then post-SQL work stalls past grace and finally
    returns a SUCCESSFUL value after the fence and after the Store is closed."""
    gate, entered = _gate(services), threading.Event()
    service = _new(store, services)

    def read_then_stall(queries):
        rows = queries.search_events(start_time=time.time() - 60, end_time=time.time() + 1)
        entered.set()
        gate.wait(LIMIT_S)
        return rows

    future = service.submit("t", read_then_stall, _agent_audit(store))
    assert entered.wait(5)
    report = asyncio.run(asyncio.wait_for(_settle(service), timeout=_bound(service)))
    assert not report.clean and report.sql_thread_alive and report.store_safe_to_close
    store.close()
    gate.set()
    with pytest.raises(QueryCancelled):                   # no unaudited success
        future.result(5)
    deadline = time.monotonic() + 5
    while service.alive and time.monotonic() < deadline:
        time.sleep(0.01)
    assert service.stats["fenced_after_read"] == 1
    assert not service.alive and service.in_flight() == 0
    assert _audit_rows(store.path) == 0 and thread_errors == []


def test_a_the_audit_thread_does_not_wait_for_a_stuck_read(store, services):
    """Round 2 API only: after aclose(), the idle auditor must be gone and the
    report must not suggest an active write."""
    gate, entered = _gate(services), threading.Event()
    service = _new(store, services, _held_connector(store.path, gate, entered))
    service.submit("t", _stuck_sql, _agent_audit(store))
    assert entered.wait(5)
    report = asyncio.run(service.aclose())
    assert report.sql_thread_alive
    assert not report.audit_thread_alive, "idle auditor kept alive by a stuck read"
    assert report.audit_phase == "idle"

    async def bounded():
        return await asyncio.wait_for(service.wait_until_store_safe(),
                                      timeout=LOCK_TIMEOUT + GRACE + 1.0)

    after = asyncio.run(bounded())                        # no open-ended wait for an idle auditor
    assert after.store_safe_to_close


# ===================================================== B. handoff ordering


def test_b_audit_established_before_the_fence_is_still_written(store, services):
    service = _new(store, services, timeout_s=1)
    entered, write_gate = threading.Event(), _gate(services)
    original = store.add_audit_log

    def gated_write(*args, **kwargs):
        entered.set()
        write_gate.wait(LIMIT_S)
        return original(*args, **kwargs)

    store.add_audit_log = gated_write
    future = service.submit("t", lambda q: q.search_events(
        start_time=time.time() - 60, end_time=time.time() + 1), _agent_audit(store))
    assert entered.wait(5)                                 # owed and handed off
    service.signal_stop()                                  # fence AFTER the handoff
    write_gate.set()
    value, _last = future.result(5)
    assert value["events"] == [] and _audit_rows(store.path) == 1
    assert service.close(join_timeout_s=5)


def test_b_fence_before_completion_cancels_without_an_audit(store, services):
    service = _new(store, services, timeout_s=1)
    gate, entered = _gate(services), threading.Event()

    def read_then_stall(queries):
        rows = queries.search_events(start_time=time.time() - 60, end_time=time.time() + 1)
        entered.set()
        gate.wait(LIMIT_S)
        return rows

    future = service.submit("t", read_then_stall, _agent_audit(store))
    assert entered.wait(5)
    service.signal_stop()                                  # fence BEFORE the handoff
    gate.set()
    with pytest.raises(QueryCancelled):
        future.result(5)
    assert service.close(join_timeout_s=5)
    assert _audit_rows(store.path) == 0 and service.stats["fenced_after_read"] == 1


def test_b_racing_completion_and_fence_always_yields_one_consistent_outcome(store, services):
    rng = random.Random(4302)
    results = cancelled = 0
    for _ in range(30):
        service = _new(store, services, timeout_s=1)
        pause = rng.random() * 0.004

        def read(queries, pause=pause):
            rows = queries.search_events(start_time=time.time() - 60, end_time=time.time() + 1)
            time.sleep(pause)
            return rows

        before = _audit_rows(store.path)
        future = service.submit("t", read, _agent_audit(store))
        time.sleep(rng.random() * 0.004)
        service.signal_stop()
        try:
            future.result(5)
            results += 1
            assert _audit_rows(store.path) == before + 1      # success ⇒ exactly one audit
        except QueryCancelled:
            cancelled += 1
            assert service.close(join_timeout_s=5)
            assert _audit_rows(store.path) == before          # cancelled ⇒ no audit, ever
        assert service.close(join_timeout_s=5) and service.in_flight() == 0
    assert results + cancelled == 30


# ===================================================== C. genuine active write


def test_c_an_active_protected_write_keeps_the_store_unsafe_until_it_finishes(store, services):
    service = _new(store, services, timeout_s=SQL_BUDGET)
    entered, write_gate = threading.Event(), _gate(services)
    original = store.add_audit_log

    def gated_write(*args, **kwargs):                      # called with the Store lock held
        entered.set()
        write_gate.wait(LIMIT_S)
        return original(*args, **kwargs)

    store.add_audit_log = gated_write
    future = service.submit("t", lambda q: q.search_events(
        start_time=time.time() - 60, end_time=time.time() + 1), _agent_audit(store))
    assert entered.wait(5)

    async def scenario():
        task = asyncio.create_task(_settle(service))
        await asyncio.sleep(service.default_grace_s() + 0.5)
        mid = service.report()
        assert not task.done(), "approved active-write wait ended early"
        write_gate.set()
        final = await asyncio.wait_for(task, timeout=5)
        return mid, final

    mid, final = asyncio.run(scenario())
    assert mid.audit_phase == "writing" and not mid.store_safe_to_close and not mid.clean
    assert final.clean and final.store_safe_to_close
    assert future.result(1)[0]["events"] == [] and _audit_rows(store.path) == 1


# ===================================================== D. timed Store-lock wait


def test_d_an_audit_waiting_for_the_lock_still_settles_at_its_deadline(store, services):
    service = _new(store, services, timeout_s=SQL_BUDGET)
    held, release = threading.Event(), _gate(services)

    def holder():
        with store.conn:
            held.set()
            release.wait(LIMIT_S)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert held.wait(5)
        future = service.submit("t", lambda q: q.search_events(
            start_time=time.time() - 60, end_time=time.time() + 1), _agent_audit(store))
        deadline = time.monotonic() + 5
        while service.stats["completed"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        started = time.monotonic()
        report = asyncio.run(_settle(service))
        assert time.monotonic() - started < _bound(service)
        assert report.clean and thread.is_alive()           # holder still holds the lock
        with pytest.raises(qs.AuditFailed):
            future.result(1)
    finally:
        release.set()
        thread.join(5)
    assert _audit_rows(store.path) == 0


# ===================================================== E. queue, capacity, repeats


def test_e_capacity_queue_and_stuck_read_settle_each_request_exactly_once(
        store, services, thread_errors):
    gate, entered = _gate(services), threading.Event()
    service = _new(store, services, _held_connector(store.path, gate, entered))
    ran: list[int] = []
    stuck = service.submit("t", _stuck_sql, _agent_audit(store))
    assert entered.wait(5)
    queued = [service.submit("t", lambda q, i=i: ran.append(i), _agent_audit(store))
              for i in range(CAPACITY - 1)]
    with pytest.raises(QueryBusy):
        service.submit("t", lambda q: None, _agent_audit(store))
    assert service.in_flight() == CAPACITY
    report = asyncio.run(asyncio.wait_for(_settle(service), timeout=_bound(service)))
    assert report.sql_thread_alive and report.store_safe_to_close and not report.clean
    for future in queued:                                   # queued: cancelled, never run
        with pytest.raises(QueryCancelled):
            future.result(1)
    assert ran == [] and service.in_flight() == 1
    gate.set()
    with pytest.raises((QueryCancelled, QueryTimeout)):
        stuck.result(5)
    deadline = time.monotonic() + 5
    while service.alive and time.monotonic() < deadline:
        time.sleep(0.01)
    assert service.in_flight() == 0 and not service.alive
    assert service.close(join_timeout_s=1) and service.close(join_timeout_s=1)  # repeated
    assert _audit_rows(store.path) == 0 and thread_errors == []


def test_e_the_agent_closes_the_store_only_when_the_report_says_it_is_safe():
    import ast
    import inspect

    from shield.agent import __main__ as agent

    source = inspect.getsource(agent)
    main = next(n for n in ast.walk(ast.parse(source))
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async")
    body = ast.get_source_segment(source, main)
    assert "report = await settle_query_service(query_service)" in body
    assert "if report.store_safe_to_close:\n            store.close()" in body
    helper = inspect.getsource(agent.settle_query_service)
    assert "if report.audit_thread_alive:" in helper
    assert "await query_service.wait_until_store_safe()" in helper
