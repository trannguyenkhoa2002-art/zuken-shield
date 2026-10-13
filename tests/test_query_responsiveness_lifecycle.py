"""Sprint 5 remediation round 1 — S5-R1 (the whole query+mandatory-audit
lifecycle is bounded) and S5-R2 (shutdown owns and settles that work).

Real `handle_command`, real disposable WAL Store, fake IPC, asyncio. Audit
persistence is held behind a FINITE gate (`threading.Event` with a timeout) by
wrapping the real `Store.add_audit_log`. Only names present in the original
Sprint 5 candidate are required; `AUDIT_GRACE_S` is patched with
`raising=False` so the same tests run against it.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time

import pytest

import shield.evidence.query_service as qs
from shield.agent.store import Store
from shield.evidence.query_service import (
    QUERY_QUEUE_LIMIT,
    InvestigationQueryService,
    read_only_connector,
)

CAPACITY = 1 + QUERY_QUEUE_LIMIT            # documented end-to-end capacity: 9
GATE_LIMIT_S = 20.0                         # every gate is finite


class FakeIpc:
    def __init__(self) -> None:
        self.t0 = time.monotonic()
        self.sent: list[tuple[float, str, str, dict]] = []

    async def send_to(self, client_id, msg_type, data):
        self.sent.append((time.monotonic() - self.t0, client_id, msg_type, dict(data)))
        return True

    def replies(self, msg_type=None, error=None):
        return [s for s in self.sent
                if (msg_type is None or s[2] == msg_type)
                and (error is None or s[3].get("error") == error)]


class FakeMonitoring:
    class _State:
        def to_dict(self):
            return {"paused": []}

    def state(self):
        return self._State()


class GatedAudit:
    """Wraps the real `Store.add_audit_log`; holds every call at a gate."""

    def __init__(self, store, *, fail_with=None) -> None:
        self.store = store
        self.original = store.add_audit_log
        self.gate = threading.Event()
        self.entered = 0
        self.inside = 0
        self.max_inside = 0
        self.lock = threading.Lock()
        self.fail_with = fail_with
        store.add_audit_log = self

    def __call__(self, *args, **kwargs):
        with self.lock:
            self.entered += 1
            self.inside += 1
            self.max_inside = max(self.max_inside, self.inside)
        try:
            assert self.gate.wait(GATE_LIMIT_S), "test gate never released"
            if self.fail_with is not None:
                raise self.fail_with
            return self.original(*args, **kwargs)
        finally:
            with self.lock:
                self.inside -= 1

    def rows(self):
        return self.store.conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE action_id LIKE 'expert_%'").fetchone()[0]


@pytest.fixture
def store(tmp_path):
    store = Store(tmp_path / "life.db", allow_migration=True)
    now = time.time()
    store.conn.execute(
        "INSERT INTO events (ts, source, kind, data, origin, trust) VALUES (?,?,?,?,?,?)",
        (now - 10, "journal", "ssh_login", json.dumps({"pid": 5}), "local", "authenticated"))
    store.conn.commit()
    return store


@pytest.fixture(scope="module")
def big_db(tmp_path_factory):
    store = Store(tmp_path_factory.mktemp("big") / "big.db", allow_migration=True)
    with store.conn:
        store.conn.executemany(
            "INSERT INTO events (ts, source, kind, data, origin, trust) VALUES (?,?,?,?,?,?)",
            [(1_000_000.0 + i * 0.01, "journal", "ssh_login",
              json.dumps({"pid": i, "message": "x" * 40}), "local", "authenticated")
             for i in range(400_000)])
    return store


@pytest.fixture(autouse=True)
def short_grace(monkeypatch):
    monkeypatch.setattr(qs, "AUDIT_GRACE_S", 0.3, raising=False)
    monkeypatch.setattr(qs, "AUDIT_LOCK_TIMEOUT_S", 0.5, raising=False)


@pytest.fixture
def services():
    created: list[InvestigationQueryService] = []
    yield created
    for service in created:
        service.close(join_timeout_s=5)


def _service(store, services, **options):
    service = InvestigationQueryService(read_only_connector(store.path), **options)
    services.append(service)
    return service


def _search(now, request_id):
    return {"cmd": "expert_search_events", "request_id": request_id,
            "start_time": now - 60, "end_time": now + 1}


async def _dispatch(msg, store, ipc, client, service):
    from shield.agent.__main__ import handle_command

    await handle_command({**msg, "_peer": {"client_id": client, "uid": 1, "pid": 2}},
                         store, None, None, None, ipc, None, None, None, {},
                         FakeMonitoring(), None, None, {}, query_service=service)


def _sql_thread_alive():
    return any(t.name == "shield-investigation-query" and t.is_alive()
               for t in threading.enumerate())


async def _until(predicate, limit_s=5.0):
    deadline = time.monotonic() + limit_s
    while not predicate() and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
    return predicate()


# ===================================================================== S5-R1


def test_r1_forty_clients_with_a_stalled_audit_stay_within_end_to_end_capacity(store, services):
    service = _service(store, services, timeout_s=5)
    audit = GatedAudit(store)
    now = time.time()

    async def scenario():
        ipc = FakeIpc()
        tasks = []
        dispatched_at = {}
        for i in range(40):
            dispatched_at[f"q{i}"] = time.monotonic() - ipc.t0
            tasks.append(asyncio.create_task(
                _dispatch(_search(now, f"q{i}"), store, ipc, f"c{i}", service)))
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.4)                       # gate still closed: saturation
        busy = ipc.replies("command_error", "query_busy")
        results_before_release = ipc.replies("expert_search_events_result")
        snapshot = {
            "busy": len(busy),
            "busy_ids": sorted(s[3]["request_id"] for s in busy),
            "max_refusal_delay": max((s[0] - dispatched_at[s[3]["request_id"]] for s in busy),
                                     default=0.0),
            "results_before_release": len(results_before_release),
            "audit_entered": audit.entered, "audit_max_inside": audit.max_inside,
            "in_flight": service.in_flight() if hasattr(service, "in_flight") else None,
        }
        # unrelated dispatch, and the shared default executor, stay usable
        started = time.monotonic()
        await _dispatch({"cmd": "monitoring_status_now", "request_id": "m1"}, store, ipc, "B",
                        service)
        snapshot["monitoring_s"] = time.monotonic() - started
        started = time.monotonic()
        snapshot["executor_ok"] = await asyncio.wait_for(
            asyncio.to_thread(lambda: "ok"), timeout=2.0)
        snapshot["executor_s"] = time.monotonic() - started
        audit.gate.set()
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=15)
        return ipc, snapshot

    ipc, snap = asyncio.run(scenario())
    accepted = 40 - snap["busy"]
    assert accepted <= CAPACITY, f"{accepted} requests admitted (capacity {CAPACITY})"
    assert snap["busy"] >= 40 - CAPACITY
    assert snap["max_refusal_delay"] < 0.05                    # prompt, correlated refusal
    assert len(snap["busy_ids"]) == len(set(snap["busy_ids"])) == snap["busy"]
    assert snap["results_before_release"] == 0                 # no data before the audit
    assert snap["audit_entered"] <= CAPACITY and snap["audit_max_inside"] <= 1
    assert snap["in_flight"] == accepted
    assert snap["monitoring_s"] < 0.25 and snap["executor_ok"] == "ok"
    assert snap["executor_s"] < 0.25
    # after release: every admitted request settled with its own result and audit row
    results = ipc.replies("expert_search_events_result")
    assert len(results) == accepted and audit.rows() == accepted
    result_ids = {s[3]["request_id"] for s in results}
    assert result_ids.isdisjoint(snap["busy_ids"])
    assert result_ids | set(snap["busy_ids"]) == {f"q{i}" for i in range(40)}
    assert service.in_flight() == 0
    # capacity is reusable for a later healthy search
    later = FakeIpc()
    asyncio.run(_dispatch(_search(time.time(), "after"), store, later, "c-late", service))
    assert [s[2] for s in later.sent] == ["expert_search_events_result"]
    assert len(later.sent[0][3]["events"]) == 1


def test_r1_no_result_is_released_before_its_audit_succeeds(store, services):
    service = _service(store, services, timeout_s=5)
    audit = GatedAudit(store)

    async def scenario():
        ipc = FakeIpc()
        task = asyncio.create_task(_dispatch(_search(time.time(), "r1"), store, ipc, "c", service))
        assert await _until(lambda: audit.entered == 1)
        await asyncio.sleep(0.1)
        before = list(ipc.sent)
        audit.gate.set()
        await task
        return before, ipc.sent

    before, after = asyncio.run(scenario())
    assert before == []
    assert [s[2] for s in after] == ["expert_search_events_result"]
    assert audit.rows() == 1


# ===================================================================== S5-R2


def test_r2_case_a_shutdown_is_not_reported_clean_while_an_audit_is_pending(store, services):
    service = _service(store, services, timeout_s=0.5)
    audit = GatedAudit(store)

    async def scenario():
        ipc = FakeIpc()
        task = asyncio.create_task(_dispatch(_search(time.time(), "a1"), store, ipc, "c", service))
        assert await _until(lambda: audit.entered == 1)      # SQL done, audit held
        clean = await service.aclose()
        pending = not task.done()
        audit.gate.set()
        if hasattr(service, "wait_closed"):
            await asyncio.wait_for(service.wait_closed(), timeout=10)
        await asyncio.wait_for(task, timeout=10)
        return clean, pending, ipc.sent

    clean, pending, sent = asyncio.run(scenario())
    assert pending                                   # the handler was still auditing...
    assert not clean, "aclose() reported a clean stop while a mandatory audit was pending"
    if hasattr(clean, "store_safe_to_close"):        # Round 2: a distinguishable outcome
        assert clean.audit_phase == "writing" and not clean.store_safe_to_close
    assert [s[2] for s in sent] == ["expert_search_events_result"]   # ...and it completed
    assert audit.rows() == 1
    assert service.closed and not service.alive
    assert service.stats["connections_closed"] == service.stats["connections_opened"] == 1


def test_r2_case_b_stop_is_not_trapped_behind_a_saturated_executor(store, services):
    service = _service(store, services, timeout_s=0.05)
    audit = GatedAudit(store)
    blocker = threading.Event()
    now = time.time()

    async def scenario():
        loop = asyncio.get_running_loop()
        ipc = FakeIpc()
        tasks = [asyncio.create_task(_dispatch(_search(now, f"b{i}"), store, ipc, f"c{i}",
                                               service)) for i in range(40)]
        # Fill the shared default executor with unrelated blocked work as well.
        filler = [loop.run_in_executor(None, blocker.wait, GATE_LIMIT_S) for _ in range(40)]
        assert await _until(lambda: audit.entered >= 1)
        await asyncio.sleep(0.1)
        ticks = []

        async def beat():
            for _ in range(60):
                ticks.append(time.monotonic())
                await asyncio.sleep(0.01)

        heartbeat = asyncio.create_task(beat())
        closing = asyncio.create_task(service.aclose())
        stopped = await _until(lambda: not _sql_thread_alive(), limit_s=1.0)
        await heartbeat
        audit.gate.set()
        blocker.set()
        clean = await asyncio.wait_for(closing, timeout=10)
        if not clean and hasattr(service, "wait_closed"):
            await asyncio.wait_for(service.wait_closed(), timeout=10)
        await asyncio.wait_for(asyncio.gather(*tasks), timeout=10)
        await asyncio.gather(*filler)
        return stopped, max(b - a for a, b in zip(ticks, ticks[1:], strict=False)), ipc

    stopped, gap, ipc = asyncio.run(scenario())
    assert stopped, "the SQL worker was still alive 1 s after stop was requested"
    assert gap < 0.25
    accepted = 40 - len(ipc.replies("command_error", "query_busy"))
    assert accepted <= CAPACITY
    assert len(ipc.replies("expert_search_events_result")) == audit.rows()
    assert service.closed and service.in_flight() == 0


def test_r2_case_c_active_sql_and_queued_work_settle_without_running(big_db, services):
    service = _service(big_db, services, timeout_s=30)
    ran: list[str] = []
    original_search = None

    async def scenario():
        nonlocal original_search
        ipc = FakeIpc()
        expensive = {"cmd": "expert_search_events", "request_id": "active",
                     "start_time": 999_999.0, "end_time": 1_004_000.0,
                     "filters": {"pid": 2**31 - 1}}
        active = asyncio.create_task(_dispatch(expensive, big_db, ipc, "c0", service))
        await asyncio.sleep(0.05)
        from shield.evidence import queries as queries_module

        original_search = queries_module.EvidenceQueries.search_events

        def recording(self, **kw):
            ran.append(kw.get("cursor", ""))
            return original_search(self, **kw)

        queries_module.EvidenceQueries.search_events = recording
        try:
            queued = [asyncio.create_task(_dispatch(
                {**expensive, "request_id": f"queued{i}"}, big_db, ipc, f"c{i + 1}", service))
                for i in range(3)]
            await asyncio.sleep(0.02)
            started = time.monotonic()
            clean = await service.aclose()
            took = time.monotonic() - started
            await asyncio.wait_for(asyncio.gather(active, *queued), timeout=10)
        finally:
            queries_module.EvidenceQueries.search_events = original_search
        return clean, took, ipc

    rows_before = big_db.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id LIKE 'expert_%'").fetchone()[0]
    clean, took, ipc = asyncio.run(scenario())
    assert clean and took < 1.0
    assert ran == []                                   # queued work never ran
    errors = {s[3]["request_id"]: s[3]["error"] for s in ipc.replies("command_error")}
    assert errors == {"active": "query_cancelled", "queued0": "query_cancelled",
                      "queued1": "query_cancelled", "queued2": "query_cancelled"}
    assert ipc.replies("expert_search_events_result") == []
    assert big_db.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id LIKE 'expert_%'").fetchone()[0] == rows_before
    assert service.stats["connections_closed"] == service.stats["connections_opened"] == 1
    assert not service.alive


def test_r2_case_d_a_cancelled_handler_cannot_skip_the_audit_of_evidence_already_read(
        big_db, services):
    """The handler is cancelled while its SQL runs; the read completes anyway,
    so its mandatory audit must still be written (and owned until shutdown)."""
    service = _service(big_db, services, timeout_s=30)
    rows_before = big_db.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id LIKE 'expert_%'").fetchone()[0]

    async def scenario():
        ipc = FakeIpc()
        task = asyncio.create_task(_dispatch(
            {"cmd": "expert_search_events", "request_id": "d1", "start_time": 999_999.0,
             "end_time": 1_004_000.0, "filters": {"pid": 2**31 - 1}}, big_db, ipc, "c", service))
        await asyncio.sleep(0.05)                       # SQL is running now
        task.cancel()                                   # client gone / handler cancelled
        await asyncio.gather(task, return_exceptions=True)
        # Let the read finish (an interrupted read reads nothing and owes no audit).
        assert await _until(lambda: service.stats["completed"] >= 1, limit_s=10)
        clean = await service.aclose()                  # shutdown waits for the owed audit
        if not clean and hasattr(service, "wait_closed"):
            await asyncio.wait_for(service.wait_closed(), timeout=10)
        return ipc.sent

    sent = asyncio.run(scenario())
    assert sent == []                                   # nothing released to a cancelled handler
    rows_after = big_db.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id LIKE 'expert_%'").fetchone()[0]
    assert rows_after == rows_before + 1, "evidence was read but its mandatory audit is missing"
    assert service.closed and service.in_flight() == 0


@pytest.mark.parametrize("error,reply", [
    (sqlite3.OperationalError("disk I/O error at /var/lib/shield/shield.db"), "audit_failed"),
])
def test_r2_case_e_audit_failure_is_truthful_releases_capacity_and_shuts_down_clean(
        store, services, error, reply):
    service = _service(store, services, timeout_s=5)
    audit = GatedAudit(store, fail_with=error)
    audit.gate.set()
    now = time.time()

    async def scenario():
        ipc = FakeIpc()
        await asyncio.gather(*[_dispatch(_search(now, f"e{i}"), store, ipc, f"c{i}", service)
                               for i in range(CAPACITY)])
        return ipc

    ipc = asyncio.run(scenario())
    assert {s[3]["error"] for s in ipc.sent} == {reply}
    assert len(ipc.sent) == CAPACITY and ipc.replies("expert_search_events_result") == []
    assert "shield.db" not in json.dumps([s[3] for s in ipc.sent])
    assert service.in_flight() == 0                     # capacity released on failure
    audit.fail_with = None                              # persistence recovers
    healthy = FakeIpc()
    asyncio.run(_dispatch(_search(time.time(), "ok"), store, healthy, "c-ok", service))
    assert [s[2] for s in healthy.sent] == ["expert_search_events_result"]
    assert asyncio.run(service.aclose()) and not service.alive


def test_r2_case_e_a_programming_error_in_the_audit_is_not_swallowed(store, services):
    service = _service(store, services, timeout_s=5)
    audit = GatedAudit(store, fail_with=RuntimeError("bug in audit path"))
    audit.gate.set()
    with pytest.raises(RuntimeError, match="bug in audit path"):
        asyncio.run(_dispatch(_search(time.time(), "p1"), store, FakeIpc(), "c", service))
    assert service.in_flight() == 0
    assert asyncio.run(service.aclose()) and not service.alive


def test_r2_agent_never_closes_the_store_before_the_query_service_has_settled():
    import ast
    import inspect

    from shield.agent import __main__ as agent

    source = inspect.getsource(agent)
    tree = ast.parse(source)
    main = next(n for n in ast.walk(tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async")
    body = ast.get_source_segment(source, main)
    settle = body.index("report = await settle_query_service(query_service)")
    guard = body.index("if report.store_safe_to_close:")
    assert settle < body.index("await ipc.close()") < guard < body.index("store.close()")
    helper = inspect.getsource(agent.settle_query_service)
    assert helper.index("await query_service.aclose()") < helper.index(
        "await query_service.wait_until_store_safe()")
