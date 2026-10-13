"""Sprint 5 remediation round 2 — S5-R2 (bounded audit wait for the Store
process lock; distinguishable shutdown outcomes) and S5-R3 (exception-safe
two-thread startup).

Real `handle_command` / real `InvestigationQueryService`, real disposable WAL
Store, fake IPC. Every stall is finite (`threading.Event` waits with a limit)
and every gate/holder is released in a `finally`. Constants are shortened with
`raising=False`, so the same tests run against Round 1 (where the bounded-wait
names do not exist).
"""

from __future__ import annotations

import asyncio
import json
import threading
import time

import pytest

import shield.evidence.query_service as qs
from shield.agent.store import Store
from shield.evidence.query_service import (
    QUERY_QUEUE_LIMIT,
    InvestigationQueryService,
    QueryCancelled,
    read_only_connector,
)

CAPACITY = 1 + QUERY_QUEUE_LIMIT
LOCK_TIMEOUT = 0.3
LIMIT_S = 10.0


class FakeIpc:
    def __init__(self) -> None:
        self.t0 = time.monotonic()
        self.sent: list[tuple[float, str, dict]] = []

    async def send_to(self, client_id, msg_type, data):
        self.sent.append((time.monotonic() - self.t0, msg_type, dict(data)))
        return True

    def kinds(self):
        return [(m, d.get("error")) for _t, m, d in self.sent]


class FakeMonitoring:
    class _State:
        def to_dict(self):
            return {}

    def state(self):
        return self._State()


class LockHolder:
    """Another thread holding the Store's process lock (as ingest/backup do)."""

    def __init__(self, store) -> None:
        self.store = store
        self.held = threading.Event()
        self.release = threading.Event()
        self.thread = threading.Thread(target=self._run, name="test-lock-holder")

    def _run(self) -> None:
        with self.store.conn:
            self.held.set()
            self.release.wait(LIMIT_S)

    def __enter__(self):
        self.thread.start()
        assert self.held.wait(5)
        return self

    def __exit__(self, *exc):
        self.release.set()
        self.thread.join(LIMIT_S)

    @property
    def holding(self) -> bool:
        return self.thread.is_alive() and not self.release.is_set()


class GatedWrite:
    """Holds the real audit write INSIDE the Store lock (an active writer)."""

    def __init__(self, store) -> None:
        self.original = store.add_audit_log
        self.gate = threading.Event()
        self.entered = threading.Event()
        store.add_audit_log = self

    def __call__(self, *args, **kwargs):
        self.entered.set()
        assert self.gate.wait(LIMIT_S)
        return self.original(*args, **kwargs)


@pytest.fixture(autouse=True)
def short_constants(monkeypatch):
    monkeypatch.setattr(qs, "AUDIT_LOCK_TIMEOUT_S", LOCK_TIMEOUT, raising=False)
    monkeypatch.setattr(qs, "AUDIT_GRACE_S", 0.2, raising=False)


@pytest.fixture
def store(tmp_path):
    store = Store(tmp_path / "shutdown.db", allow_migration=True)
    store.conn.execute(
        "INSERT INTO events (ts, source, kind, data, origin, trust) VALUES (?,?,?,?,?,?)",
        (time.time() - 10, "journal", "ssh_login", json.dumps({"pid": 5}), "local",
         "authenticated"))
    store.conn.commit()
    return store


@pytest.fixture
def services():
    created: list[InvestigationQueryService] = []
    yield created
    for service in created:
        service.close(join_timeout_s=5)
        auditor = getattr(service, "_auditor", None)
        if auditor is not None and auditor.is_alive():      # Round 1 strands it (S5-R3)
            service._audit_jobs.put(None)
            auditor.join(5)


def _service(store, services, **options):
    service = InvestigationQueryService(read_only_connector(store.path), **options)
    services.append(service)
    return service


def _search(request_id):
    now = time.time()
    return {"cmd": "expert_search_events", "request_id": request_id,
            "start_time": now - 60, "end_time": now + 1}


async def _dispatch(msg, store, ipc, client, service):
    from shield.agent.__main__ import handle_command

    await handle_command({**msg, "_peer": {"client_id": client, "uid": 1, "pid": 2}},
                         store, None, None, None, ipc, None, None, None, {},
                         FakeMonitoring(), None, None, {}, query_service=service)


def _audit_rows(store):
    return store.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id LIKE 'expert_%'").fetchone()[0]


async def _until(predicate, limit_s=5.0):
    deadline = time.monotonic() + limit_s
    while not predicate() and time.monotonic() < deadline:
        await asyncio.sleep(0.01)
    return predicate()


# ============================================ S5-R2: bounded Store-lock wait


def test_r2_audit_lock_wait_times_out_without_releasing_the_holder(store, services):
    """1-6: lock held beyond the deadline; truthful failure while STILL held;
    no data; no write afterwards; capacity released once; later success."""
    service = _service(store, services, timeout_s=5)
    with LockHolder(store) as holder:
        async def scenario():
            ipc = FakeIpc()
            ticks: list[float] = []

            async def beat():
                while len(ticks) < 200:
                    ticks.append(time.monotonic())
                    await asyncio.sleep(0.01)
                    if ipc.sent:
                        break

            heartbeat = asyncio.create_task(beat())
            await asyncio.wait_for(_dispatch(_search("lock1"), store, ipc, "c", service),
                                   timeout=3.0)
            await heartbeat
            return ipc, ticks

        ipc, ticks = asyncio.run(scenario())
        assert holder.holding                                   # never released for the test
        assert ipc.kinds() == [("command_error", "audit_failed")]
        assert ipc.sent[0][2]["request_id"] == "lock1"
        assert ipc.sent[0][0] < LOCK_TIMEOUT + 1.0
        assert max(b - a for a, b in zip(ticks, ticks[1:], strict=False)) < 0.25  # loop alive
        assert service.in_flight() == 0                         # released exactly once
        assert service.stats["audit_lock_timeouts"] == 1
    assert _audit_rows(store) == 0                              # nothing written afterwards
    later = FakeIpc()
    asyncio.run(_dispatch(_search("ok"), store, later, "c", service))
    assert later.kinds() == [("expert_search_events_result", None)]
    assert _audit_rows(store) == 1 and service.in_flight() == 0


def test_r2_shutdown_while_audits_wait_for_the_lock_is_bounded_and_clean(store, services):
    """7 + 12: nine admitted requests, every audit waiting on a held Store lock.
    Shutdown gives them ONE shared deadline: clean, bounded, while still held."""
    service = _service(store, services, timeout_s=5)
    with LockHolder(store) as holder:
        async def scenario():
            ipc = FakeIpc()
            tasks = [asyncio.create_task(_dispatch(_search(f"s{i}"), store, ipc, f"c{i}",
                                                   service)) for i in range(20)]
            assert await _until(lambda: service.stats["completed"] >= CAPACITY)
            started = time.monotonic()
            report = await service.aclose()
            took = time.monotonic() - started
            await asyncio.wait_for(asyncio.gather(*tasks), timeout=5)
            return ipc, report, took

        ipc, report, took = asyncio.run(scenario())
        assert holder.holding
        assert report, f"shutdown not clean although no writer was active: {report}"
        assert took < LOCK_TIMEOUT + 1.0, f"{took:.2f}s: not one shared lock deadline"
        kinds = ipc.kinds()
        assert kinds.count(("command_error", "audit_failed")) == CAPACITY
        assert kinds.count(("command_error", "query_busy")) == 20 - CAPACITY
        assert ("expert_search_events_result", None) not in kinds
        assert service.in_flight() == 0 and not service.alive
    assert _audit_rows(store) == 0


def test_r2_shutdown_with_an_audit_already_writing_is_distinguishable(store, services):
    """8: an audit that already holds the Store lock is not cut; the outcome
    says so, and the Store is reported unsafe to close until it finishes."""
    service = _service(store, services, timeout_s=0.2)
    write = GatedWrite(store)
    try:
        async def scenario():
            ipc = FakeIpc()
            task = asyncio.create_task(_dispatch(_search("w1"), store, ipc, "c", service))
            assert await _until(write.entered.is_set)
            report = await service.aclose()
            write.gate.set()
            settled = await asyncio.wait_for(service.wait_until_store_safe(), timeout=5)
            await asyncio.wait_for(task, timeout=5)
            return ipc, report, settled

        ipc, report, settled = asyncio.run(scenario())
    finally:
        write.gate.set()
    assert not report and report.audit_phase == "writing"
    assert report.audit_thread_alive and not report.store_safe_to_close
    assert not report.sql_thread_alive and report.in_flight == 1
    assert settled.clean and settled.store_safe_to_close and settled.in_flight == 0
    assert ipc.kinds() == [("expert_search_events_result", None)]   # the write completed
    assert _audit_rows(store) == 1


def test_r2_a_cancelled_handler_during_a_lock_wait_settles_its_obligation(store, services):
    """13: the handler goes away while its audit waits for the lock; the audit
    still settles (truthfully failing at its deadline), with no later write."""
    service = _service(store, services, timeout_s=5)
    with LockHolder(store):
        async def scenario():
            ipc = FakeIpc()
            task = asyncio.create_task(_dispatch(_search("x1"), store, ipc, "c", service))
            assert await _until(lambda: service.stats["completed"] == 1)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            assert await _until(lambda: service.in_flight() == 0, limit_s=LOCK_TIMEOUT + 2)
            return ipc

        ipc = asyncio.run(scenario())
        assert ipc.sent == []
        assert service.stats["audit_failed"] == 1
    assert _audit_rows(store) == 0
    assert asyncio.run(service.aclose())


# ============================================ S5-R3: exception-safe startup


class _Boom(RuntimeError):
    pass


def _fail_start(thread):
    def start():
        raise _Boom("can't start new thread")
    thread.start = start


@pytest.mark.parametrize("which", ["audit", "sql"])
def test_r3_a_thread_that_cannot_start_leaves_nothing_behind(store, services, which):
    """9 + 10: Case A (audit thread) and Case B (SQL thread after the audit
    thread started)."""
    service = _service(store, services, timeout_s=1)
    _fail_start(service._auditor if which == "audit" else service._worker)
    with pytest.raises(_Boom, match="can't start new thread"):     # original error
        service.submit("t", lambda q: q.search_events(start_time=0, end_time=1))
    deadline = time.monotonic() + 3
    while service.alive and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not service._worker.is_alive() and not service._auditor.is_alive()
    assert service.in_flight() == 0 and service.pending() == 0
    with pytest.raises(QueryCancelled):                              # stays stopped
        service.submit("t", lambda q: "later")
    report = service.close(join_timeout_s=2)
    assert report and service.close(join_timeout_s=2)                # idempotent
    assert service.stats["connections_opened"] == service.stats["connections_closed"] == 0
    fresh = _service(store, services, timeout_s=1)                   # a new instance works
    value, _audit = fresh.submit("t", lambda q: q.search_events(
        start_time=time.time() - 60, end_time=time.time() + 1)).result(5)
    assert len(value["events"]) == 1
    assert fresh.close(join_timeout_s=5)


def test_r3_both_threads_start_and_stop_once(store, services):
    """Case C: normal start; one stop marker each; repeated close is safe."""
    service = _service(store, services, timeout_s=1)
    value, _ = service.submit("t", lambda q: q.search_events(
        start_time=time.time() - 60, end_time=time.time() + 1)).result(5)
    assert len(value["events"]) == 1
    first = service.close(join_timeout_s=5)
    assert first and service.close(join_timeout_s=5) and service.close(join_timeout_s=5)
    assert service.stats["connections_opened"] == service.stats["connections_closed"] == 1


def _race_once(service) -> list[str]:
    """One submit racing one stop on a fresh service; returns problems found."""
    barrier = threading.Barrier(2)
    futures: list = []
    errors: list[BaseException] = []

    def submitter():
        barrier.wait()
        try:
            futures.append(service.submit("t", lambda q: q.search_events(
                start_time=time.time() - 60, end_time=time.time() + 1)))
        except QueryCancelled:
            pass
        except BaseException as exc:  # noqa: BLE001 — recorded and asserted by the caller
            errors.append(exc)

    def stopper():
        barrier.wait()
        if hasattr(service, "signal_stop"):
            service.signal_stop()
        else:
            service.close(0)

    threads = [threading.Thread(target=submitter), threading.Thread(target=stopper)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    report = service.close(join_timeout_s=5)
    problems = [f"future left pending: {f!r}" for f in futures if not f.done()]
    if errors:
        problems.append(repr(errors))
    if not report or service.alive or service.in_flight():
        problems.append(f"{report!r} in_flight={service.in_flight()}")
    return problems


def test_r3_startup_racing_shutdown_never_strands_anything(store, services):
    """11 / Case D: submit and stop race on fresh services, many times."""
    failures: list[str] = []
    for round_ in range(40):
        failures += [f"round {round_}: {p}"
                     for p in _race_once(_service(store, services, timeout_s=1))]
    assert failures == []
