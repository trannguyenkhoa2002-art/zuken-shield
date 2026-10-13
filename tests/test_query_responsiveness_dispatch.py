"""Sprint 5 — investigation queries must not stall the agent's event loop.

Exercises the REAL dispatch function (`shield.agent.__main__.handle_command`)
on a disposable WAL Store, with a fake IPC server and an asyncio heartbeat.
The query service is passed only when the code under test supports it
(`query_service` parameter); on the Sprint 4 base the old synchronous path runs
unchanged, so these tests reproduce the baseline behaviour rather than failing
on a missing name.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import threading
import time

import pytest

from shield.agent.store import Store

GAP_LIMIT_S = 0.25          # heartbeat interval is 10 ms


class FakeIpc:
    def __init__(self, t0: float) -> None:
        self.t0 = t0
        self.sent: list[tuple[float, str, str, dict]] = []

    async def send_to(self, client_id, msg_type, data):
        self.sent.append((time.monotonic() - self.t0, client_id, msg_type, data))
        return True


class FakeMonitoring:
    class _State:
        def to_dict(self):
            return {"paused": []}

    def state(self):
        return self._State()


def _query_kwargs(store, **options):
    from shield.agent.__main__ import handle_command

    if "query_service" not in inspect.signature(handle_command).parameters:
        return {}, None
    from shield.evidence.query_service import InvestigationQueryService, read_only_connector

    service = InvestigationQueryService(read_only_connector(store.path), **options)
    service.start()
    return {"query_service": service}, service


async def _dispatch(msg, store, ipc, client, **kwargs):
    from shield.agent.__main__ import handle_command

    await handle_command({**msg, "_peer": {"client_id": client, "uid": 1, "pid": 2}},
                         store, None, None, None, ipc, None, None, None, {},
                         FakeMonitoring(), None, None, {}, **kwargs)


async def _heartbeat(ticks: list[float], stop: asyncio.Event) -> None:
    while not stop.is_set():
        ticks.append(time.monotonic())
        await asyncio.sleep(0.01)


def _max_gap(ticks: list[float]) -> float:
    return max((b - a for a, b in zip(ticks, ticks[1:], strict=False)), default=0.0)


def _bulk_insert(store, rows):
    with store.conn:
        store.conn.executemany(
            "INSERT INTO events (ts, source, kind, data, origin, trust) VALUES (?,?,?,?,?,?)", rows)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "dispatch.db", allow_migration=True)


@pytest.fixture(scope="module")
def big_store(tmp_path_factory):
    """400 000 events in one window: a JSON filter that matches nothing has to
    evaluate `json_extract` on every row — real SQLite work, no sleeps."""
    store = Store(tmp_path_factory.mktemp("big") / "big.db", allow_migration=True)
    _bulk_insert(store, [(1_000_000.0 + i * 0.01, "journal", "ssh_login",
                          json.dumps({"pid": i, "message": "x" * 40}), "local", "authenticated")
                         for i in range(400_000)])
    return store


# --- 1. Store lock held by another thread (ingest / backup do this) -------------


def test_a_query_waiting_on_the_store_lock_does_not_freeze_the_loop(store):
    """Baseline: the query ran on the loop thread through the shared Store
    connection, so the loop waited for the Store lock held by another thread."""
    now = time.time()
    store.conn.execute(
        "INSERT INTO events (ts, source, kind, data, origin, trust) VALUES (?,?,?,?,?,?)",
        (now - 10, "journal", "ssh_login", json.dumps({"pid": 5}), "local", "authenticated"))
    store.conn.commit()
    kwargs, service = _query_kwargs(store)
    held = threading.Event()

    def hold_store_lock():
        with store.conn:                       # a long write transaction
            store.conn.execute("INSERT INTO baseline (key, value, set_ts) VALUES ('s5', 'x', 0)")
            held.set()
            time.sleep(1.0)

    async def scenario():
        t0 = time.monotonic()
        ipc = FakeIpc(t0)
        ticks: list[float] = []
        stop = asyncio.Event()
        beat = asyncio.create_task(_heartbeat(ticks, stop))
        holder = threading.Thread(target=hold_store_lock)
        holder.start()
        held.wait()
        query = asyncio.create_task(_dispatch(
            {"cmd": "expert_search_events", "request_id": "q1",
             "start_time": now - 60, "end_time": now + 1}, store, ipc, "A", **kwargs))
        await asyncio.sleep(0.05)
        light = asyncio.create_task(_dispatch(
            {"cmd": "monitoring_status_now", "request_id": "m1"}, store, ipc, "B"))
        await light
        await query
        await asyncio.sleep(0.03)
        stop.set()
        await beat
        holder.join()
        return ipc.sent, ticks

    try:
        sent, ticks = asyncio.run(scenario())
    finally:
        if service is not None:
            assert service.close()
    light = [s for s in sent if s[1] == "B"]
    result = [s for s in sent if s[1] == "A"]
    assert light and light[0][2] == "monitoring_state"
    assert light[0][0] < GAP_LIMIT_S + 0.05, f"unrelated request served at {light[0][0]:.3f}s"
    assert _max_gap(ticks) < GAP_LIMIT_S, f"event loop stalled {_max_gap(ticks):.3f}s"
    assert [s[2] for s in result] == ["expert_search_events_result"]   # still a real result
    assert len(result[0][3]["events"]) == 1


# --- 2. Expensive SQL actively executing ---------------------------------------


def test_an_expensive_query_executes_while_the_loop_keeps_running(big_store):
    kwargs, service = _query_kwargs(big_store, timeout_s=30.0)

    async def scenario():
        t0 = time.monotonic()
        ipc = FakeIpc(t0)
        ticks: list[float] = []
        stop = asyncio.Event()
        beat = asyncio.create_task(_heartbeat(ticks, stop))
        await asyncio.sleep(0.03)
        started = time.monotonic()
        await _dispatch({"cmd": "expert_search_events", "request_id": "big",
                         "start_time": 999_999.0, "end_time": 1_004_000.0,
                         "filters": {"pid": 2**31 - 1}}, big_store, ipc, "A", **kwargs)
        finished = time.monotonic()
        took = finished - started
        await asyncio.sleep(0.03)            # let the heartbeat record post-query ticks
        stop.set()
        await beat
        return ipc.sent, sorted(ticks + [finished]), took

    try:
        sent, ticks, took = asyncio.run(scenario())
    finally:
        if service is not None:
            assert service.close()
    assert [s[2] for s in sent] == ["expert_search_events_result"]
    assert sent[0][3]["events"] == []                    # genuinely no match, query completed
    assert took > 0.15, f"fixture too fast to be meaningful on this host ({took:.3f}s)"
    assert _max_gap(ticks) < min(GAP_LIMIT_S, took / 2), (
        f"event loop stalled {_max_gap(ticks):.3f}s during a {took:.3f}s query")
