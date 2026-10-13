"""Sprint 5 — the investigation query service: real SQLite interruption,
bounded backlog, connection ownership, read-only access, shutdown.

Disposable WAL databases only (`tmp_path`). New API: these tests do not exist
for the Sprint 4 base (see the dispatch module for the baseline comparison).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import threading
import time

import pytest

from shield.agent.store import Store
from shield.common.models import Event, new_event_id
from shield.evidence.queries import QueryTimeout
from shield.evidence.query_service import (
    ERROR_BUSY,
    ERROR_CANCELLED,
    ERROR_TIMEOUT,
    QUERY_QUEUE_LIMIT,
    InvestigationQueryService,
    QueryBusy,
    QueryCancelled,
    read_only_connector,
)


def _bulk_insert(store, rows):
    with store.conn:
        store.conn.executemany(
            "INSERT INTO events (ts, source, kind, data, origin, trust) VALUES (?,?,?,?,?,?)", rows)


@pytest.fixture(scope="module")
def big_db(tmp_path_factory):
    store = Store(tmp_path_factory.mktemp("big") / "big.db", allow_migration=True)
    _bulk_insert(store, [(1_000_000.0 + i * 0.01, "journal", "ssh_login",
                          json.dumps({"pid": i, "message": "x" * 40}), "local", "authenticated")
                         for i in range(400_000)])
    return store


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "svc.db", allow_migration=True)


@pytest.fixture(autouse=True)
def close_every_service(monkeypatch):
    """A failing assertion must not leave a worker thread behind."""
    created: list[InvestigationQueryService] = []
    original = InvestigationQueryService.__init__

    def tracking(self, *args, **kwargs):
        original(self, *args, **kwargs)
        created.append(self)

    monkeypatch.setattr(InvestigationQueryService, "__init__", tracking)
    yield created
    for service in created:
        service.close(join_timeout_s=5)


def _expensive(queries):
    return queries.search_events(start_time=999_999.0, end_time=1_004_000.0,
                                 filters={"pid": 2**31 - 1}, limit=100)


def _service(store, **options):
    service = InvestigationQueryService(read_only_connector(store.path), **options)
    service.start()
    return service


def _result(future, timeout=30):
    return future.result(timeout=timeout)


# ------------------------------------------------- C. timeout / interruption


def test_an_active_sql_statement_is_interrupted_at_its_budget(big_db):
    full = _service(big_db, timeout_s=30)
    started = time.monotonic()
    value, audit = _result(full.submit("t", _expensive))
    uninterrupted = time.monotonic() - started
    assert value["events"] == [] and audit["query"] == "search_events" and not audit["error"]
    assert full.close()
    assert uninterrupted > 0.15, f"fixture too fast here ({uninterrupted:.3f}s)"

    budget = 0.05
    bounded = _service(big_db, timeout_s=budget)
    started = time.monotonic()
    with pytest.raises(QueryTimeout, match=ERROR_TIMEOUT):
        _result(bounded.submit("t", _expensive))
    stopped_after = time.monotonic() - started
    # Stopped INSIDE the statement: far sooner than running it to the end.
    assert stopped_after < budget + 0.1 and stopped_after < uninterrupted / 2
    assert bounded.stats["timed_out"] == 1 and bounded.alive
    # The worker and its connection stay usable for the next, healthy query.
    from shield.evidence.queries import EvidenceQueries

    scope = {"start_time": 1_000_000.0, "end_time": 1_000_000.5, "limit": 5}
    value, _audit = _result(bounded.submit("t", lambda q: q.search_events(**scope)))
    assert value == EvidenceQueries(big_db.conn).search_events(**scope)
    assert len(value["events"]) == 5
    assert bounded.stats["connections_opened"] == 1
    assert bounded.close() and bounded.stats["connections_closed"] == 1


def test_a_timeout_is_never_a_successful_empty_page_through_dispatch(big_db):
    from shield.agent.__main__ import handle_command

    sent = []

    class Ipc:
        async def send_to(self, client_id, msg_type, data):
            sent.append((msg_type, data))

    service = _service(big_db, timeout_s=0.05)
    try:
        asyncio.run(handle_command(
            {"cmd": "expert_search_events", "request_id": "slow", "start_time": 999_999.0,
             "end_time": 1_004_000.0, "filters": {"pid": 2**31 - 1},
             "_peer": {"client_id": "c", "uid": 1, "pid": 2}},
            big_db, None, None, None, Ipc(), None, None, None, {}, None, None, None, {},
            query_service=service))
    finally:
        assert service.close()
    assert sent == [("command_error", {"cmd": "expert_search_events", "error": ERROR_TIMEOUT,
                                       "request_id": "slow"})]


# ------------------------------------------------------- D. backpressure


def _blocking_job(gate: threading.Event, entered: threading.Event):
    def work(_queries):
        entered.set()
        gate.wait(10)
        return "done"
    return work


def test_the_backlog_is_bounded_and_overflow_is_refused_immediately(store):
    service = _service(store, timeout_s=5, queue_limit=2)
    gate, entered = threading.Event(), threading.Event()
    running = service.submit("t", _blocking_job(gate, entered))
    assert entered.wait(5)
    queued = [service.submit("t", lambda q: "q1"), service.submit("t", lambda q: "q2")]
    assert service.pending() == 2
    started = time.monotonic()
    with pytest.raises(QueryBusy, match=ERROR_BUSY):
        service.submit("t", lambda q: "overflow")
    assert time.monotonic() - started < 0.05                 # refused, not queued
    assert service.stats["rejected"] == 1 and service.pending() == 2
    gate.set()
    assert [_result(f)[0] for f in [running, *queued]] == ["done", "q1", "q2"]
    assert service.pending() == 0
    assert service.stats["connections_opened"] == 1          # one connection under load
    assert service.close()


def test_default_backlog_limit_and_busy_reply_through_dispatch(store):
    from shield.agent.__main__ import handle_command

    assert QUERY_QUEUE_LIMIT == 8
    service = _service(store, timeout_s=5, queue_limit=0)
    gate, entered = threading.Event(), threading.Event()
    running = service.submit("t", _blocking_job(gate, entered))
    assert entered.wait(5)
    sent = []

    class Ipc:
        async def send_to(self, client_id, msg_type, data):
            sent.append((msg_type, data))

    now = time.time()
    try:
        asyncio.run(handle_command(
            {"cmd": "expert_search_events", "request_id": "b1", "start_time": now - 60,
             "end_time": now, "_peer": {"client_id": "c", "uid": 1, "pid": 2}},
            store, None, None, None, Ipc(), None, None, None, {}, None, None, None, {},
            query_service=service))
    finally:
        gate.set()
        _result(running)
        assert service.close()
    assert sent == [("command_error", {"cmd": "expert_search_events", "error": ERROR_BUSY,
                                       "request_id": "b1"})]


def test_a_caller_that_stops_waiting_drops_its_queued_job_but_not_a_running_one(store):
    service = _service(store, timeout_s=5)
    gate, entered = threading.Event(), threading.Event()
    running = service.submit("t", _blocking_job(gate, entered))
    assert entered.wait(5)
    ran = []
    queued = service.submit("t", lambda q: ran.append("queued") or "x")
    assert queued.cancel()                    # still waiting: it will not run
    assert not running.cancel()               # already running: cannot be cancelled
    gate.set()
    assert _result(running)[0] == "done"
    assert service.close()
    assert ran == [] and service.stats["cancelled"] >= 1


# ------------------------------------------------- E. SQLite lifecycle


def test_the_connection_is_opened_used_and_closed_by_the_worker_thread_only(store):
    opened_in: list[int] = []
    connector = read_only_connector(store.path)

    def tracking_connect():
        opened_in.append(threading.get_ident())
        return connector()

    service = InvestigationQueryService(tracking_connect, timeout_s=5)
    service.start()
    seen = _result(service.submit("t", lambda q: threading.get_ident()))[0]
    assert opened_in == [seen] and seen != threading.get_ident()
    conn = service._conn
    with pytest.raises(sqlite3.ProgrammingError):          # thread check NOT disabled
        conn.execute("SELECT 1")
    assert service.close()
    assert service._conn is None and service.stats["connections_closed"] == 1
    with pytest.raises(sqlite3.ProgrammingError):          # closed by the worker
        conn.interrupt()


def test_the_worker_connection_cannot_write(store):
    before = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    service = _service(store, timeout_s=5)
    with pytest.raises(sqlite3.OperationalError, match="readonly|query_only|read-only"):
        _result(service.submit("t", lambda q: q.conn.execute(
            "INSERT INTO events (ts, source, kind, data) VALUES (1, 's', 'k', '{}')")))
    assert service.stats["failed"] == 1 and service.alive
    assert service.close()
    assert store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == before


def test_reads_see_new_commits_and_never_block_store_writes(store):
    """WAL: each query is its own short read; Store writes proceed meanwhile."""
    service = _service(store, timeout_s=5)
    gate, entered = threading.Event(), threading.Event()

    def long_read(queries):
        queries.conn.execute("SELECT COUNT(*) FROM events").fetchone()
        entered.set()
        gate.wait(5)
        return queries.search_events(start_time=0.0, end_time=100.0)

    first = service.submit("t", long_read)
    assert entered.wait(5)
    started = time.monotonic()
    event = Event(50.0, "journal", "ssh_login", {"pid": 1}, event_id=new_event_id())
    store.insert_event(event)                               # a real Store write, meanwhile
    assert time.monotonic() - started < 0.5
    gate.set()
    _result(first)
    later = _result(service.submit("t", lambda q: q.search_events(start_time=0.0, end_time=100.0)))
    assert [e["event_id"] for e in later[0]["events"]] == [event.event_id]
    assert service.close()


def test_lock_waiting_is_bounded_by_the_budget(tmp_path):
    """A connection in EXCLUSIVE locking mode keeps every reader out; the worker
    waits at most its budget (busy_timeout), off the event loop."""
    path = tmp_path / "locked.db"
    Store(path, allow_migration=True).close()
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("PRAGMA locking_mode=EXCLUSIVE")
    holder.execute("BEGIN EXCLUSIVE")
    holder.execute("INSERT INTO baseline (key, value, set_ts) VALUES ('lock', 'x', 0)")
    service = InvestigationQueryService(read_only_connector(path), timeout_s=0.3)
    service.start()
    started = time.monotonic()
    try:
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            _result(service.submit("t", lambda q: q.search_events(start_time=0, end_time=1)))
        waited = time.monotonic() - started
        assert 0.2 < waited < 1.0, waited
    finally:
        holder.execute("ROLLBACK")
        holder.close()
        assert service.close()


def test_shutdown_cancels_queued_work_interrupts_the_active_query_and_closes(big_db):
    service = _service(big_db, timeout_s=30)
    active = service.submit("t", _expensive)
    time.sleep(0.05)
    queued = [service.submit("t", lambda q: "never") for _ in range(3)]
    started = time.monotonic()
    assert service.close(join_timeout_s=5)
    assert time.monotonic() - started < 1.0                 # interrupted, not run to the end
    with pytest.raises(QueryCancelled, match=ERROR_CANCELLED):
        _result(active)
    for future in queued:
        with pytest.raises(QueryCancelled):
            _result(future)
    assert not service.alive and service._conn is None
    assert service.stats["connections_closed"] == service.stats["connections_opened"] == 1
    with pytest.raises(QueryCancelled):
        service.submit("t", lambda q: "late")
    assert service.close()                                  # idempotent


def test_closing_a_never_started_service_and_async_close(store):
    service = InvestigationQueryService(read_only_connector(store.path))
    assert service.close() and not service.alive
    other = _service(store)
    assert asyncio.run(other.aclose()) and not other.alive


def test_a_pending_dispatch_during_shutdown_gets_a_named_cancellation(big_db):
    from shield.agent.__main__ import handle_command

    sent = []

    class Ipc:
        async def send_to(self, client_id, msg_type, data):
            sent.append((msg_type, data))

    service = _service(big_db, timeout_s=30)

    async def scenario():
        query = asyncio.create_task(handle_command(
            {"cmd": "expert_search_events", "request_id": "s1", "start_time": 999_999.0,
             "end_time": 1_004_000.0, "filters": {"pid": 2**31 - 1},
             "_peer": {"client_id": "c", "uid": 1, "pid": 2}},
            big_db, None, None, None, Ipc(), None, None, None, {}, None, None, None, {},
            query_service=service))
        await asyncio.sleep(0.05)
        assert await service.aclose()                       # agent shutting down
        await query

    asyncio.run(scenario())
    assert sent == [("command_error", {"cmd": "expert_search_events",
                                       "error": ERROR_CANCELLED, "request_id": "s1"})]


@pytest.mark.parametrize("bad", [None, "relative/shield.db"])
def test_the_connector_never_falls_back_to_a_default_path(bad):
    with pytest.raises(ValueError):
        read_only_connector(bad)


def test_a_missing_database_is_a_failure_and_is_not_created(tmp_path):
    missing = tmp_path / "absent.db"
    service = InvestigationQueryService(read_only_connector(missing), timeout_s=1)
    service.start()
    with pytest.raises(sqlite3.OperationalError):
        _result(service.submit("t", lambda q: q.search_events(start_time=0, end_time=1)))
    with pytest.raises(sqlite3.OperationalError):           # one attempt per job, no retry loop
        _result(service.submit("t", lambda q: q.search_events(start_time=0, end_time=1)))
    assert service.close()
    assert not missing.exists()
    assert service.stats["failed"] == 2 and service.stats["connections_opened"] == 0


# ------------------------------------------------- semantics / integrity


def test_results_match_the_existing_read_path_exactly(store):
    from shield.evidence.queries import EvidenceQueries

    base = 1_700_000_000.0
    for i, (kind, source) in enumerate([("ssh_login", "journal"), ("\ufeffssh_login", " journal "),
                                        ("usb_attach", "kernel"), ("ssh_login", "journal")]):
        store.insert_event(Event(base + (i % 2), source, kind, {"pid": i}, event_id=new_event_id()))
    store.insert_event(Event(0.0, "journal", "ssh_login", {"pid": 9}, event_id=new_event_id()))
    store.insert_event(Event(-1.5, "journal", "ssh_login", {"pid": 8}, event_id=new_event_id()))
    service = _service(store, timeout_s=5)
    scopes = [{"start_time": base - 10, "end_time": base + 10, "kind": "ssh_login"},
              {"start_time": base - 10, "end_time": base + 10, "kind": "\ufeffssh_login",
               "source": " journal "},
              {"start_time": -10.0, "end_time": 10.0},
              {"start_time": base - 10, "end_time": base + 10, "limit": 1}]
    for scope in scopes:
        expected = EvidenceQueries(store.conn).search_events(**scope)
        got = _result(service.submit("t", lambda q, s=scope: q.search_events(**s)))[0]
        assert got == expected, scope
    some = expected["events"][0]["event_id"]
    assert _result(service.submit("t", lambda q: q.get_event(some)))[0] == \
        EvidenceQueries(store.conn).get_event(some)
    assert service.close()


def test_the_service_never_modifies_the_database(big_db):
    path = big_db.path
    big_db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    version = big_db.conn.execute("PRAGMA user_version").fetchone()[0]
    service = _service(big_db, timeout_s=0.05)
    for _ in range(3):
        with pytest.raises(QueryTimeout):
            _result(service.submit("t", _expensive))
    _result(service.submit("t", lambda q: q.search_events(start_time=1_000_000.0,
                                                           end_time=1_000_001.0)))
    assert service.close()
    big_db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    assert big_db.conn.execute("PRAGMA user_version").fetchone()[0] == version


def test_the_agent_wires_one_read_only_service_and_closes_it_before_the_store():
    import ast
    import inspect

    from shield.agent import __main__ as agent

    source = inspect.getsource(agent)
    tree = ast.parse(source)
    main = next(n for n in ast.walk(tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "main_async")
    body = ast.get_source_segment(source, main)
    assert "InvestigationQueryService(read_only_connector(store.path))" in body
    assert "query_service=query_service" in body
    # Round 3: shutdown goes through `settle_query_service` (which calls aclose()).
    settle = body.index("report = await settle_query_service(query_service)")
    assert settle < body.index("await ipc.close()") < body.index("store.close()")
    helper = inspect.getsource(agent.settle_query_service)
    assert "await query_service.aclose()" in helper


def test_an_unclosed_service_does_not_keep_the_process_alive(tmp_path):
    """Error path: the process exits without calling close(). The non-daemon
    worker notices the main thread has finished and stops by itself."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    script = tmp_path / "unclosed.py"
    script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "from shield.agent.store import Store\n"
        "from shield.evidence.query_service import InvestigationQueryService, read_only_connector\n"
        "path = Path(sys.argv[1])\n"
        "Store(path, allow_migration=True).close()\n"
        "service = InvestigationQueryService(read_only_connector(path), timeout_s=1)\n"
        "service.submit('t', lambda q: q.search_events(start_time=0, end_time=1)).result(10)\n"
        "assert service.alive\n"
        "print('exiting without close')\n")
    env = {**os.environ, "PYTHONPATH": str(root)}
    started = time.monotonic()
    done = subprocess.run([sys.executable, str(script), str(tmp_path / "u.db")], env=env,
                          capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stderr
    assert "exiting without close" in done.stdout
    assert time.monotonic() - started < 10
