"""Sprint 1 — Log Explorer reliability (docs/LOG_ARCHITECTURE_V2.md).

Covers S1-01 stable pagination, S1-02 stale-response isolation, S1-03 bounded
history display, S1-04 malformed filters without connection loss, and S1-05
incident truncation visibility.

Every test uses a disposable `tmp_path` store. The IPC test binds an explicit
socket inside `tmp_path`; it never uses the default socket path.
"""

from __future__ import annotations

import ast
import asyncio
import json
import tempfile
import time
from pathlib import Path

import pytest

from shield.agent.store import Store
from shield.common.models import Event, new_event_id
from shield.evidence.queries import EvidenceQueries
from shield.ui.evidence_view import (
    DETAIL_FAILED,
    DETAIL_IDLE,
    DETAIL_NOT_FOUND,
    DETAIL_NOT_SENT,
    DETAIL_PENDING,
    DETAIL_SHOWN,
    SEARCH_BUDGET,
    SEARCH_COMPLETE,
    SEARCH_ERROR,
    SEARCH_IDLE,
    SEARCH_MORE,
    SEARCH_PENDING,
    EvidenceDetailRequest,
    EvidenceSearchSession,
    is_uncorrelated_error,
)

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "s.db", allow_migration=True)


def _q(store):
    return EvidenceQueries(store.conn, caller="test")


def _insert(store, ts, kind="process_exec", data=None):
    event = Event(ts, "kernel", kind, data or {"pid": 1}, event_id=new_event_id())
    store.insert_event(event)
    return event


def _ids(factory_prefix="r"):
    counter = iter(range(10_000))
    return lambda: f"{factory_prefix}{next(counter)}"


def _query_params(request: dict) -> dict:
    """Map a UI request dict onto EvidenceQueries.search_events kwargs."""
    keys = ("start_time", "end_time", "kind", "source", "origin", "event_id",
            "incident_id", "alert_id", "filters", "limit", "cursor")
    return {k: request[k] for k in keys}


def _serve(store, request: dict) -> dict:
    """Answer a UI request the way the agent does (echoing request_id)."""
    payload = _q(store).search_events(**_query_params(request))
    payload["request_id"] = request["request_id"]
    return payload


def _drain(store, session: EvidenceSearchSession, first: dict, between=None) -> list[dict]:
    rows: list[dict] = []
    request = first
    while request is not None:
        accepted = session.accept_result(_serve(store, request))
        assert accepted is not None
        rows.extend(accepted)
        if between:
            between()
        request = session.next_page()
    return rows


# --- S1-01 stable pagination ---


def test_equal_timestamps_page_without_gap_or_repeat(store):
    base = 1_000_000.0
    expected = set()
    for index in range(250):
        expected.add(_insert(store, base + (index % 3)).event_id)  # 3 distinct ts only
    seen: list[dict] = []
    cursor = ""
    while True:
        page = _q(store).search_events(start_time=base - 10, end_time=base + 10,
                                       limit=100, cursor=cursor)
        seen.extend(page["events"])
        cursor = page["next_cursor"]
        if not cursor:
            break
    ids = [e["event_id"] for e in seen]
    assert len(ids) == len(set(ids)) == 250
    assert set(ids) == expected
    keys = [(e["ts"], e["row_id"]) for e in seen]
    assert keys == sorted(keys, reverse=True)


def test_the_scope_is_frozen_when_the_clock_moves_between_pages():
    session = EvidenceSearchSession(id_factory=_ids())
    first = session.start(window_s=3600, now=10_000.0, kind="k", filters={"pid": 7})
    session.accept_result({"request_id": first["request_id"],
                           "events": [{"ts": 9_999.0, "row_id": i} for i in range(100)],
                           "next_cursor": "9999.0:1"})
    second = session.next_page()
    assert second is not None
    for key in ("start_time", "end_time", "kind", "filters"):
        assert second[key] == first[key]
    assert (second["start_time"], second["end_time"]) == (6_400.0, 10_000.0)
    assert second["cursor"] == "9999.0:1"
    assert second["request_id"] != first["request_id"]


def test_frozen_scope_keeps_events_near_the_window_edge(store):
    """Regression for the sliding-window bug: recomputing the window from the
    clock on every page drops the oldest events; the frozen scope does not."""
    now = 2_000_000.0
    edge_ids = {_insert(store, now - 3_590 + i).event_id for i in range(5)}   # near lower edge
    for i in range(145):
        _insert(store, now - 3_000 + i * 10)
    clock = {"now": now}

    def advance():
        clock["now"] += 600.0          # ten minutes pass between page requests

    session = EvidenceSearchSession(id_factory=_ids())
    rows = _drain(store, session, session.start(window_s=3600, now=clock["now"]),
                  between=advance)
    found = {r["event_id"] for r in rows}
    assert len(rows) == 150 and edge_ids <= found
    assert session.state == SEARCH_COMPLETE
    # The old behaviour (window recomputed from the advanced clock) misses the edge.
    sliding = _q(store).search_events(start_time=clock["now"] - 3600, end_time=clock["now"],
                                      limit=500)
    assert not edge_ids & {e["event_id"] for e in sliding["events"]}


# --- S1-02 stale response isolation ---


def test_an_older_search_response_never_reaches_the_new_search():
    session = EvidenceSearchSession(id_factory=_ids())
    old = session.start(window_s=60, now=100.0, kind="old")
    new = session.start(window_s=60, now=200.0, kind="new")
    assert session.accept_result({"request_id": old["request_id"],
                                  "events": [{"kind": "old"}], "next_cursor": ""}) is None
    assert session.state == SEARCH_PENDING and session.rows_received == 0
    accepted = session.accept_result({"request_id": new["request_id"],
                                      "events": [{"kind": "new"}], "next_cursor": ""})
    assert accepted == [{"kind": "new"}]
    # A duplicate delivery of the same page is also stale now.
    assert session.accept_result({"request_id": new["request_id"],
                                  "events": [{"kind": "new"}], "next_cursor": ""}) is None


def test_a_stale_page_of_the_same_search_is_dropped():
    session = EvidenceSearchSession(id_factory=_ids())
    first = session.start(window_s=60, now=100.0)
    session.accept_result({"request_id": first["request_id"],
                           "events": [{"row_id": i} for i in range(100)], "next_cursor": "1:1"})
    second = session.next_page()
    assert session.next_page() is None            # one page outstanding at a time
    assert session.accept_result({"request_id": first["request_id"],
                                  "events": [{"row_id": 0}], "next_cursor": "1:1"}) is None
    assert session.accept_result({"request_id": second["request_id"],
                                  "events": [], "next_cursor": ""}) == []


def test_errors_are_correlated_to_the_pending_request():
    session = EvidenceSearchSession(id_factory=_ids())
    old = session.start(window_s=60, now=1.0)
    current = session.start(window_s=60, now=2.0)
    assert not session.accept_error({"cmd": "expert_search_events", "error": "x",
                                     "request_id": old["request_id"]})
    assert session.state == SEARCH_PENDING
    assert session.accept_error({"cmd": "expert_search_events", "error": "bad filter",
                                 "request_id": current["request_id"]})
    assert session.state == SEARCH_ERROR and session.error == "bad filter"


def test_a_late_uncorrelated_error_never_consumes_the_current_search():
    """R2: A, then B, then an ID-less (legacy) error that may belong to A.
    It must not cancel B, and B's correlated result must still be accepted."""
    session = EvidenceSearchSession(id_factory=_ids())
    session.start(window_s=60, now=1.0)
    current = session.start(window_s=60, now=2.0)
    late = {"cmd": "expert_search_events", "error": "old A error"}
    assert is_uncorrelated_error(late)
    assert not session.accept_error(late)
    assert not session.accept_error({**late, "request_id": ""})
    assert session.state == SEARCH_PENDING and session.owns(current["request_id"])
    accepted = session.accept_result({"request_id": current["request_id"],
                                      "events": [{"event_id": "b"}], "next_cursor": ""})
    assert accepted == [{"event_id": "b"}] and session.state == SEARCH_COMPLETE
    assert not is_uncorrelated_error({"request_id": current["request_id"], "error": "x"})


def test_detail_lifecycle_states():
    """R1: invalidation, send failure, not-found and failure are distinct."""
    detail = EvidenceDetailRequest(id_factory=_ids("d"))
    pending = detail.request("a")
    detail.invalidate()
    assert detail.state == DETAIL_IDLE
    assert not detail.accept({"request_id": pending["request_id"], "event": {"event_id": "a"}})
    assert not detail.accept_error({"request_id": pending["request_id"], "error": "x"})

    detail.request("b")
    detail.send_failed()
    assert detail.state == DETAIL_NOT_SENT and detail.active_request_id == ""

    missing = detail.request("c")
    assert detail.accept({"request_id": missing["request_id"], "event": None})
    assert detail.state == DETAIL_NOT_FOUND

    failing = detail.request("d")
    assert not detail.accept_error({"error": "query_failed"})     # uncorrelated
    assert detail.state == DETAIL_PENDING
    assert detail.accept_error({"request_id": failing["request_id"], "error": "query_failed"})
    assert detail.state == DETAIL_FAILED and detail.error == "query_failed"

    shown = detail.request("e")
    assert detail.accept({"request_id": shown["request_id"], "event": {"event_id": "e"}})
    assert detail.state == DETAIL_SHOWN


def test_cancel_makes_every_reply_of_the_search_obsolete():
    session = EvidenceSearchSession(id_factory=_ids())
    request = session.start(window_s=60, now=1.0)
    session.cancel()
    assert session.state == SEARCH_IDLE and not session.can_load_more()
    assert session.accept_result({"request_id": request["request_id"], "events": [{}],
                                  "next_cursor": "1:1"}) is None
    assert not session.accept_error({"request_id": request["request_id"], "error": "x"})
    assert session.next_page() is None


def test_only_the_latest_detail_request_is_rendered():
    detail = EvidenceDetailRequest(id_factory=_ids("d"))
    first = detail.request("event-a")
    second = detail.request("event-b")
    assert not detail.accept({"request_id": first["request_id"], "event": {}})
    assert detail.accept({"request_id": second["request_id"], "event": {}})


def test_a_failed_send_does_not_leave_the_search_pending():
    session = EvidenceSearchSession(id_factory=_ids())
    session.start(window_s=60, now=1.0)
    session.send_failed()
    assert session.state == SEARCH_ERROR and not session.pending
    assert session.status()[0] == "evidence.search.error"


# --- S1-03 bounded history display ---


def test_the_display_budget_stops_paging_and_says_more_may_exist(store):
    base = 3_000_000.0
    for i in range(700):
        _insert(store, base + i)
    session = EvidenceSearchSession(budget=500, id_factory=_ids())
    rows = _drain(store, session, session.start(window_s=3600, now=base + 1_000))
    assert len(rows) == 500
    assert session.state == SEARCH_BUDGET
    assert not session.can_load_more() and session.next_page() is None
    assert session.status()[0] == "evidence.search.budget"


def test_the_last_page_request_is_trimmed_to_the_remaining_budget():
    session = EvidenceSearchSession(budget=250, id_factory=_ids())
    request = session.start(window_s=60, now=1.0)
    limits = [request["limit"]]
    for _ in range(2):
        session.accept_result({"request_id": request["request_id"],
                               "events": [{} for _ in range(request["limit"])],
                               "next_cursor": "1:1"})
        request = session.next_page()
        limits.append(request["limit"])
    assert limits == [100, 100, 50]


def test_a_result_set_smaller_than_the_budget_is_complete(store):
    base = 4_000_000.0
    for i in range(120):
        _insert(store, base + i)
    session = EvidenceSearchSession(id_factory=_ids())
    rows = _drain(store, session, session.start(window_s=3600, now=base + 1_000))
    assert len(rows) == 120 and session.state == SEARCH_COMPLETE


def test_an_oversized_page_is_trimmed_to_the_budget():
    session = EvidenceSearchSession(budget=10, id_factory=_ids())
    request = session.start(window_s=60, now=1.0)
    accepted = session.accept_result({"request_id": request["request_id"],
                                      "events": [{} for _ in range(25)], "next_cursor": ""})
    assert len(accepted) == 10 and session.state == SEARCH_BUDGET


def test_more_available_state_enables_the_next_page():
    session = EvidenceSearchSession(id_factory=_ids())
    request = session.start(window_s=60, now=1.0)
    session.accept_result({"request_id": request["request_id"],
                           "events": [{} for _ in range(100)], "next_cursor": "1:2"})
    assert session.state == SEARCH_MORE and session.can_load_more()


# --- S1-04 malformed filters ---


@pytest.mark.parametrize("filters, needle", [
    (["pid", 1], "filters"),
    ({"pid": {"x": 1}}, "pid"),
    ({"pid": "abc"}, "pid"),
    ({"pid": -1}, "pid"),
    ({"pid": True}, "pid"),
    ({"ip": 3232235777}, "ip"),
    ({"nope": "x"}, "nope"),
    ({1: "x"}, "1"),
    # R5: false-valued containers are malformed, never "no filter".
    ([], "filters"),
    (False, "filters"),
    (0, "filters"),
    ("", "filters"),
    # R5: integer domains, checked before any SQLite binding.
    ({"pid": 2**63 - 1}, "pid"),
    ({"pid": 2**63}, "pid"),
    ({"pid": "9223372036854775808"}, "pid"),
    ({"pid": "9223372036854775807"}, "pid"),
    ({"pid": "9" * 5000}, "pid"),
    ({"pid": 2**31}, "pid"),
    ({"pid": "-1"}, "pid"),
    ({"pid": False}, "pid"),
    ({"pid": 1.5}, "pid"),
    ({"pid": "\uff14\uff12"}, "pid"),      # full-width digits
    ({"pid": "\u00b2"}, "pid"),            # superscript two: isdigit() but not ASCII
    ({"port": 65536}, "port"),
    ({"uid": 2**32}, "uid"),
    ({"uid": -1}, "uid"),
])
def test_malformed_filters_raise_validation_errors(store, filters, needle):
    with pytest.raises(ValueError, match=needle):
        _q(store).search_events(start_time=0.0, end_time=60.0, filters=filters)


@pytest.mark.parametrize("filters", [
    None, {}, {"pid": None, "ip": ""},
    {"pid": 2**31 - 1}, {"pid": "2147483647"}, {"pid": " 42 "}, {"pid": 0},
    {"port": 65535}, {"uid": 2**32 - 1}, {"uid": "4294967295"},
])
def test_integer_filter_domain_boundaries_are_accepted(store, filters):
    result = _q(store).search_events(start_time=0.0, end_time=60.0, filters=filters)
    assert result["events"] == []


@pytest.mark.parametrize("alert_id, ok", [
    (2**63 - 1, True), ("9223372036854775807", True), (12, True), ("12", True),
    (2**63, False), ("9223372036854775808", False), (-1, False), (True, False),
    ("abc", False),
])
def test_alert_id_is_bounded_before_binding(store, alert_id, ok):
    def call():
        return _q(store).search_events(start_time=0.0, end_time=60.0, alert_id=alert_id)
    if ok:
        assert call()["events"] == []
    else:
        with pytest.raises(ValueError, match="alert_id"):
            call()


@pytest.mark.parametrize("cursor, ok", [
    ("30.0:9223372036854775807", True), ("30.0:0", True),
    ("30.0:9223372036854775808", False), ("30.0:-1", False),
    ("nan:1", False), ("inf:1", False), ("30.0:abc", False),
])
def test_cursor_row_id_is_bounded_before_binding(store, cursor, ok):
    def call():
        return _q(store).search_events(start_time=0.0, end_time=60.0, cursor=cursor)
    if ok:
        assert call()["events"] == []
    else:
        with pytest.raises(ValueError, match="cursor"):
            call()


def test_a_decimal_string_integer_filter_matches_integer_data(store):
    event = _insert(store, 5_000_000.0, data={"pid": 4242})
    _insert(store, 5_000_001.0, data={"pid": 1})
    result = _q(store).search_events(start_time=4_999_000.0, end_time=5_001_000.0,
                                     filters={"pid": "4242", "ip": ""})
    assert [e["event_id"] for e in result["events"]] == [event.event_id]


def _handler(store, ipc):
    from shield.agent.__main__ import handle_command

    async def on_command(msg):
        await handle_command(msg, store, None, None, None, ipc, None, None, None,
                             {}, None, None, None, {})
    return on_command


# Every one of these used to either kill the connection (OverflowError) or run
# as an unfiltered search (false-valued container). All must now be refused.
BAD_FILTERS_OVER_IPC = [
    ["pid", 77], [], False, 0, "",
    {"pid": 2**63}, {"pid": "9223372036854775808"}, {"pid": 2**63 - 1},
    {"pid": True}, {"pid": -1}, {"port": 70000},
]


def test_a_malformed_filter_returns_command_error_and_keeps_the_connection(store):
    """End-to-end over a disposable unix socket: the malformed request gets a
    structured error, and the SAME connection then serves a valid search.

    The socket lives in a fresh private temporary directory (AF_UNIX paths are
    limited to ~108 bytes, too short for pytest's tmp_path) — never the
    default agent socket path."""
    from shield.agent.ipc import IpcServer

    event = _insert(store, time.time() - 30, data={"pid": 77})
    sock_dir = Path(tempfile.mkdtemp(prefix="shs1-"))
    sock_path = sock_dir / "t.sock"
    assert len(str(sock_path)) < 100

    async def scenario():
        server = IpcServer(sock_path=sock_path)
        server._on_command = _handler(store, server)
        await server.start()
        assert server.sock_path == sock_path
        reader, writer = await asyncio.open_unix_connection(str(server.sock_path))
        try:
            now = time.time()
            replies = []
            for index, invalid in enumerate(BAD_FILTERS_OVER_IPC):
                bad = {"cmd": "expert_search_events", "request_id": f"req-bad-{index}",
                       "start_time": now - 60, "end_time": now, "filters": invalid}
                writer.write((json.dumps(bad) + "\n").encode())
                await writer.drain()
                replies.append(json.loads(await asyncio.wait_for(reader.readline(), 5)))
            good = {"cmd": "expert_search_events", "request_id": "req-good",
                    "start_time": now - 60, "end_time": now + 1, "filters": {"pid": 77}}
            writer.write((json.dumps(good) + "\n").encode())
            await writer.drain()
            second = json.loads(await asyncio.wait_for(reader.readline(), 5))
            return replies, second
        finally:
            writer.close()
            server._server.close()
            await server._server.wait_closed()

    try:
        replies, second = asyncio.run(scenario())
    finally:
        sock_path.unlink(missing_ok=True)
        sock_dir.rmdir()
    assert len(replies) == len(BAD_FILTERS_OVER_IPC)
    for index, reply in enumerate(replies):
        assert reply["type"] == "command_error", (index, reply)
        assert reply["data"]["request_id"] == f"req-bad-{index}"
        assert reply["data"]["cmd"] == "expert_search_events"
        assert len(reply["data"]["error"]) < 200
    assert second["type"] == "expert_search_events_result"
    assert second["data"]["request_id"] == "req-good"
    assert [e["event_id"] for e in second["data"]["events"]] == [event.event_id]


def test_a_database_error_becomes_a_structured_error(store):
    sent = []

    class FakeIpc:
        async def send_to(self, client_id, msg_type, data):
            sent.append((msg_type, data))

    class BrokenConn:
        def execute(self, *args, **kwargs):
            import sqlite3
            raise sqlite3.OperationalError("database is locked")

    class BrokenStore:
        conn = BrokenConn()

        def add_audit_log(self, *args, **kwargs):  # pragma: no cover - not reached
            raise AssertionError("audit after failure")

    from shield.agent.__main__ import handle_command

    asyncio.run(handle_command(
        {"cmd": "expert_get_event", "event_id": "x", "request_id": "r1",
         "_peer": {"client_id": "c", "uid": 1, "pid": 2}},
        BrokenStore(), None, None, None, FakeIpc(), None, None, None, {}, None, None, None, {}))
    assert sent == [("command_error", {"cmd": "expert_get_event", "error": "query_failed",
                                       "request_id": "r1"})]


class _AuditFailingStore:
    """A real disposable Store whose mandatory audit write fails on demand."""

    def __init__(self, store, exc):
        self._store = store
        self.conn = store.conn
        self.fail_with = exc

    def add_audit_log(self, *args, **kwargs):
        if self.fail_with is not None:
            raise self.fail_with
        return self._store.add_audit_log(*args, **kwargs)


def _call(store_like, msg):
    sent = []

    class FakeIpc:
        async def send_to(self, client_id, msg_type, data):
            sent.append((msg_type, data))

    from shield.agent.__main__ import handle_command

    asyncio.run(handle_command(
        {**msg, "_peer": {"client_id": "c", "uid": 1, "pid": 2}},
        store_like, None, None, None, FakeIpc(), None, None, None, {}, None, None, None, {}))
    return sent


@pytest.mark.parametrize("cmd", ["expert_search_events", "expert_get_event"])
def test_an_audit_write_failure_returns_no_data_and_recovers(store, cmd):
    """R6: query succeeds, audit write fails -> sanitized correlated error and
    NO result; once persistence recovers the next request is served."""
    import sqlite3

    event = _insert(store, time.time() - 10, data={"pid": 5})
    flaky = _AuditFailingStore(store, sqlite3.OperationalError(
        "disk I/O error at /var/lib/shield/shield.db: INSERT INTO audit_log"))
    now = time.time()
    msg = ({"cmd": cmd, "start_time": now - 60, "end_time": now + 1}
           if cmd == "expert_search_events" else {"cmd": cmd, "event_id": event.event_id})

    failed = _call(flaky, {**msg, "request_id": "r-fail"})
    assert failed == [("command_error", {"cmd": cmd, "error": "audit_failed",
                                         "request_id": "r-fail"})]
    assert "shield.db" not in json.dumps(failed) and "INSERT" not in json.dumps(failed)

    flaky.fail_with = None
    served = _call(flaky, {**msg, "request_id": "r-ok"})
    assert [t for t, _ in served] == [cmd + "_result"]
    assert served[0][1]["request_id"] == "r-ok"
    rows = store.conn.execute(
        "SELECT COUNT(*) FROM audit_log WHERE action_id = ?", (cmd,)).fetchone()[0]
    assert rows == 1            # only the served request was audited


def test_a_programming_defect_in_the_audit_path_is_not_swallowed(store):
    flaky = _AuditFailingStore(store, RuntimeError("bug"))
    now = time.time()
    with pytest.raises(RuntimeError):
        _call(flaky, {"cmd": "expert_search_events", "request_id": "r",
                      "start_time": now - 60, "end_time": now})


def test_false_valued_filters_are_refused_by_the_handler(store):
    _insert(store, time.time() - 10, data={"pid": 5})
    now = time.time()
    base = {"cmd": "expert_search_events", "start_time": now - 60, "end_time": now + 1}
    for index, invalid in enumerate([[], False, 0, ""]):
        sent = _call(store, {**base, "request_id": f"r{index}", "filters": invalid})
        assert [t for t, _ in sent] == ["command_error"], invalid
    # Absent and null filters remain "no JSON filter".
    for index, msg in enumerate([base, {**base, "filters": None}, {**base, "filters": {}}]):
        sent = _call(store, {**msg, "request_id": f"ok{index}"})
        assert sent[0][0] == "expert_search_events_result"
        assert len(sent[0][1]["events"]) == 1


# --- R7 honest continuation ---


def test_a_full_last_page_says_may_and_the_empty_continuation_completes(store):
    for i in range(100):
        _insert(store, 9_000_000.0 + i)
    session = EvidenceSearchSession(id_factory=_ids())
    first = session.start(window_s=3600, now=9_000_500.0)
    assert len(session.accept_result(_serve(store, first))) == 100
    assert session.state == SEARCH_MORE and session.cursor
    assert session.status()[0] == "evidence.search.more"
    second = session.next_page()
    payload = _serve(store, second)
    assert payload["events"] == [] and payload["next_cursor"] == ""
    assert session.accept_result(payload) == []
    assert session.state == SEARCH_COMPLETE and session.rows_received == 100


def test_ui_input_domains_match_the_agent_domains():
    """RR3: the UI's pre-conversion bounds are the agent's bounds."""
    from shield.evidence import queries
    from shield.ui import evidence_view

    assert evidence_view.INPUT_MAX_DIGITS == queries.MAX_DECIMAL_DIGITS
    for name in ("pid", "port", "uid"):
        assert evidence_view.INPUT_INT_MAX[name] == queries.INTEGER_FILTER_MAX[name]
    assert evidence_view.INPUT_INT_MAX["alert_id"] == queries.SQLITE_INT_MAX
    parse = evidence_view.parse_bounded_int
    assert parse("", "pid") is None and parse(" 7 ", "pid") == 7
    for bad in ("9" * 5000, "\u00b2", "-1", "true"):
        with pytest.raises(ValueError):
            parse(bad, "pid")


def test_continuation_wording_does_not_claim_more_results_exist():
    from shield.ui.i18n import STRINGS

    vietnamese, english = STRINGS["evidence.search.more"]
    assert "may be available" in english and "exist" not in english
    assert "có thể" in vietnamese


# --- S1-05 incident truncation visibility ---


def _incident_with(store, count):
    events = [_insert(store, 6_000_000.0 + i) for i in range(count)]
    incident = store.open_or_update_incident(
        correlation_id=f"C{count}", subject="192.0.2.1", title="t", severity="warning",
        evidence_refs=[e.event_id for e in events])
    return incident["incident_id"], events


def test_more_than_500_incident_refs_are_flagged_incomplete(store):
    incident_id, _ = _incident_with(store, 501)
    result = _q(store).search_events(start_time=5_999_000.0, end_time=6_001_000.0,
                                     incident_id=incident_id, limit=500)
    assert result["refs_truncated"] is True and result["refs_limit"] == 500
    assert len(result["events"]) == 500

    session = EvidenceSearchSession(id_factory=_ids())
    request = session.start(window_s=3600, now=6_000_600.0, incident_id=incident_id)
    session.accept_result(_serve(store, request))
    assert session.refs_truncated
    # Never "all results shown" while the reference set itself was cut.
    assert session.status()[0] != "evidence.search.complete"
    from shield.ui.i18n import STRINGS
    vietnamese, english = STRINGS["evidence.search.refs_truncated"]
    assert "500" in english.format(refs_limit=500) and "does not mean" in english


def test_exactly_500_incident_refs_are_not_flagged(store):
    incident_id, _ = _incident_with(store, 500)
    result = _q(store).search_events(start_time=5_999_000.0, end_time=6_001_000.0,
                                     incident_id=incident_id, limit=500)
    assert result["refs_truncated"] is False and len(result["events"]) == 500


def test_searches_without_incident_or_alert_are_never_flagged(store):
    _insert(store, 7_000_000.0)
    result = _q(store).search_events(start_time=6_999_000.0, end_time=7_001_000.0)
    assert result["refs_truncated"] is False


# --- compatibility ---


def test_existing_result_keys_are_preserved(store):
    _insert(store, 8_000_000.0)
    result = _q(store).search_events(start_time=7_999_000.0, end_time=8_001_000.0)
    assert {"events", "next_cursor", "window_s"} <= set(result)
    row = result["events"][0]
    for key in ("row_id", "event_id", "ts", "source", "kind", "data", "origin", "trust",
                "ts_ingested", "content_hash", "signature_status", "collector_version",
                "raw", "raw_retained"):
        assert key in row


def test_the_evidence_tab_uses_the_session_and_keeps_one_read_path():
    source = (ROOT / "shield" / "ui" / "__main__.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    tab = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "EvidenceTab")
    body = ast.get_source_segment(source, tab)
    assert "EvidenceSearchSession" in body and "EvidenceDetailRequest" in body
    assert "self._cursor" not in body
    assert "sqlite3" not in body and "self.store" not in body
    window = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "MainWindow")
    assert "evidence_tab.on_command_error" in ast.get_source_segment(source, window)


def test_new_status_strings_exist_in_both_languages():
    from shield.ui.i18n import STRINGS

    for key in ("evidence.search.idle", "evidence.search.pending", "evidence.search.more",
                "evidence.search.complete", "evidence.search.complete_refs_limited",
                "evidence.search.budget",
                "evidence.search.error", "evidence.search.refs_truncated",
                "evidence.viewer_paused", "evidence.compat.uncorrelated_error",
                "evidence.detail.pending", "evidence.detail.not_sent",
                "evidence.detail.failed", "evidence.input.invalid"):
        vietnamese, english = STRINGS[key]
        assert vietnamese and english and vietnamese != english, key
