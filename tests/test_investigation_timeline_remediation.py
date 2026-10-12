"""Sprint 3 remediation round 1 — Qt-free regressions for S3-R1, S3-R3, S3-R4.

S3-R1 cases serve the model's real requests through `EvidenceQueries` on a
disposable `tmp_path` Store. Only names that also existed in the original
Sprint 3 candidate are imported at module level, so these tests fail there for
behavioural reasons rather than on import.
"""

from __future__ import annotations

import calendar
import itertools
import math
import re
import time

import pytest

from shield.agent.store import Store
from shield.common.models import Event, new_event_id
from shield.evidence.queries import EvidenceQueries
from shield.ui.timeline_view import (
    LINK_ANCHOR,
    LINK_INCIDENT,
    LINK_TIME_ONLY,
    LINK_UNKNOWN,
    TimelineModel,
    format_time,
    incident_window,
    nearby_window,
    order_key,
)


def _ids():
    counter = itertools.count(1)
    return lambda: f"id{next(counter)}"


def _ev(event_id, ts, row_id=1, **extra):
    return {"event_id": event_id, "ts": ts, "row_id": row_id, "kind": "k", "source": "s",
            "ts_ingested": extra.pop("ts_ingested", 1.0), "raw_retained": False, **extra}


def _reply(request, events, **extra):
    return {"request_id": request["request_id"], "events": events,
            "next_cursor": extra.pop("next_cursor", ""), **extra}


def _links(model):
    return {e["event_id"]: link for e, link, _t in model.entries()}


# ---------------------------------------------------------------- S3-R1 ---


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "timeline-r1.db", allow_migration=True)


def _insert(store, ts, kind="ssh_login", source="journal"):
    event = Event(ts, source, kind, {"pid": 1}, event_id=new_event_id())
    store.insert_event(event)
    return event


def _attach(store, *events, correlation_id="C", subject="198.51.100.7"):
    """A genuine reference through the real incident path (same open incident)."""
    return store.open_or_update_incident(
        correlation_id=correlation_id, subject=subject, title="t", severity="warning",
        evidence_refs=[e.event_id for e in events])


def _serve(store, request):
    queries = EvidenceQueries(store.conn, caller="test")
    payload = queries.search_events(
        start_time=request["start_time"], end_time=request["end_time"],
        kind=request["kind"], source=request["source"], origin=request["origin"],
        event_id=request["event_id"], incident_id=request["incident_id"],
        alert_id=request["alert_id"], filters=request["filters"],
        limit=request["limit"], cursor=request["cursor"])
    return {**payload, "request_id": request["request_id"]}


def _open(store, model, incident_id):
    record = store.incident(incident_id)
    start, end, capped = incident_window(record["first_seen"], record["last_seen"])
    request = model.open_incident(incident_id, start, end, capped=capped)
    assert model.accept_result(_serve(store, request))
    return request


def _referenced_now(store, incident_id, model):
    """Independent, current check: what the incident-filtered search returns NOW."""
    probe = TimelineModel(id_factory=_ids())
    request = probe.open_incident(incident_id, *model.window)
    return {e["event_id"] for e in _serve(store, request)["events"]}


def test_r1_reference_added_to_a_new_event_between_queries_is_never_called_unreferenced(store):
    now = time.time()
    a = _insert(store, now - 200)
    incident = _attach(store, a)
    incident_id = incident["incident_id"]
    model = TimelineModel(id_factory=_ids())
    _open(store, model, incident_id)
    assert model.linked.state == "complete" and not model.linked.refs_truncated
    assert _links(model) == {a.event_id: LINK_INCIDENT}

    b = _insert(store, now - 150)                       # new evidence …
    assert _attach(store, b)["incident_id"] == incident_id   # … genuinely referenced by I
    assert b.event_id in _referenced_now(store, incident_id, model)

    nearby = model.add_nearby(model.entries()[0][0], 3600)
    assert model.accept_result(_serve(store, nearby))
    links = _links(model)
    assert links[a.event_id] == LINK_INCIDENT           # proven positive stays visible
    assert links[b.event_id] == LINK_UNKNOWN            # uncertain stays uncertain
    assert "not_referenced" not in links.values()


def test_r1_reference_added_to_an_existing_event_between_queries(store):
    now = time.time()
    a = _insert(store, now - 200)
    existing = _insert(store, now - 190)                 # stored before the linked query
    incident_id = _attach(store, a)["incident_id"]
    model = TimelineModel(id_factory=_ids())
    _open(store, model, incident_id)
    assert existing.event_id not in _links(model)

    _attach(store, existing)                            # existing event gains a reference
    assert existing.event_id in _referenced_now(store, incident_id, model)
    nearby = model.add_nearby(model.entries()[0][0], 3600)
    model.accept_result(_serve(store, nearby))
    assert _links(model)[existing.event_id] == LINK_UNKNOWN


def test_r1_truncated_incident_references_never_produce_a_negative_label(store):
    base = time.time() - 1000
    events = [_insert(store, base + i * 0.5) for i in range(501)]
    incident_id = _attach(store, *events, correlation_id="C501")["incident_id"]
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident(incident_id, base - 10, base + 600)
    model.accept_result(_serve(store, request))
    assert model.linked.refs_truncated
    assert set(_links(model).values()) == {LINK_INCIDENT}
    assert "timeline.incomplete.refs" in [key for key, _p in model.status_lines()]


def test_r1_truncated_reply_then_nearby_rows_are_unchecked():
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", 1000.0, 2000.0)
    model.accept_result(_reply(request, [_ev("a", 1500.0)], refs_truncated=True, refs_limit=500))
    nearby = model.add_nearby(_ev("a", 1500.0), 300)
    model.accept_result(_reply(nearby, [_ev("n", 1510.0, 2)]))
    assert _links(model) == {"a": LINK_INCIDENT, "n": LINK_UNKNOWN}
    assert ("timeline.incomplete.refs", {"limit": 500}) in model.status_lines()


def test_r1_failed_linked_query_leaves_nearby_rows_unchecked():
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", 1000.0, 2000.0)
    assert model.accept_error({"request_id": request["request_id"], "error": "timeout"})
    assert ("timeline.status.error", {"error": "timeout"}) in model.status_lines()
    nearby = model.add_nearby(_ev("x", 1500.0), 300)
    model.accept_result(_reply(nearby, [_ev("x", 1500.0), _ev("y", 1510.0, 2)]))
    assert set(_links(model).values()) == {LINK_UNKNOWN}


def test_r1_missing_or_deleted_referenced_event_is_not_invented(store):
    now = time.time()
    kept = _insert(store, now - 300)
    gone = _insert(store, now - 250)
    incident_id = _attach(store, kept, gone)["incident_id"]
    # Retention-style removal of the stored row; the reference remains.
    store.conn.execute("DELETE FROM events WHERE event_id=?", (gone.event_id,))
    store.conn.commit()
    model = TimelineModel(id_factory=_ids())
    _open(store, model, incident_id)
    assert _links(model) == {kept.event_id: LINK_INCIDENT}
    nearby = model.add_nearby(model.entries()[0][0], 3600)
    model.accept_result(_serve(store, nearby))
    assert gone.event_id not in _links(model)           # no placeholder row is invented
    assert _links(model)[kept.event_id] == LINK_INCIDENT


def test_r1_out_of_window_nearby_event_is_unchecked():
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", 1000.0, 2000.0)
    model.accept_result(_reply(request, [_ev("a", 1990.0)]))
    nearby = model.add_nearby(_ev("a", 1990.0), 300)
    model.accept_result(_reply(nearby, [_ev("inside", 1995.0, 2), _ev("outside", 2200.0, 3)]))
    links = _links(model)
    assert links == {"a": LINK_INCIDENT, "inside": LINK_UNKNOWN, "outside": LINK_UNKNOWN}


def test_r1_incident_with_no_returned_references(store):
    now = time.time()
    lone = _insert(store, now - 100)
    incident_id = _attach(store, correlation_id="C0")["incident_id"]
    model = TimelineModel(id_factory=_ids())
    _open(store, model, incident_id)
    assert model.row_count() == 0
    assert ("timeline.status.no_linked", {}) in model.status_lines()
    nearby = model.add_nearby(_ev("seed", now - 100), 300)
    model.accept_result(_serve(store, nearby))
    assert _links(model)[lone.event_id] == LINK_UNKNOWN


def test_r1_superseded_incident_context_ignores_late_results():
    model = TimelineModel(id_factory=_ids())
    old = model.open_incident("INC-A", 1000.0, 2000.0)
    new = model.open_incident("INC-B", 1000.0, 2000.0)
    assert model.accept_result(_reply(old, [_ev("from-a", 1500.0)])) is False
    model.accept_result(_reply(new, [_ev("b", 1500.0)]))
    nearby = model.add_nearby(_ev("b", 1500.0), 300)
    model.accept_result(_reply(nearby, [_ev("from-a", 1500.0, 2)]))
    assert _links(model) == {"b": LINK_INCIDENT, "from-a": LINK_UNKNOWN}
    assert model.incident_id == "INC-B"


def test_r1_around_event_timeline_states_no_relationship():
    model = TimelineModel(id_factory=_ids())
    anchor = _ev("anchor", 1500.0)
    model.open_event(anchor, 300)
    assert _links(model) == {"anchor": LINK_ANCHOR}
    nearby = model.nearby.active_request_id
    model.accept_result({"request_id": nearby, "events": [_ev("n", 1510.0, 2)],
                         "next_cursor": ""})
    assert _links(model)["n"] == LINK_TIME_ONLY


# ---------------------------------------------------------------- S3-R3 ---


HUGE = 10 ** 400
BAD_TIMES = [1e300, -1e300, HUGE, -HUGE, math.nan, math.inf, -math.inf,
             None, "", "not-a-time", [], {}, object(), True, False,
             253402300800, -62135596801]


@pytest.mark.parametrize("value", BAD_TIMES, ids=repr)
def test_r3_format_time_never_raises_for_unusable_values(value):
    assert format_time(value) is None


@pytest.mark.parametrize("first,last", [
    (1e300, 1e300), (HUGE, HUGE), (-HUGE, -HUGE), (math.nan, 2000.0), (1000.0, math.inf),
    (None, 2000.0), ("x", 2000.0), (-1e300, 2000.0), (1000.0, 253402300799.0)])
def test_r3_unusable_incident_window_is_refused_with_value_error(first, last):
    with pytest.raises(ValueError):
        incident_window(first, last)


@pytest.mark.parametrize("value", [1e300, HUGE, -HUGE, math.nan, math.inf, None, "x"],
                         ids=repr)
def test_r3_unusable_anchor_time_is_refused(value):
    with pytest.raises(ValueError):
        nearby_window(value, 300)
    model = TimelineModel(id_factory=_ids())
    with pytest.raises(ValueError):
        model.open_event(_ev("a", value), 300)


def test_r3_one_invalid_event_among_valid_ones_keeps_identity_and_sorts_last():
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", 1000.0, 2000.0)
    bad = _ev("bad", 1e300, 7, ts_ingested=HUGE)
    model.accept_result(_reply(request, [_ev("ok-2", 1600.0, 2), bad, _ev("ok-1", 1500.0, 1)]))
    entries = model.entries()
    assert [e["event_id"] for e, _l, _t in entries] == ["ok-1", "ok-2", "bad"]
    assert entries[-1][0] is bad and bad["ts"] == 1e300 and bad["ts_ingested"] == HUGE
    assert all(link == LINK_INCIDENT for _e, link, _t in entries)
    assert model.status_lines()                          # status still renders
    assert order_key({"event_id": "x", "ts": HUGE})[0] == math.inf


def test_r3_helper_states_distinguish_missing_from_invalid():
    from shield.ui.timeline_view import TIME_INVALID, TIME_MISSING, TIME_OK, time_state

    assert [time_state(v) for v in (None, "")] == [TIME_MISSING] * 2
    assert [time_state(v) for v in (1e300, HUGE, math.nan, "x", True)] == [TIME_INVALID] * 5
    assert [time_state(v) for v in (1_760_000_000.5, 0, 0.0, -5, -0.25)] == [TIME_OK] * 5
    # Only ts_ingested has the legacy "0 = not recorded" convention (S3-RR1).
    assert [time_state(v, zero_is_missing=True) for v in (0, 0.0, None)] == [TIME_MISSING] * 3
    assert time_state(-5, zero_is_missing=True) == TIME_OK


# ---------------------------------------------------------------- S3-R4 ---


_SHOWN = re.compile(r"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\.(\d{3}) ([+-])(\d\d):(\d\d)$")


def _instant(text: str) -> float:
    """The POSIX instant a displayed string names (its own offset applied)."""
    y, mo, d, h, mi, s, ms, sign, oh, om = _SHOWN.match(text).groups()
    offset = (int(oh) * 3600 + int(om) * 60) * (1 if sign == "+" else -1)
    wall = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(s), 0, 0, 0))
    return wall - offset + int(ms) / 1000


@pytest.fixture
def sydney(monkeypatch):
    monkeypatch.setenv("TZ", "Australia/Sydney")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture
def utc(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_r4_reported_value_carries_into_the_next_second(utc):
    assert format_time(10000.9996) == "1970-01-01 02:46:41.000 +00:00"
    assert format_time(10000.001) == "1970-01-01 02:46:40.001 +00:00"
    assert format_time(10000.9994) == "1970-01-01 02:46:40.999 +00:00"


@pytest.mark.parametrize("value", [
    10000.9995, 10000.99949, 10000.99951, 10000.0, 10001.0, 10000.0004, 10000.0005,
    59.9996, 86399.9996, 1_760_000_000.9996, 1_760_000_000.0])
def test_r4_displayed_second_and_milliseconds_name_the_same_instant(utc, value):
    shown = format_time(value)
    assert abs(_instant(shown) - value) <= 0.0005 + 1e-6, shown


def test_r4_minute_and_day_rollover(utc):
    assert format_time(59.9996) == "1970-01-01 00:01:00.000 +00:00"
    day = calendar.timegm((2026, 10, 11, 23, 59, 59, 0, 0, 0))
    assert format_time(day + 0.9996) == "2026-10-12 00:00:00.000 +00:00"
    assert format_time(day) == "2026-10-11 23:59:59.000 +00:00"


def test_r4_dst_transitions_use_the_offset_of_the_displayed_instant(sydney):
    # Fall back (2026-04-05 03:00 AEDT → 02:00 AEST) at 2026-04-04T16:00:00Z.
    back = calendar.timegm((2026, 4, 4, 16, 0, 0, 0, 0, 0))
    assert format_time(back - 0.0004) == "2026-04-05 02:00:00.000 +10:00"
    assert format_time(back - 0.001) == "2026-04-05 02:59:59.999 +11:00"
    # Spring forward (2026-10-04 02:00 AEST → 03:00 AEDT) at 2026-10-03T16:00:00Z.
    fwd = calendar.timegm((2026, 10, 3, 16, 0, 0, 0, 0, 0))
    assert format_time(fwd - 0.0004) == "2026-10-04 03:00:00.000 +11:00"
    assert format_time(fwd - 0.001) == "2026-10-04 01:59:59.999 +10:00"
    for value in (back - 0.0004, back - 0.001, fwd - 0.0004, fwd - 0.001, back, fwd):
        assert abs(_instant(format_time(value)) - value) <= 0.0005 + 1e-6


def test_r4_zero_and_negative_times_are_real_instants_rounded_half_up(utc):
    # S3-RR1: signed occurrence times are displayed, not treated as missing.
    assert format_time(0) == "1970-01-01 00:00:00.000 +00:00"
    assert format_time(0.0) == "1970-01-01 00:00:00.000 +00:00"
    assert format_time(-0.25) == "1969-12-31 23:59:59.750 +00:00"
    assert format_time(-1.0) == "1969-12-31 23:59:59.000 +00:00"
    assert format_time(-0.0004) == "1970-01-01 00:00:00.000 +00:00"
    assert format_time(-1.9996) == "1969-12-31 23:59:58.000 +00:00"
    assert format_time(-86400.5) == "1969-12-30 23:59:59.500 +00:00"
    for value in (-0.25, -0.0004, -1.9996, -86400.5, -1.0005, -0.9995):
        assert abs(_instant(format_time(value)) - value) <= 0.0005 + 1e-6


def test_r4_display_never_reorders_and_sorting_uses_the_stored_value(utc):
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", 9000.0, 11000.0)
    model.accept_result(_reply(request, [
        _ev("later", 10000.9996, 1), _ev("earlier", 10000.001, 2),
        _ev("tie-b", 10000.5, 9), _ev("tie-a", 10000.5, 3)]))
    entries = model.entries()
    assert [e["event_id"] for e, _l, _t in entries] == ["earlier", "tie-a", "tie-b", "later"]
    assert [tie for _e, _l, tie in entries] == [False, False, True, False]
    shown = [format_time(e["ts"]) for e, _l, _t in entries]
    assert shown == sorted(shown)                        # display order agrees with time order
