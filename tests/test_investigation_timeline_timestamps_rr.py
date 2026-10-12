"""Sprint 3 remediation round 2 — S3-RR1: field-specific timestamp semantics.

Incident `first_seen` / `last_seen` and event `ts` are `REAL NOT NULL` without
a sentinel, so zero and negative values are real instants. Only `ts_ingested`
carries the legacy "0 = not recorded" convention. Incidents are written through
the real `Store.open_or_update_incident` (its clock stubbed) and served through
the real `EvidenceQueries` on a disposable `tmp_path` Store.

Only names that existed in Round 1 are imported at module level, so these
tests fail there for behavioural reasons rather than on import.
"""

from __future__ import annotations

import calendar
import itertools
import math
import time

import pytest

import shield.agent.store as store_module
from shield.agent.store import Store
from shield.common.models import Event, new_event_id
from shield.evidence.queries import EvidenceQueries
from shield.ui.timeline_view import (
    INCIDENT_PAD_S,
    LINK_INCIDENT,
    MAX_WINDOW_S,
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
            "ts_ingested": extra.pop("ts_ingested", 5.0), "raw_retained": False, **extra}


def _reply(request, events, **extra):
    return {"request_id": request["request_id"], "events": events,
            "next_cursor": extra.pop("next_cursor", ""), **extra}


@pytest.fixture
def utc(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "timeline-rr1.db", allow_migration=True)


class _Clock:
    """The real `time` module, except `time()` returns a fixed instant."""

    def __init__(self, now: float) -> None:
        self._now = now

    def time(self) -> float:
        return self._now

    def __getattr__(self, name):
        return getattr(time, name)


def _incident_at(store, monkeypatch, instant, *events, correlation_id="C"):
    with monkeypatch.context() as patch:
        patch.setattr(store_module, "time", _Clock(instant))
        incident = store.open_or_update_incident(
            correlation_id=correlation_id, subject="198.51.100.9", title="t",
            severity="warning", evidence_refs=[e.event_id for e in events])
    return incident["incident_id"]


def _insert(store, ts):
    event = Event(ts, "journal", "ssh_login", {"pid": 1}, event_id=new_event_id())
    store.insert_event(event)
    return event


def _serve(store, request):
    queries = EvidenceQueries(store.conn, caller="test")
    payload = queries.search_events(
        start_time=request["start_time"], end_time=request["end_time"],
        kind=request["kind"], source=request["source"], origin=request["origin"],
        event_id=request["event_id"], incident_id=request["incident_id"],
        alert_id=request["alert_id"], filters=request["filters"],
        limit=request["limit"], cursor=request["cursor"])
    return {**payload, "request_id": request["request_id"]}


# --- incidents stored at zero / negative instants (real Store) ---


@pytest.mark.parametrize("instant", [0.0, -1.0])
def test_rr1_incident_at_zero_or_negative_instant_opens_a_bounded_timeline(
        store, monkeypatch, utc, instant):
    at_epoch = _insert(store, instant)
    before = _insert(store, instant - 0.25)
    incident_id = _incident_at(store, monkeypatch, instant, at_epoch, before)
    record = store.incident(incident_id)
    assert (record["first_seen"], record["last_seen"]) == (instant, instant)   # genuine data

    start, end, capped = incident_window(record["first_seen"], record["last_seen"])
    assert (start, end, capped) == (instant - INCIDENT_PAD_S, instant + INCIDENT_PAD_S, False)
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident(incident_id, start, end, capped=capped)
    assert (request["start_time"], request["end_time"]) == (start, end)
    assert model.accept_result(_serve(store, request))          # the real query accepts it
    entries = model.entries()
    assert [e["event_id"] for e, _l, _t in entries] == [before.event_id, at_epoch.event_id]
    assert {link for _e, link, _t in entries} == {LINK_INCIDENT}
    assert [e["ts"] for e, _l, _t in entries] == [instant - 0.25, instant]   # not rewritten
    scope = dict(model.status_lines())["timeline.scope.incident"]
    assert scope["start"] == format_time(start) and scope["start"] != "?"


def test_rr1_incident_window_padding_cap_and_order_with_signed_endpoints():
    assert incident_window(0.0, 0.0) == (-INCIDENT_PAD_S, INCIDENT_PAD_S, False)
    assert incident_window(-1.0, -1.0) == (-1.0 - INCIDENT_PAD_S, -1.0 + INCIDENT_PAD_S, False)
    # Reversed endpoints keep the accepted Sprint 3 behaviour: they are ordered.
    assert incident_window(0.0, -100.0)[:2] == (-100.0 - INCIDENT_PAD_S, INCIDENT_PAD_S)
    start, end, capped = incident_window(-30 * 86400.0, 0.0)
    assert capped and end == INCIDENT_PAD_S and end - start == MAX_WINDOW_S


@pytest.mark.parametrize("first,last", [
    (None, 0.0), (0.0, None), ("", 0.0), ("x", 0.0), (True, 0.0), (0.0, False),
    (math.nan, 0.0), (0.0, math.inf), (-math.inf, 0.0), (1e300, 1e300), (-1e300, 0.0),
    (10 ** 400, 0.0), (0.0, -(10 ** 400)), ([], 0.0), (-62135596800.0, -62135596800.0),
    (253402300799.0, 253402300799.0)])
def test_rr1_unusable_incident_endpoints_are_still_refused(first, last):
    with pytest.raises(ValueError):
        incident_window(first, last)


def test_rr1_truncation_warning_survives_at_signed_instants(store, monkeypatch):
    events = [_insert(store, -400.0 + i * 0.5) for i in range(501)]
    incident_id = _incident_at(store, monkeypatch, -200.0, *events, correlation_id="C501")
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident(incident_id, *incident_window(-200.0, -200.0)[:2])
    model.accept_result(_serve(store, request))
    assert model.linked.refs_truncated
    assert "timeline.incomplete.refs" in [key for key, _p in model.status_lines()]


# --- event occurrence times ---


def test_rr1_positive_zero_and_negative_event_times_sort_chronologically(utc):
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", -3600.0, 3600.0)
    model.accept_result(_reply(request, [
        _ev("pos", 1.5, 1), _ev("zero", 0.0, 2), _ev("neg", -0.25, 3),
        _ev("neg-big", -3000.0, 4), _ev("zero-tie", 0, 5), _ev("bad", 1e300, 6)]))
    entries = model.entries()
    assert [e["event_id"] for e, _l, _t in entries] == [
        "neg-big", "neg", "zero", "zero-tie", "pos", "bad"]
    assert [tie for _e, _l, tie in entries] == [False, False, False, True, False, False]
    assert format_time(-0.25) == "1969-12-31 23:59:59.750 +00:00"
    assert format_time(0.0) == "1970-01-01 00:00:00.000 +00:00"
    assert order_key(_ev("z", 0.0))[0] == 0.0 and order_key(_ev("n", -0.25))[0] == -0.25


def test_rr1_nearby_window_around_zero_and_negative_anchors():
    assert nearby_window(0.0, 300) == (-300.0, 300.0)
    assert nearby_window(-0.25, 60) == (-60.25, 59.75)
    model = TimelineModel(id_factory=_ids())
    request = model.open_event(_ev("a", 0.0), 300)
    assert (request["start_time"], request["end_time"]) == (-300.0, 300.0)


def test_rr1_negative_fractional_rounding_carries_consistently(utc):
    assert format_time(-0.0004) == "1970-01-01 00:00:00.000 +00:00"
    assert format_time(-0.0006) == "1969-12-31 23:59:59.999 +00:00"
    assert format_time(-59.9996) == "1969-12-31 23:59:00.000 +00:00"
    assert format_time(-86400.0004) == "1969-12-31 00:00:00.000 +00:00"
    day = calendar.timegm((1969, 7, 20, 20, 17, 40, 0, 0, 0))     # a real pre-1970 instant
    assert day < 0 and format_time(day + 0.9996) == "1969-07-20 20:17:41.000 +00:00"


def test_rr1_missing_ingestion_time_stays_distinct_from_an_epoch_occurrence():
    from shield.ui.timeline_view import TIME_MISSING, TIME_OK, time_state

    assert time_state(0.0) == TIME_OK                       # ts = 0: 1970-01-01 occurrence
    assert time_state(0.0, zero_is_missing=True) == TIME_MISSING   # ts_ingested = 0: legacy
    assert time_state(None) == TIME_MISSING
    assert time_state(-1.0, zero_is_missing=True) == TIME_OK


@pytest.mark.parametrize("value", [1e300, -1e300, 10 ** 400, -(10 ** 400), math.nan,
                                   math.inf, -math.inf, True, False, "x", [], {}],
                         ids=repr)
def test_rr1_extreme_and_malformed_values_remain_invalid(value):
    from shield.ui.timeline_view import TIME_INVALID, time_state

    assert format_time(value) is None
    assert time_state(value) == TIME_INVALID
    assert time_state(value, zero_is_missing=True) == TIME_INVALID
    assert order_key(_ev("x", value))[0] == math.inf
