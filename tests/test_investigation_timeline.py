"""Sprint 3 — investigation timeline, Qt-free (docs/LOG_ARCHITECTURE_V2.md §10).

Model-level tests, plus end-to-end tests that serve the model's real requests
through `EvidenceQueries` on a disposable `tmp_path` Store.
"""

from __future__ import annotations

import itertools
import math
import random
import time

import pytest

from shield.agent.store import Store
from shield.common.models import Event, new_event_id
from shield.evidence.queries import EvidenceQueries
from shield.ui.timeline_view import (
    INCIDENT_PAD_S,
    LINK_ANCHOR,
    LINK_INCIDENT,
    LINK_TIME_ONLY,
    LINK_UNKNOWN,
    MAX_WINDOW_S,
    TIMELINE_BUDGET,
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
            "ts_ingested": ts + 1, "raw_retained": False, **extra}


def _reply(request, events, **extra):
    return {"request_id": request["request_id"], "events": events,
            "next_cursor": extra.pop("next_cursor", ""), **extra}


# --- windows ---


def test_incident_window_pads_and_orders_its_bounds():
    assert incident_window(1000.0, 2000.0) == (1000.0 - INCIDENT_PAD_S, 2000.0 + INCIDENT_PAD_S,
                                               False)
    assert incident_window(2000.0, 1000.0)[:2] == (1000.0 - INCIDENT_PAD_S, 2000.0 + INCIDENT_PAD_S)


def test_incident_window_longer_than_seven_days_keeps_the_latest_and_says_so():
    start, end, capped = incident_window(0.0, 30 * 86400.0)  # 0 is a real instant (S3-RR1)
    assert capped and end == 30 * 86400.0 + INCIDENT_PAD_S and end - start == MAX_WINDOW_S


@pytest.mark.parametrize("first, last", [(None, 1.0), (1.0, None), ("x", 1.0),
                                         (math.nan, 1.0), (1.0, math.inf)])
def test_incident_window_refuses_missing_or_invalid_times(first, last):
    with pytest.raises(ValueError):
        incident_window(first, last)


def test_nearby_window_is_symmetric_and_bounded():
    assert nearby_window(1000.0, 300) == (700.0, 1300.0)
    start, end = nearby_window(10 ** 7, 10 ** 9)
    assert end - start <= MAX_WINDOW_S
    with pytest.raises(ValueError):
        nearby_window(None, 60)


# --- ordering and time display ---


def test_ordering_is_chronological_and_deterministic_for_equal_times():
    events = [_ev("c", 10.0, row_id=7), _ev("a", 5.0, row_id=9), _ev("b", 10.0, row_id=3),
              _ev("d", 10.0, row_id=3), {"event_id": "z", "row_id": 1}]
    expected = ["a", "b", "d", "c", "z"]          # ts, then storage row, then id; no ts last
    for _ in range(20):
        random.shuffle(events)
        assert [e["event_id"] for e in sorted(events, key=order_key)] == expected


def test_equal_times_are_flagged_as_ties():
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("I", 0.0, 100.0)
    model.accept_result(_reply(request, [_ev("x", 50.0, 2), _ev("y", 50.0, 1),
                                         _ev("w", 40.0, 3)]))
    entries = [(e["event_id"], tie) for e, _link, tie in model.entries()]
    assert entries == [("w", False), ("y", False), ("x", True)]
    assert ("timeline.note.ties", {}) in model.status_lines()


@pytest.fixture
def sydney(monkeypatch):
    monkeypatch.setenv("TZ", "Australia/Sydney")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_times_are_local_with_milliseconds_and_the_offset_of_that_instant(sydney):
    summer = time.mktime((2026, 1, 15, 9, 30, 5, 0, 0, -1)) + 0.25
    winter = time.mktime((2026, 7, 15, 9, 30, 5, 0, 0, -1))
    assert format_time(summer) == "2026-01-15 09:30:05.250 +11:00"
    assert format_time(winter) == "2026-07-15 09:30:05.000 +10:00"


@pytest.mark.parametrize("value", [None, "x", math.nan])
def test_missing_or_malformed_time_is_not_invented(value):
    assert format_time(value) is None


@pytest.mark.parametrize("value", [0, 0.0])
def test_legacy_zero_ingestion_time_is_not_recorded_but_zero_event_time_is_real(value):
    from shield.ui.timeline_view import TIME_MISSING, TIME_OK, time_state

    assert time_state(value, zero_is_missing=True) == TIME_MISSING    # ts_ingested only
    assert time_state(value) == TIME_OK                               # ts: 1970-01-01 UTC


# --- relationships ---


def _linked_model(linked, **extra):
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("INC-1", 1000.0, 2000.0)
    assert request["incident_id"] == "INC-1" and request["limit"] == 500
    assert (request["start_time"], request["end_time"]) == (1000.0, 2000.0)
    model.accept_result(_reply(request, linked, **extra))
    return model


def _nearby(model, anchor, events, **extra):
    request = model.add_nearby(anchor, 300)
    assert request is not None and request["incident_id"] == ""
    model.accept_result(_reply(request, events, **extra))
    return request


def test_linked_events_are_marked_as_stored_incident_references():
    model = _linked_model([_ev("a", 1500.0), _ev("b", 1400.0)])
    assert [(e["event_id"], link) for e, link, _t in model.entries()] == [
        ("b", LINK_INCIDENT), ("a", LINK_INCIDENT)]
    assert ("timeline.status.linked", {"count": 2}) in model.status_lines()


def test_nearby_events_not_returned_by_the_linked_search_stay_unchecked():
    model = _linked_model([_ev("a", 1500.0, 1)])
    request = _nearby(model, _ev("a", 1500.0, 1),
                      [_ev("a", 1500.0, 1), _ev("n", 1510.0, 5)])
    assert request["incident_id"] == ""          # proximity search: no incident filter
    links = {e["event_id"]: link for e, link, _t in model.entries()}
    # S3-R1: absence from an earlier result is not absence of a reference.
    assert links == {"a": LINK_INCIDENT, "n": LINK_UNKNOWN}   # dedupe keeps the link


def test_reference_cannot_be_ruled_out_when_references_were_truncated():
    model = _linked_model([_ev("a", 1500.0)], refs_truncated=True, refs_limit=500)
    _nearby(model, _ev("a", 1500.0), [_ev("n", 1510.0, 5)])
    assert {e["event_id"]: link for e, link, _t in model.entries()}["n"] == LINK_UNKNOWN
    assert ("timeline.incomplete.refs", {"limit": 500}) in model.status_lines()


def test_reference_cannot_be_ruled_out_outside_the_checked_window():
    model = _linked_model([_ev("a", 1990.0)])
    _nearby(model, _ev("a", 1990.0), [_ev("late", 2100.0, 5)])
    assert {e["event_id"]: link for e, link, _t in model.entries()}["late"] == LINK_UNKNOWN


def test_reference_cannot_be_ruled_out_when_the_linked_search_hit_its_budget():
    linked = [_ev(f"e{i:03d}", 1000.0 + i, i) for i in range(499)]
    model = _linked_model(linked, next_cursor="1000.0:1")
    assert model.linked.state != "complete"
    _nearby(model, linked[0], [_ev("n", 1001.5, 900)])
    assert {e["event_id"]: link for e, link, _t in model.entries()}["n"] == LINK_UNKNOWN
    assert ("timeline.incomplete.budget", {"budget": TIMELINE_BUDGET}) in model.status_lines()


def test_event_timeline_marks_the_anchor_and_claims_no_relationship():
    model = TimelineModel(id_factory=_ids())
    anchor = _ev("anchor", 1000.0, 4, incident_ids=["INC-9"])
    request = model.open_event(anchor, 60)
    assert (request["start_time"], request["end_time"]) == (940.0, 1060.0)
    assert request["incident_id"] == "" and request["kind"] == "" and request["source"] == ""
    model.accept_result(_reply(request, [_ev("anchor", 1000.0, 4), _ev("p", 990.0, 2)]))
    assert [(e["event_id"], link) for e, link, _t in model.entries()] == [
        ("p", LINK_TIME_ONLY), ("anchor", LINK_ANCHOR)]
    assert ("timeline.note.not_causal", {}) in model.status_lines()


def test_empty_incident_result_is_stated():
    model = _linked_model([])
    assert model.entries() == []
    assert ("timeline.status.no_linked", {}) in model.status_lines()
    assert ("timeline.scope.outside_window", {}) in model.status_lines()


def test_a_refusal_is_reported_even_without_a_timeline():
    model = TimelineModel(id_factory=_ids())
    model.notice = "timeline.refused.no_time"
    keys = [key for key, _p in model.status_lines()]
    assert keys == ["timeline.status.idle", "timeline.refused.no_time"]


def test_capped_window_is_reported_incomplete():
    model = TimelineModel(id_factory=_ids())
    start, end, capped = incident_window(0.0, 30 * 86400.0)  # 0 is a real instant (S3-RR1)
    model.open_incident("I", start, end, capped=capped)
    assert ("timeline.incomplete.window", {}) in model.status_lines()


# --- requests, stale replies, errors, budget, paging ---


def test_stale_replies_and_errors_of_a_replaced_timeline_are_ignored():
    model = TimelineModel(id_factory=_ids())
    first = model.open_incident("A", 0.0, 100.0)
    second = model.open_incident("B", 0.0, 100.0)
    assert not model.accept_result(_reply(first, [_ev("old", 50.0)]))
    assert not model.accept_error({"request_id": first["request_id"], "error": "boom"})
    assert model.entries() == [] and model.linked.state == "pending"
    assert model.accept_result(_reply(second, [_ev("new", 50.0)]))
    assert [e["event_id"] for e, _l, _t in model.entries()] == ["new"]


def test_a_correlated_error_is_reported_not_hidden():
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident("A", 0.0, 100.0)
    assert model.accept_error({"request_id": request["request_id"], "error": "query_failed"})
    assert ("timeline.status.error", {"error": "query_failed"}) in model.status_lines()


def test_the_500_row_budget_is_never_exceeded():
    linked = [_ev(f"e{i:03d}", 1000.0 + i, i) for i in range(TIMELINE_BUDGET)]
    model = _linked_model(linked + [_ev("extra", 1999.0, 999)])
    assert model.row_count() == TIMELINE_BUDGET
    assert model.add_nearby(linked[0], 60) is None
    assert model.notice == "timeline.refused.budget"


def test_nearby_budget_is_what_remains_and_pages_use_the_frozen_scope():
    linked = [_ev(f"e{i:03d}", 1500.0 + i, i) for i in range(450)]
    model = _linked_model(linked)
    request = model.add_nearby(linked[0], 300)
    assert request["limit"] == 50                 # 500 − 450
    model.accept_result(_reply(request, [_ev(f"n{i}", 1300.0 + i / 10, 1000 + i)
                                         for i in range(20)], next_cursor="1300.0:1000"))
    nxt = model.more_nearby()
    assert nxt["cursor"] == "1300.0:1000" and nxt["limit"] == 30
    assert (nxt["start_time"], nxt["end_time"]) == (request["start_time"], request["end_time"])
    model.accept_result(_reply(nxt, [_ev(f"m{i}", 1200.0, 2000 + i) for i in range(30)]))
    assert model.row_count() == TIMELINE_BUDGET
    assert model.more_nearby() is None


def test_nearby_is_refused_while_a_request_is_pending_or_without_a_timeline():
    model = TimelineModel(id_factory=_ids())
    assert model.add_nearby(_ev("a", 1.0), 60) is None
    assert model.notice == "timeline.refused.no_target"
    model.open_incident("A", 0.0, 100.0)
    assert model.add_nearby(_ev("a", 1.0), 60) is None
    assert model.notice == "timeline.refused.pending"


def test_rows_are_not_modified():
    event = _ev("a", 1500.0, data={"user": "<b>x</b>"})
    snapshot = dict(event)
    model = _linked_model([event])
    assert model.entries()[0][0] == snapshot


# --- end to end through the real query layer (disposable Store) ---


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "timeline.db", allow_migration=True)


def _insert(store, ts, kind="ssh_login", source="journal", raw=""):
    event = Event(ts, source, kind, {"pid": 1}, event_id=new_event_id(), raw=raw)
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


def test_incident_timeline_end_to_end(store):
    now = time.time()
    linked_old = _insert(store, now - 300, raw="Accepted password for <b>root</b>")
    linked_new = _insert(store, now - 100, kind="brand_new_kind", source="probe.file")
    unrelated = _insert(store, now - 200, kind="usb_added", source="udev")
    incident = store.open_or_update_incident(
        correlation_id="C", subject="198.51.100.7", title="t", severity="warning",
        evidence_refs=[linked_old.event_id, linked_new.event_id])
    record = store.incident(incident["incident_id"])
    start, end, capped = incident_window(record["first_seen"], record["last_seen"])
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident(incident["incident_id"], start, end, capped=capped)
    assert model.accept_result(_serve(store, request))
    entries = model.entries()
    assert [e["event_id"] for e, _l, _t in entries] == [linked_old.event_id, linked_new.event_id]
    assert all(link == LINK_INCIDENT for _e, link, _t in entries)
    first = entries[0][0]
    assert first["ts_ingested"] > 0 and first["ts"] == pytest.approx(now - 300)
    assert first["raw_retained"] is True and entries[1][0]["raw_retained"] is False
    assert unrelated.event_id not in {e["event_id"] for e, _l, _t in entries}

    nearby = model.add_nearby(entries[0][0], 3600)
    assert model.accept_result(_serve(store, nearby))
    links = {e["event_id"]: link for e, link, _t in model.entries()}
    assert links == {linked_old.event_id: LINK_INCIDENT, linked_new.event_id: LINK_INCIDENT,
                     unrelated.event_id: LINK_UNKNOWN}
    times = [e["ts"] for e, _l, _t in model.entries()]
    assert times == sorted(times)


def test_truncated_incident_references_reach_the_timeline(store):
    base = time.time() - 1000
    events = [_insert(store, base + i * 0.5) for i in range(501)]
    incident = store.open_or_update_incident(
        correlation_id="C501", subject="198.51.100.8", title="t", severity="warning",
        evidence_refs=[e.event_id for e in events])
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident(incident["incident_id"], base - 10, base + 600)
    model.accept_result(_serve(store, request))
    assert model.linked.refs_truncated and model.row_count() == TIMELINE_BUDGET
    keys = [key for key, _p in model.status_lines()]
    assert "timeline.incomplete.refs" in keys


def test_timeline_reads_do_not_modify_stored_events(store):
    now = time.time()
    event = _insert(store, now - 50)
    incident = store.open_or_update_incident(
        correlation_id="C2", subject="198.51.100.9", title="t", severity="info",
        evidence_refs=[event.event_id])
    snapshot = store.conn.execute(
        "SELECT id, event_id, ts, source, kind, data, trust, raw FROM events").fetchall()
    model = TimelineModel(id_factory=_ids())
    model.accept_result(_serve(store, model.open_incident(incident["incident_id"],
                                                          now - 3600, now + 60)))
    model.accept_result(_serve(store, model.add_nearby(model.entries()[0][0], 60)))
    assert store.conn.execute(
        "SELECT id, event_id, ts, source, kind, data, trust, raw FROM events").fetchall() == snapshot


def test_timeline_strings_exist_in_both_languages_with_matching_placeholders():
    import string

    from shield.ui.i18n import STRINGS

    keys = [k for k in STRINGS if k.startswith("timeline.")]
    assert len(keys) >= 40
    for key in keys:
        vietnamese, english = STRINGS[key]
        assert vietnamese and english and vietnamese != english, key
        fields = [{f for _l, f, _s, _c in string.Formatter().parse(text) if f}
                  for text in (vietnamese, english)]
        assert fields[0] == fields[1], key
