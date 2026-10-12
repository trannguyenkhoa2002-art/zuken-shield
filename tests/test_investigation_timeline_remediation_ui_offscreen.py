"""Sprint 3 remediation round 1 — S3-R1/R2/R3 through the real EvidenceTab (offscreen).

A fake IPC client; no agent, socket or production database. Late replies are
delivered exactly as the agent would send them: correlated by `request_id`.
"""

from __future__ import annotations

import math
import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class FakeClient:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    def send_command(self, msg: dict) -> bool:
        self.sent.append(dict(msg))
        return True


@pytest.fixture(scope="module")
def app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


INCIDENTS = {
    "INC-A": {"incident_id": "INC-A", "first_seen": 10_000.0, "last_seen": 10_600.0},
    "INC-B": {"incident_id": "INC-B", "first_seen": 20_000.0, "last_seen": 20_600.0},
    "INC-HUGE": {"incident_id": "INC-HUGE", "first_seen": 10 ** 400, "last_seen": 10 ** 400},
    "INC-1E300": {"incident_id": "INC-1E300", "first_seen": 1e300, "last_seen": 1e300},
    "INC-NAN": {"incident_id": "INC-NAN", "first_seen": math.nan, "last_seen": 10_600.0},
}


@pytest.fixture
def tab(app):
    from shield.ui import i18n
    from shield.ui.__main__ import EvidenceTab

    previous = i18n.get_lang() if hasattr(i18n, "get_lang") else i18n._lang
    i18n.set_lang("en")
    client = FakeClient()
    widget = EvidenceTab(client)
    widget.incident_lookup = INCIDENTS.get
    try:
        yield widget, client
    finally:
        i18n.set_lang(previous)


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _details(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def _ev(event_id, ts, row_id=1, **extra):
    return {"event_id": event_id, "ts": ts, "row_id": row_id, "kind": "ssh_login",
            "source": "journal", "ts_ingested": extra.pop("ts_ingested", 5.0),
            "raw_retained": False, "data": {}, **extra}


def _reply(request, events, **extra):
    return {"request_id": request["request_id"], "events": events,
            "next_cursor": extra.pop("next_cursor", ""), **extra}


def _detail_ok(request, event_id, ts=10_100.0, incidents=("INC-A",)):
    return {"request_id": request["request_id"], "event": {
        "event_id": event_id, "row_id": 1, "kind": "ssh_login", "source": "journal",
        "ts": ts, "data": {}, "raw_retained": False, "incident_ids": list(incidents),
        "alert_ids": []}}


def _detail_err(request, error="old-detail-error"):
    return {"cmd": "expert_get_event", "request_id": request["request_id"], "error": error,
            "code": "query_failed"}


def _cells(widget, column):
    table = widget.timeline.table
    return [table.item(r, column).text() for r in range(table.rowCount())]


def _inspector(widget):
    return "\n".join(widget.detail.item(r, c).text()
                     for r in range(widget.detail.rowCount()) for c in (0, 1)
                     if widget.detail.item(r, c))


def _open(widget, client, incident_id, events):
    assert widget.open_incident_timeline(incident_id)
    request = _searches(client)[-1]
    widget.on_search_result(_reply(request, events))
    return request


def _pending_detail_from_a(widget, client):
    _open(widget, client, "INC-A", [_ev("a", 10_100.0, 1), _ev("a2", 10_200.0, 2)])
    widget.timeline.table.selectRow(0)
    request = _details(client)[-1]
    assert request["event_id"] == "a"
    assert "Loading event detail…" in _inspector(widget)
    return request


def _assert_idle_inspector(widget, stale="a"):
    text = _inspector(widget)
    assert text.strip().endswith("Select an event to see its detail.")   # empty Inspector
    assert "old-detail-error" not in text
    assert f"\n{stale}\n" not in f"\n{text}\n"
    assert widget._detail_event is None
    assert not widget.inspector_around_btn.isEnabled()
    assert not widget.inspector_incident_btn.isEnabled()


# ---------------------------------------------------------------- S3-R2 ---


def test_r2_incident_a_to_b_then_late_success_is_ignored(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    sent = len(client.sent)
    _open(widget, client, "INC-B", [_ev("b", 20_100.0, 3)])
    assert len(_details(client)) == 1                    # no extra request to invalidate
    assert len(client.sent) == sent + 1                  # only B's search
    widget.on_event_detail(_detail_ok(old, "a"))
    _assert_idle_inspector(widget)
    assert widget.timeline.model.incident_id == "INC-B" and _cells(widget, 5) == ["b"]
    assert widget.timeline.table.selectedIndexes() == []


def test_r2_incident_a_to_b_then_late_error_is_ignored(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    _open(widget, client, "INC-B", [_ev("b", 20_100.0, 3)])
    assert widget.owns_error(_detail_err(old))          # still routed to this tab …
    widget.on_command_error(_detail_err(old))           # … and dropped there
    _assert_idle_inspector(widget)
    assert "old-detail-error" not in widget.timeline.status_label.text()


def test_r2_clear_selection_with_current_row_still_valid(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    table = widget.timeline.table
    table.clearSelection()
    assert table.currentRow() == 0 and table.selectedIndexes() == []
    widget.on_event_detail(_detail_ok(old, "a"))
    _assert_idle_inspector(widget)
    assert len(_details(client)) == 1


def test_r2_clear_timeline_then_late_error(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    widget.timeline.clear_btn.click()
    widget.on_command_error(_detail_err(old))
    _assert_idle_inspector(widget)
    assert "No timeline yet" in widget.timeline.status_label.text()


def test_r2_incident_to_around_event_with_old_response_pending(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    assert widget.timeline.open_around(_ev("x", 10_300.0, 9))
    widget.on_event_detail(_detail_ok(old, "a"))
    _assert_idle_inspector(widget)
    assert widget.timeline.model.target == "event"


def test_r2_selecting_a_row_without_event_id_invalidates_and_shows_it_locally(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("a", 10_100.0, 1), _ev("", 10_200.0, 2)])
    widget.timeline.table.selectRow(0)
    old = _details(client)[-1]
    widget.timeline.table.selectRow(1)                   # the no-ID row
    assert len(_details(client)) == 1                    # nothing new sent
    local = _inspector(widget)
    widget.on_event_detail(_detail_ok(old, "a"))
    widget.on_command_error(_detail_err(old))
    assert _inspector(widget) == local and "old-detail-error" not in local
    assert widget._detail_event is None


def test_r2_refused_opening_invalidates_the_old_context(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    searches = len(_searches(client))
    assert not widget.open_incident_timeline("INC-NAN")
    assert len(_searches(client)) == searches            # nothing sent for a bad window
    widget.on_event_detail(_detail_ok(old, "a"))
    _assert_idle_inspector(widget)
    assert widget.timeline.table.rowCount() == 0
    assert "No valid timestamp" in widget.timeline.status_label.text()


def test_r2_new_valid_selection_after_invalidation_is_shown(tab):
    widget, client = tab
    old = _pending_detail_from_a(widget, client)
    _open(widget, client, "INC-B", [_ev("b", 20_100.0, 3)])
    widget.timeline.table.selectRow(0)
    new = _details(client)[-1]
    assert new["event_id"] == "b" and new["request_id"] != old["request_id"]
    widget.on_event_detail(_detail_ok(old, "a"))         # stale: ignored
    widget.on_event_detail(_detail_ok(new, "b", ts=20_100.0, incidents=("INC-B",)))
    assert widget._detail_event["event_id"] == "b"
    assert "\nb\n" in f"\n{_inspector(widget)}\n"
    assert widget.inspector_around_btn.isEnabled()
    assert widget.inspector_incident_combo.currentData() == "INC-B"


def test_r2_explicit_cross_screen_open_event_is_not_invalidated_by_the_timeline(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("a", 10_100.0, 1)])
    widget.open_event("ext")                             # e.g. from the Incidents tab
    ext = _details(client)[-1]
    searches = len(_searches(client))
    widget.timeline.clear_btn.click()                    # timeline change: not its request
    _open(widget, client, "INC-B", [])
    widget.on_event_detail(_detail_ok(ext, "ext"))
    assert widget._detail_event["event_id"] == "ext"
    assert len(_searches(client)) == searches + 1        # only the explicit INC-B opening


def test_r2_explorer_selection_is_not_invalidated_by_the_timeline(tab):
    widget, client = tab
    widget.search()
    explorer = _searches(client)[-1]
    widget.on_search_result(_reply(explorer, [_ev("x1", 50.0, 1)]))
    widget.table.selectRow(0)
    pending = _details(client)[-1]
    _open(widget, client, "INC-B", [])
    widget.on_event_detail(_detail_ok(pending, "x1", ts=50.0, incidents=()))
    assert widget._detail_event["event_id"] == "x1"


def test_r2_opening_from_the_inspector_keeps_the_detail_the_user_clicked_from(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("a", 10_100.0, 1)])
    widget.timeline.table.selectRow(0)
    widget.on_event_detail(_detail_ok(_details(client)[-1], "a"))
    widget.inspector_around_btn.click()
    assert widget._detail_event["event_id"] == "a"       # explicit intent: kept
    around = _searches(client)[-1]
    assert (around["start_time"], around["end_time"]) == (10_100.0 - 300, 10_100.0 + 300)
    widget.timeline.table.clearSelection()              # nothing was selected: no change
    assert widget._detail_event["event_id"] == "a"


# ---------------------------------------------------------------- S3-R3 ---


@pytest.mark.parametrize("incident_id", ["INC-HUGE", "INC-1E300", "INC-NAN"])
def test_r3_unusable_incident_window_is_refused_without_a_request(tab, incident_id):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("a", 10_100.0, 1)])
    searches = len(_searches(client))
    assert not widget.open_incident_timeline(incident_id)
    assert len(_searches(client)) == searches
    model = widget.timeline.model
    assert model.target == "none" and not model.linked.pending and not model.nearby.pending
    assert widget.timeline.table.rowCount() == 0
    assert "No valid timestamp" in widget.timeline.status_label.text()
    assert not widget.timeline.nearby_btn.isEnabled() and not widget.timeline.more_btn.isEnabled()


BAD = [1e300, -1e300, 10 ** 400, -(10 ** 400), math.nan, math.inf, "garbage", [1]]


@pytest.mark.parametrize("bad", BAD, ids=repr)
def test_r3_invalid_event_time_renders_a_label_and_selection_still_works(tab, bad):
    widget, client = tab
    events = [_ev("ok-1", 10_100.0, 1), _ev("bad", bad, 2, ts_ingested=bad),
              _ev("ok-2", 10_200.0, 3)]
    _open(widget, client, "INC-A", events)
    assert _cells(widget, 5) == ["ok-1", "ok-2", "bad"]           # identity kept, sorted last
    times, ingested = _cells(widget, 0), _cells(widget, 1)
    assert times[2] == "invalid time value (cannot be displayed)"
    assert ingested[2] == "invalid time value (cannot be displayed)"
    assert _cells(widget, 2)[2] == "● Referenced by incident INC-A"
    stored = [e for e, _l, _t in widget.timeline.model.entries() if e["event_id"] == "bad"]
    assert stored[0]["ts"] is bad and stored[0]["ts_ingested"] is bad   # original value kept
    assert not widget.timeline.table.signalsBlocked()
    widget.timeline.table.selectRow(2)                   # the invalid row is still inspectable
    assert _details(client)[-1]["event_id"] == "bad"
    widget.timeline.table.selectRow(0)
    assert _details(client)[-1]["event_id"] == "ok-1"


def test_r3_missing_times_use_the_unavailable_labels(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("none", None, 1, ts_ingested=0),
                                     _ev("zero", 0, 2, ts_ingested=None)])
    from shield.ui.timeline_view import format_time

    # S3-RR1: only a missing event time is unavailable; ts = 0 is 1970-01-01 UTC.
    # Only ts_ingested has the legacy "0 = not recorded" convention.
    assert _cells(widget, 5) == ["zero", "none"]                 # missing sorts last
    assert _cells(widget, 0) == [format_time(0), "time unavailable"]
    assert set(_cells(widget, 1)) == {"not recorded"}


def test_r3_valid_response_immediately_after_an_invalid_one(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("bad", 1e300, 1)])
    _open(widget, client, "INC-B", [_ev("b1", 20_100.0, 1), _ev("b2", 20_050.0, 2)])
    assert _cells(widget, 5) == ["b2", "b1"]
    assert all(cell[:4] == "1970" for cell in _cells(widget, 0))
    widget.timeline.table.selectRow(1)
    assert _details(client)[-1]["event_id"] == "b1"


def test_r3_around_an_event_with_an_unusable_time_is_refused(tab):
    widget, client = tab
    searches = len(_searches(client))
    assert not widget.timeline.open_around(_ev("bad", 1e300, 1))
    assert len(_searches(client)) == searches
    assert "No valid timestamp" in widget.timeline.status_label.text()


def test_r3_signals_are_restored_if_rendering_fails(tab, monkeypatch):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("a", 10_100.0, 1)])
    panel = widget.timeline

    def boom(*_args):
        raise RuntimeError("render failure")

    monkeypatch.setattr(panel, "_fill_table", boom)
    with pytest.raises(RuntimeError):                    # programming errors still surface
        panel._render()
    assert not panel.table.signalsBlocked()
