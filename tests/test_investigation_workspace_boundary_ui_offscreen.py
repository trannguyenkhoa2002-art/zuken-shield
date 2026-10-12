"""Sprint 4 remediation round 2 — S4-R2a: the WHOLE Incidents-tab entry path
retires the previous investigation before any failure-capable metadata read.

Faults are injected into the Store itself (`store.incident`), so they hit the
earliest read on the path, whichever component performs it. Activation goes
through the real Incidents table (QTest Enter, the real Open button, or the
connected `_open_timeline` slot). Exceptions raised inside Qt slots are
recorded through `sys.excepthook`. Real disposable Store, real
`EvidenceQueries` replies, fake IPC client, offscreen widgets.

Only names that existed in Remediation Round 1 are used.
"""

from __future__ import annotations

import os
import sqlite3
import sys

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import tests.test_investigation_workspace_ui_offscreen as base  # noqa: E402
from tests.test_investigation_workspace_ui_offscreen import app, env, host  # noqa: E402,F401

_searches = base._searches
_details = base._details
_overview = base._overview
_timeline_ids = base._timeline_ids
_row_of = base._row_of


@pytest.fixture
def wired(host):  # noqa: F811
    """Host + two stored incidents. The Evidence tab's lookup is wired as
    MainWindow wires it, but resolves `store.incident` at call time so a fault
    patched onto the Store reaches every read."""
    from shield.ui import __main__ as main

    window, client, store, monkeypatch = host
    inc_a, a_events, inc_b, b_events = base._two_incidents(window, store, monkeypatch)
    guard = getattr(main, "guarded_incident_lookup", lambda f: f)
    window.evidence_tab.incident_lookup = guard(lambda incident_id: store.incident(incident_id))
    raised: list[BaseException] = []
    monkeypatch.setattr(sys, "excepthook", lambda _t, exc, _tb: raised.append(exc))
    shown: list[tuple] = []
    monkeypatch.setattr(main.QMessageBox, "information",
                        staticmethod(lambda *args, **kw: shown.append(args)))
    return window, client, store, monkeypatch, inc_a, a_events, inc_b, b_events, raised, shown


def _press(table):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    table.setFocus()
    QTest.keyClick(table.viewport(), Qt.Key.Key_Return)


def _open_a(window, client, store, inc_a, *, with_rows=False):
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_a))
    _press(table)
    request = _searches(client)[-1]
    assert request["incident_id"] == inc_a
    if with_rows:
        window.evidence_tab.on_search_result(base._serve(store, request))
    window.section.setCurrentIndex(0)                          # back to the Incidents tab
    return request


def _fail_store(monkeypatch, store, error, calls, window, inc_a):
    """Every `store.incident` call raises `error`; record what state the
    investigation was in AT THE MOMENT of the read."""
    def broken(incident_id):
        model = window.evidence_tab.timeline.model
        calls.append({"incident_id": incident_id, "model_incident": model.incident_id,
                      "linked_pending": model.linked.pending})
        raise error

    monkeypatch.setattr(store, "incident", broken)


def _assert_a_retired(window, client, store, request_a, inc_a, searches_before, *, error_run):
    tab = window.evidence_tab
    assert tab.timeline.model.incident_id != inc_a
    assert not tab.timeline.model.owns(request_a["request_id"])
    if error_run:
        tab.on_command_error({"cmd": "expert_search_events", "error": "late-A-error",
                              "request_id": request_a["request_id"]})
    else:
        tab.on_search_result(base._serve(store, request_a))
    assert inc_a not in "\n".join(_overview(window).values())
    assert "late-A-error" not in "\n".join(_overview(window).values())
    assert "late-A-error" not in tab.timeline.status_label.text()
    assert _timeline_ids(window) == []                          # A's rows never came back
    assert len(_searches(client)) == searches_before           # no cancel/extra request


# ================================================ Cases A/B: coding errors


ERRORS = [pytest.param(sqlite3.ProgrammingError("bad parameter count"), id="ProgrammingError"),
          pytest.param(RuntimeError("bug in lookup"), id="RuntimeError")]


@pytest.mark.parametrize("error", ERRORS)
@pytest.mark.parametrize("late", ["success", "error"])
def test_r2a_coding_error_on_enter_still_raises_but_a_is_retired_first(wired, error, late):
    window, client, store, mp, inc_a, _a, inc_b, _b, raised, _shown = wired
    request_a = _open_a(window, client, store, inc_a)
    calls: list[dict] = []
    _fail_store(mp, store, error, calls, window, inc_a)
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_b))
    before = len(_searches(client))
    _press(table)                                              # the real keyboard path
    assert raised and raised[-1] is error                      # propagation stays visible
    assert calls and calls[0]["incident_id"] == inc_b
    assert calls[0]["model_incident"] != inc_a and not calls[0]["linked_pending"]
    _assert_a_retired(window, client, store, request_a, inc_a, before, error_run=late == "error")


@pytest.mark.parametrize("error", ERRORS)
def test_r2a_coding_error_from_the_connected_slot_propagates_after_retirement(wired, error):
    """Codex's exact trace: the actual `_open_timeline` slot, caught by the harness."""
    window, client, store, mp, inc_a, _a, inc_b, _b, _raised, _shown = wired
    request_a = _open_a(window, client, store, inc_a)
    _fail_store(mp, store, error, [], window, inc_a)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    before = len(_searches(client))
    with pytest.raises(type(error)):
        window.incidents_tab._open_timeline()
    _assert_a_retired(window, client, store, request_a, inc_a, before, error_run=False)


@pytest.mark.parametrize("error", ERRORS)
def test_r2a_coding_error_from_the_open_button(wired, error):
    window, client, store, mp, inc_a, _a, inc_b, _b, raised, shown = wired
    request_a = _open_a(window, client, store, inc_a)
    _fail_store(mp, store, error, [], window, inc_a)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    before = len(_searches(client))
    window.incidents_tab.incident_timeline_btn.click()
    assert raised and raised[-1] is error and shown == []
    _assert_a_retired(window, client, store, request_a, inc_a, before, error_run=True)


def test_r2a_the_incidents_tab_itself_never_reads_the_store_on_activation(wired):
    """One read only, made by the Evidence tab after retirement."""
    window, client, store, mp, inc_a, _a, inc_b, _b, _raised, _shown = wired
    _open_a(window, client, store, inc_a)
    original = store.incident
    seen: list[dict] = []

    def counting(incident_id):
        model = window.evidence_tab.timeline.model
        seen.append({"id": incident_id, "model_incident": model.incident_id,
                     "linked_pending": model.linked.pending})
        return original(incident_id)

    mp.setattr(store, "incident", counting)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    _press(window.incidents_tab.incident_table)
    assert [c["id"] for c in seen] == [inc_b]
    assert seen[0]["model_incident"] != inc_a and not seen[0]["linked_pending"]
    assert _searches(client)[-1]["incident_id"] == inc_b
    assert _overview(window)["Title"] == "USB device"


# ============================================ Case C: database unavailable


UNAVAILABLE = [pytest.param(sqlite3.OperationalError("database is locked"), id="locked"),
               pytest.param(sqlite3.DatabaseError("database disk image is malformed"),
                            id="malformed")]


@pytest.mark.parametrize("error", UNAVAILABLE)
def test_r2a_unavailable_store_on_enter_searches_b_with_row_times_then_retry(wired, error):
    window, client, store, mp, inc_a, _a, inc_b, b_events, raised, _shown = wired
    request_a = _open_a(window, client, store, inc_a)
    original = store.incident
    _fail_store(mp, store, error, [], window, inc_a)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    _press(window.incidents_tab.incident_table)
    assert raised == []                                        # handled, not escaped
    request_b = _searches(client)[-1]
    assert request_b["incident_id"] == inc_b and len(_searches(client)) == 2
    assert str(error) in _overview(window)["Incident record"]
    _assert_a_retired(window, client, store, request_a, inc_a, 2, error_run=False)
    window.evidence_tab.on_search_result(base._serve(store, request_b))
    assert _timeline_ids(window) == [b_events[0].event_id]
    # retry once the fault is gone: normal record and Inspector
    mp.setattr(store, "incident", original)
    window.section.setCurrentIndex(0)
    _press(window.incidents_tab.incident_table)
    retry = _searches(client)[-1]
    assert retry["incident_id"] == inc_b and len(_searches(client)) == 3
    window.evidence_tab.on_search_result(base._serve(store, retry))
    assert _overview(window)["Title"] == "USB device"
    window.evidence_tab.timeline.table.selectRow(0)
    assert _details(client)[-1]["event_id"] == b_events[0].event_id


@pytest.mark.parametrize("error", UNAVAILABLE)
def test_r2a_unavailable_store_without_row_times_refuses_without_a_window(wired, error):
    window, client, store, mp, inc_a, _a, inc_b, _b, raised, _shown = wired
    request_a = _open_a(window, client, store, inc_a)
    rows = [{k: v for k, v in store.incident(i).items() if k not in ("first_seen", "last_seen")}
            for i in (inc_a, inc_b)]
    window.incidents_tab._render_incidents(rows)
    _fail_store(mp, store, error, [], window, inc_a)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    _press(window.incidents_tab.incident_table)
    assert raised == [] and len(_searches(client)) == 1
    view = _overview(window)
    assert view["Incident"] == inc_b
    assert view["Completeness"] == "No valid timestamp to build a timeline from."
    _assert_a_retired(window, client, store, request_a, inc_a, 1, error_run=True)


# ================================================== Case D: ownership


@pytest.mark.parametrize("late", ["success", "error"])
def test_r2a_pending_timeline_detail_of_a_cannot_render_after_a_failed_switch(wired, late):
    window, client, store, mp, inc_a, a_events, inc_b, _b, _raised, _shown = wired
    _open_a(window, client, store, inc_a, with_rows=True)
    window.section.setCurrentIndex(1)
    window.evidence_tab.timeline.table.selectRow(0)
    pending = _details(client)[-1]
    _fail_store(mp, store, sqlite3.ProgrammingError("bad parameter count"), [], window, inc_a)
    window.section.setCurrentIndex(0)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    _press(window.incidents_tab.incident_table)
    tab = window.evidence_tab
    if late == "success":
        tab.on_event_detail({"request_id": pending["request_id"],
                             "event": {"event_id": a_events[0].event_id}})
    else:
        tab.on_command_error({"cmd": "expert_get_event", "error": "late-detail-error",
                              "request_id": pending["request_id"]})
    texts = [tab.detail.item(r, c).text() for r in range(tab.detail.rowCount())
             for c in range(2) if tab.detail.item(r, c)]
    assert a_events[0].event_id not in texts and "late-detail-error" not in " ".join(texts)
    assert tab.inspector_source.text() == ""


def test_r2a_newer_explorer_request_survives_a_failed_switch(wired):
    window, client, store, mp, inc_a, _a, inc_b, _b, _raised, _shown = wired
    _open_a(window, client, store, inc_a)
    tab = window.evidence_tab
    tab.open_event("explorer-event")                           # newer cross-screen intent
    pending = _details(client)[-1]
    _fail_store(mp, store, RuntimeError("bug"), [], window, inc_a)
    window.incidents_tab.incident_table.selectRow(_row_of(window, inc_b))
    _press(window.incidents_tab.incident_table)
    tab.on_event_detail({"request_id": pending["request_id"],
                         "event": {"event_id": "explorer-event", "ts": 1.0}})
    assert tab.detail.item(1, 1).text() == "explorer-event"
    assert tab.inspector_source.text().startswith("Opened from the Evidence Explorer")


# ============================================ Case E: selection validation


def test_r2a_invalid_activation_does_not_retire_a_valid_investigation(wired):
    window, client, store, mp, inc_a, a_events, _inc_b, _b, raised, shown = wired
    request_a = _open_a(window, client, store, inc_a, with_rows=True)
    calls: list[dict] = []
    _fail_store(mp, store, RuntimeError("must not be reached"), calls, window, inc_a)
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    table.clearSelection()
    assert table.currentRow() == 0
    _press(table)                                              # no valid selection
    assert calls == [] and raised == [] and shown == []
    tab = window.evidence_tab
    assert tab.timeline.model.incident_id == inc_a
    assert sorted(_timeline_ids(window)) == sorted(e.event_id for e in a_events)
    assert _overview(window)["Incident"] == inc_a
    assert len(_searches(client)) == 1 and _searches(client)[0] == request_a


def test_r2a_valid_enter_double_click_and_button_each_send_exactly_one_search(wired):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    window, client, store, _mp, inc_a, _a, inc_b, _b, raised, shown = wired
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_a))
    _press(table)
    window.section.setCurrentIndex(0)
    center = table.visualItemRect(table.item(_row_of(window, inc_b), 0)).center()
    QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=center)
    QTest.mouseDClick(table.viewport(), Qt.MouseButton.LeftButton, pos=center)
    window.section.setCurrentIndex(0)
    table.selectRow(_row_of(window, inc_a))
    window.incidents_tab.incident_timeline_btn.click()
    assert [m["incident_id"] for m in _searches(client)] == [inc_a, inc_b, inc_a]
    first = store.incident(inc_a)
    assert (_searches(client)[0]["start_time"], _searches(client)[0]["end_time"]) == (
        first["first_seen"] - 3600, first["last_seen"] + 3600)
    assert raised == [] and shown == []


def test_r2a_nonlisted_incident_after_refresh_cannot_be_activated(wired):
    window, client, store, _mp, inc_a, _a, inc_b, _b, raised, shown = wired
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_b))
    window.incidents_tab._render_incidents([store.incident(inc_a)])
    _press(table)
    window.incidents_tab.incident_timeline_btn.click()
    assert client.sent == [] and raised == [] and len(shown) == 1
