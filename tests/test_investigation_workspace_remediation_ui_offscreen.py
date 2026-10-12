"""Sprint 4 remediation round 1 — S4-R1 (activation needs a real selection) and
S4-R2 (a failed metadata lookup must not leave the previous investigation live).

Real widgets, offscreen; real QTest key/mouse events on the Incidents table; a
real disposable Store; search replies from the real `EvidenceQueries`; a fake
IPC client. The host runs MainWindow's own navigation methods (shared fixture).
Only names that existed in the original Sprint 4 candidate are used, so these
tests fail there for behavioural reasons.
"""

from __future__ import annotations

import os
import sqlite3

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import tests.test_investigation_workspace_ui_offscreen as base  # noqa: E402
from tests.test_investigation_workspace_ui_offscreen import app, env, host  # noqa: E402,F401

def _guard(lookup):
    """Wire a lookup exactly as MainWindow does. The original Sprint 4 MainWindow
    passed `store.incident` unwrapped, so the fallback reproduces it there."""
    from shield.ui import __main__ as main

    return getattr(main, "guarded_incident_lookup", lambda f: f)(lookup)


_searches = base._searches
_details = base._details
_overview = base._overview
_timeline_ids = base._timeline_ids
_row_of = base._row_of


@pytest.fixture
def boxes(monkeypatch):
    """Record (never show) modal message boxes."""
    from shield.ui import __main__ as main

    shown: list[tuple] = []
    monkeypatch.setattr(main.QMessageBox, "information",
                        staticmethod(lambda *args, **kw: shown.append(args)))
    return shown


def _press(table, key=None):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    table.setFocus()
    QTest.keyClick(table.viewport(), key or Qt.Key.Key_Return)


def _double_click(table, row):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    center = table.visualItemRect(table.item(row, 0)).center()
    QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=center)
    QTest.mouseDClick(table.viewport(), Qt.MouseButton.LeftButton, pos=center)


@pytest.fixture
def two(host):  # noqa: F811
    window, client, store, monkeypatch = host
    inc_a, a_events, inc_b, b_events = base._two_incidents(window, store, monkeypatch)
    return window, client, store, monkeypatch, inc_a, a_events, inc_b, b_events


# ===================================================================== S4-R1


def test_r1_valid_enter_opens_exactly_once(two, boxes):
    window, client, store, _mp, inc_a, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_a))
    _press(table)
    assert [m["incident_id"] for m in _searches(client)] == [inc_a]
    assert boxes == []


def test_r1_enter_after_clear_selection_with_a_retained_current_row_does_nothing(two, boxes):
    """Codex's counterexample: selectedIndexes() == [] while currentRow() == 0."""
    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    table.clearSelection()
    assert table.currentRow() == 0 and table.selectedIndexes() == []
    _press(table)
    _press(table, __import__("PySide6.QtCore", fromlist=["Qt"]).Qt.Key.Key_Enter)
    assert client.sent == [] and boxes == []
    assert "No investigation is open" in window.evidence_tab.overview.item(0, 1).text()
    assert window.section.currentIndex() == 0                         # never navigated


def test_r1_no_current_cell_and_empty_table_do_nothing(two, boxes):
    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.setCurrentCell(-1, -1)
    _press(table)
    window.incidents_tab._render_incidents([])
    assert table.rowCount() == 0
    _press(table)
    assert client.sent == [] and boxes == []


def test_r1_current_row_different_from_the_selected_row_is_ambiguous(two, boxes):
    from PySide6.QtCore import QItemSelectionModel

    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    table.selectionModel().setCurrentIndex(
        table.model().index(1, 0), QItemSelectionModel.SelectionFlag.NoUpdate)
    assert table.currentRow() == 1 and {i.row() for i in table.selectedIndexes()} == {0}
    _press(table)
    assert client.sent == []


def test_r1_refresh_that_removes_every_row_leaves_nothing_to_open(two, boxes):
    """The application removes incident rows only by rebuilding the table."""
    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    window.incidents_tab._render_incidents([])
    assert table.rowCount() == 0 and table.currentRow() == -1
    _press(table)
    assert client.sent == [] and boxes == []


def test_r1_direct_row_removal_never_opens_the_removed_incident(two, boxes):
    """Not an application path (the app only rebuilds). Qt's single-selection
    policy visibly selects the next row; Enter acts on that visible selection,
    never on the removed incident."""
    window, client, _store, _mp, inc_a, _a, inc_b, _b = two
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_a))
    table.removeRow(_row_of(window, inc_a))
    selected = {table.item(i.row(), 0).data(256) for i in table.selectedIndexes()}
    _press(table)
    assert all(m["incident_id"] != inc_a for m in _searches(client))
    assert [m["incident_id"] for m in _searches(client)] == sorted(selected)
    assert selected == {inc_b}


def test_r1_refresh_keeps_a_surviving_selection_and_enter_opens_it(two, boxes):
    window, client, _store, _mp, _inc_a, _a, inc_b, _b = two
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_b))
    window.incidents_tab.refresh()
    assert {table.item(i.row(), 0).data(256) for i in table.selectedIndexes()} == {inc_b}
    _press(table)
    assert [m["incident_id"] for m in _searches(client)] == [inc_b]


def test_r1_refresh_without_the_selected_incident_selects_no_replacement(two, boxes):
    window, client, store, _mp, inc_a, _a, inc_b, _b = two
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_b))
    window.incidents_tab._render_incidents([store.incident(inc_a)])     # B disappeared
    assert table.selectedIndexes() == []
    _press(table)
    assert client.sent == [] and boxes == []


def test_r1_refresh_after_deselection_does_not_reselect_the_current_row(two, boxes):
    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    table.clearSelection()
    window.incidents_tab.refresh()
    assert table.selectedIndexes() == []
    _press(table)
    assert client.sent == []


def test_r1_valid_double_click_opens_the_intended_incident_once(two, boxes):
    window, client, _store, _mp, _inc_a, _a, inc_b, _b = two
    _double_click(window.incidents_tab.incident_table, _row_of(window, inc_b))
    assert [m["incident_id"] for m in _searches(client)] == [inc_b]


def test_r1_arrow_keys_and_selection_send_nothing(two, boxes):
    from PySide6.QtCore import Qt

    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    _press(table, Qt.Key.Key_Down)
    _press(table, Qt.Key.Key_Up)
    assert client.sent == []


def test_r1_rapid_repeated_activation_supersedes_older_requests(two, boxes):
    window, client, store, _mp, inc_a, a_events, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_a))
    for _ in range(3):
        _press(table)
        window.section.setCurrentIndex(0)                         # user goes back and presses again
    requests = _searches(client)
    assert len(requests) == 3 and {m["incident_id"] for m in requests} == {inc_a}
    tab = window.evidence_tab
    tab.on_search_result(base._serve(store, requests[0]))         # superseded
    tab.on_search_result(base._serve(store, requests[1]))         # superseded
    assert _timeline_ids(window) == []
    tab.on_search_result(base._serve(store, requests[2]))
    assert sorted(_timeline_ids(window)) == sorted(e.event_id for e in a_events)


def test_r1_button_without_a_real_selection_asks_and_sends_nothing(two, boxes):
    window, client, *_ = two
    table = window.incidents_tab.incident_table
    table.selectRow(0)
    table.clearSelection()
    window.incidents_tab.incident_timeline_btn.click()
    assert len(boxes) == 1 and client.sent == []


# ===================================================================== S4-R2


def _locked(*_args):
    raise sqlite3.OperationalError("database is locked")


def _open_a_pending(window, client, inc_a):
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_a))
    _press(table)
    return _searches(client)[-1]


def _assert_a_is_gone(window, store, request_a, inc_a):
    tab = window.evidence_tab
    tab.on_search_result(base._serve(store, request_a))              # late A success
    tab.on_command_error({"cmd": "expert_search_events", "error": "late-A-error",
                          "request_id": request_a["request_id"]})    # late A error
    assert _timeline_ids(window) == []
    text = "\n".join(_overview(window).values())
    assert inc_a not in text and "late-A-error" not in text
    assert tab.timeline.model.incident_id != inc_a
    assert "late-A-error" not in tab.timeline.status_label.text()


def test_r2_locked_lookup_with_explicit_times_retires_a_and_opens_b(two):
    window, client, store, _mp, inc_a, _a, inc_b, b_events = two
    request_a = _open_a_pending(window, client, inc_a)
    window.evidence_tab.incident_lookup = _guard(_locked)
    window.open_incident_timeline(inc_b, 50_000.0, 50_200.0)          # no exception escapes
    searches = _searches(client)
    assert len(searches) == 2 and searches[-1]["incident_id"] == inc_b   # exactly one B search
    view = _overview(window)
    assert view["Incident"] == inc_b
    assert view["Incident record"] == (
        "The stored incident record could not be read right now (database is locked); "
        "only the incident ID is known. Reopen to try again.")
    _assert_a_is_gone(window, store, request_a, inc_a)
    window.evidence_tab.on_search_result(base._serve(store, searches[-1]))
    assert _timeline_ids(window) == [b_events[0].event_id]
    window.evidence_tab.timeline.table.selectRow(0)
    assert _details(client)[-1]["event_id"] == b_events[0].event_id


def test_r2_locked_store_from_the_incidents_tab_searches_b_with_its_row_times(two, boxes):
    """Round 2 (S4-R2a): the Incidents tab no longer reads the Store itself; B's
    stored times travel with its validated row, so the bounded B search runs and
    the summary says the record could not be read."""
    window, client, store, monkeypatch, inc_a, _a, inc_b, b_events = two
    request_a = _open_a_pending(window, client, inc_a)
    window.section.setCurrentIndex(0)
    monkeypatch.setattr(store, "incident", _locked)
    window.evidence_tab.incident_lookup = _guard(_locked)
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_b))
    _press(table)                                                    # real Enter, no exception
    searches = _searches(client)
    assert len(searches) == 2 and searches[-1]["incident_id"] == inc_b
    assert (searches[-1]["start_time"], searches[-1]["end_time"]) == (50_100.0 - 3600, 50_100.0 + 3600)
    view = _overview(window)
    assert view["Incident"] == inc_b
    assert "database is locked" in view["Incident record"]
    assert window.section.currentIndex() == 1
    _assert_a_is_gone(window, store, request_a, inc_a)
    window.evidence_tab.on_search_result(base._serve(store, searches[-1]))
    assert _timeline_ids(window) == [b_events[0].event_id]
    assert boxes == []


def test_r2_locked_store_and_a_row_without_times_refuses_b_visibly(two, boxes):
    window, client, store, monkeypatch, inc_a, _a, inc_b, _b = two
    request_a = _open_a_pending(window, client, inc_a)
    window.section.setCurrentIndex(0)
    rows = [{k: v for k, v in store.incident(i).items() if k not in ("first_seen", "last_seen")}
            for i in (inc_a, inc_b)]
    window.incidents_tab._render_incidents(rows)                     # rows carry no times
    monkeypatch.setattr(store, "incident", _locked)
    window.evidence_tab.incident_lookup = _guard(_locked)
    table = window.incidents_tab.incident_table
    table.selectRow(_row_of(window, inc_b))
    _press(table)
    assert len(_searches(client)) == 1                               # no invented B window
    view = _overview(window)
    assert view["Incident"] == inc_b
    assert "database is locked" in view["Incident record"]
    assert view["Completeness"] == "No valid timestamp to build a timeline from."
    assert view["Search window"] == "No timeline is open for this incident."
    _assert_a_is_gone(window, store, request_a, inc_a)
    assert boxes == []


def test_r2_missing_record_without_times_refuses_and_a_is_gone(two):
    window, client, store, _mp, inc_a, *_ = two
    request_a = _open_a_pending(window, client, inc_a)
    window.evidence_tab.incident_lookup = lambda _id: None
    assert not window.evidence_tab.open_incident_timeline("INC-MISSING")
    assert len(_searches(client)) == 1
    view = _overview(window)
    assert view["Incident"] == "INC-MISSING"
    assert view["Incident record"].startswith("The stored incident record could not be read;")
    _assert_a_is_gone(window, store, request_a, inc_a)


def test_r2_retry_after_the_fault_reopens_b_normally(two):
    window, client, store, _mp, inc_a, _a, inc_b, b_events = two
    _open_a_pending(window, client, inc_a)
    window.evidence_tab.incident_lookup = _guard(_locked)
    assert not window.evidence_tab.open_incident_timeline(inc_b)      # refused, visible
    window.evidence_tab.incident_lookup = _guard(store.incident)     # fault removed
    assert window.evidence_tab.open_incident_timeline(inc_b)
    request = _searches(client)[-1]
    assert request["incident_id"] == inc_b and len(_searches(client)) == 2
    window.evidence_tab.on_search_result(base._serve(store, request))
    view = _overview(window)
    assert view["Title"] == "USB device" and "Incident record" not in view
    window.evidence_tab.timeline.table.selectRow(0)
    detail = _details(client)[-1]
    assert detail["event_id"] == b_events[0].event_id
    window.evidence_tab.on_event_detail({"request_id": detail["request_id"],
                                         "event": {"event_id": b_events[0].event_id, "ts": 50_100.0}})
    assert window.evidence_tab.detail.item(1, 1).text() == b_events[0].event_id


def test_r2_pending_timeline_detail_of_a_is_invalidated_by_a_failed_switch(two):
    window, client, store, _mp, inc_a, a_events, inc_b, _b = two
    request_a = _open_a_pending(window, client, inc_a)
    tab = window.evidence_tab
    tab.on_search_result(base._serve(store, request_a))
    tab.timeline.table.selectRow(0)
    pending = _details(client)[-1]
    tab.incident_lookup = _guard(_locked)
    tab.open_incident_timeline(inc_b)
    tab.on_event_detail({"request_id": pending["request_id"],
                         "event": {"event_id": a_events[0].event_id}})
    assert tab.detail.item(1, 0).text() != "Event ID"
    assert tab.inspector_source.text() == ""


def test_r2_newer_explorer_detail_survives_a_failed_switch(two):
    window, client, _store, _mp, inc_a, _a, inc_b, _b = two
    _open_a_pending(window, client, inc_a)
    tab = window.evidence_tab
    tab.open_event("explorer-event")                                  # cross-screen request
    pending = _details(client)[-1]
    tab.incident_lookup = _guard(_locked)
    tab.open_incident_timeline(inc_b)
    tab.on_event_detail({"request_id": pending["request_id"],
                         "event": {"event_id": "explorer-event", "ts": 1.0}})
    assert tab.detail.item(1, 1).text() == "explorer-event"
    assert tab.inspector_source.text().startswith("Opened from the Evidence Explorer")


def test_r2_explorer_search_and_catalog_state_are_untouched(two):
    window, client, _store, _mp, inc_a, _a, inc_b, _b = two
    tab = window.evidence_tab
    tab._f_kind.setText("k")
    tab._exact_bindings = {"kind": ("\ufeffk", "k"), "source": None}
    tab.search()
    explorer = _searches(client)[-1]
    tab.incident_lookup = _guard(_locked)
    tab.open_incident_timeline(inc_b, 50_000.0, 50_200.0)
    tab.on_search_result({"request_id": explorer["request_id"], "next_cursor": "",
                          "events": [{"event_id": "x1", "ts": 1.0, "kind": "k", "data": {}}]})
    assert [e["event_id"] for e in tab._rows] == ["x1"]
    assert tab._exact_bindings["kind"] == ("\ufeffk", "k")


@pytest.mark.parametrize("error", [sqlite3.ProgrammingError("bad parameter count"),
                                   sqlite3.IntegrityError("constraint"),
                                   RuntimeError("bug")], ids=lambda e: type(e).__name__)
def test_r2_programming_errors_still_raise_but_a_is_already_retired(two, error):
    window, client, store, _mp, inc_a, *_ = two
    request_a = _open_a_pending(window, client, inc_a)

    def broken(_id):
        raise error

    window.evidence_tab.incident_lookup = _guard(broken)
    with pytest.raises(type(error)):
        window.evidence_tab.open_incident_timeline("INC-B", 50_000.0, 50_200.0)
    assert len(_searches(client)) == 1
    _assert_a_is_gone(window, store, request_a, inc_a)


def test_r2_malformed_database_is_treated_as_unavailable(two):
    window, client, _store, _mp, inc_a, *_ = two
    _open_a_pending(window, client, inc_a)

    def malformed(_id):
        raise sqlite3.DatabaseError("database disk image is malformed")

    window.evidence_tab.incident_lookup = _guard(malformed)
    assert window.evidence_tab.open_incident_timeline("INC-B", 50_000.0, 50_200.0)
    assert "database disk image is malformed" in _overview(window)["Incident record"]


def test_r2_vietnamese_lookup_failure_label(two):
    from shield.ui import i18n

    window, client, _store, _mp, inc_a, *_ = two
    i18n.set_lang("vi")
    window.evidence_tab.retranslate()
    window.evidence_tab.incident_lookup = _guard(_locked)
    window.evidence_tab.open_incident_timeline("INC-B", 50_000.0, 50_200.0)
    assert _overview(window)["Bản ghi sự cố"].startswith(
        "Không đọc được bản ghi sự cố đã lưu lúc này (database is locked)")


# ---- S4-R2 boundary helpers (new in this round: API-only on the original) ---


def test_r2_guard_classifies_only_database_unavailability():
    from shield.ui.__main__ import guarded_incident_lookup
    from shield.ui.investigation_view import IncidentRecordUnavailable

    def raising(error):
        def lookup(_id):
            raise error
        return guarded_incident_lookup(lookup)

    for error in (sqlite3.OperationalError("database is locked"),
                  sqlite3.OperationalError("disk I/O error"),
                  sqlite3.DatabaseError("database disk image is malformed")):
        with pytest.raises(IncidentRecordUnavailable, match=str(error)):
            raising(error)("INC")
    for error in (sqlite3.ProgrammingError("x"), sqlite3.IntegrityError("x"),
                  sqlite3.InterfaceError("x"), KeyError("x"), RuntimeError("x")):
        with pytest.raises(type(error)):
            raising(error)("INC")
    assert guarded_incident_lookup(lambda _id: {"incident_id": "I"})("I") == {"incident_id": "I"}
    assert guarded_incident_lookup(lambda _id: None)("I") is None


def test_r2_main_window_wires_the_guarded_lookup_and_the_evidence_tab_stays_sql_free():
    import ast
    import inspect

    from shield.ui import __main__ as main

    source = inspect.getsource(main)
    tree = ast.parse(source)
    window = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "MainWindow")
    assert ("self.evidence_tab.incident_lookup = guarded_incident_lookup(self.store.incident)"
            in ast.get_source_segment(source, window))
    tab = next(n for n in ast.walk(tree) if isinstance(n, ast.ClassDef) and n.name == "EvidenceTab")
    body = ast.get_source_segment(source, tab)
    assert "sqlite3" not in body and "self.store" not in body
    assert "except IncidentRecordUnavailable" in body
