"""Sprint 4 — investigation workflow through the real widgets, offscreen.

Incidents tab → timeline → Event Inspector → back, with:

- a real disposable `Store` (incidents written by `open_or_update_incident`
  with its clock stubbed, events by `insert_event`);
- a fake IPC client; search replies are produced by the real
  `EvidenceQueries` on that Store and delivered correlated by `request_id`;
- a host widget that runs MainWindow's own navigation methods
  (`open_incident_timeline`, `show_incident`, `_show_evidence_tab`).

No agent, socket or production database.
"""

from __future__ import annotations

import math
import os
import time

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import shield.agent.store as store_module  # noqa: E402
from shield.agent.store import Store  # noqa: E402
from shield.common.models import Event, new_event_id  # noqa: E402
from shield.evidence.queries import EvidenceQueries  # noqa: E402


class FakeClient:
    def __init__(self) -> None:
        self.sent: list[dict] = []
        self.connected = True

    def send_command(self, msg: dict) -> bool:
        self.sent.append(dict(msg))
        return self.connected


class _Clock:
    def __init__(self, now: float) -> None:
        self._now = now

    def time(self) -> float:
        return self._now

    def __getattr__(self, name):
        return getattr(time, name)


@pytest.fixture(scope="module")
def app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.fixture
def env(app, tmp_path, monkeypatch):
    from shield.ui import i18n

    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    previous = i18n.current_lang()
    i18n.set_lang("en")
    store = Store(tmp_path / "workspace.db", allow_migration=True)
    try:
        yield store, monkeypatch
    finally:
        i18n.set_lang(previous)
        monkeypatch.undo()
        time.tzset()


def _event(store, ts, kind="ssh_login"):
    event = Event(ts, "journal", kind, {"pid": 1, "remote_ip": "203.0.113.5"},
                  event_id=new_event_id())
    store.insert_event(event)
    return event


def _incident(store, monkeypatch, instant, events, *, correlation_id, severity="critical",
              title="SSH brute force", risk_score=85):
    with monkeypatch.context() as patch:
        patch.setattr(store_module, "time", _Clock(instant))
        incident = store.open_or_update_incident(
            correlation_id=correlation_id, subject="198.51.100.7", title=title,
            severity=severity, risk_score=risk_score,
            evidence_refs=[e.event_id for e in events])
    return incident["incident_id"]


def _serve(store, request):
    payload = EvidenceQueries(store.conn, caller="test").search_events(
        start_time=request["start_time"], end_time=request["end_time"],
        kind=request["kind"], source=request["source"], origin=request["origin"],
        event_id=request["event_id"], incident_id=request["incident_id"],
        alert_id=request["alert_id"], filters=request["filters"],
        limit=request["limit"], cursor=request["cursor"])
    return {**payload, "request_id": request["request_id"]}


@pytest.fixture
def host(env):
    """Incidents and Evidence tabs inside a section tab widget, navigated by the
    real MainWindow methods."""
    from PySide6.QtWidgets import QTabWidget, QWidget

    from shield.ui.__main__ import (
        EvidenceTab,
        IncidentsTab,
        MainWindow,
        _locate_widget,
        _scrollable,
    )

    store, monkeypatch = env
    client = FakeClient()

    class Host(QWidget):
        open_incident_timeline = MainWindow.open_incident_timeline
        show_incident = MainWindow.show_incident
        _show_evidence_tab = MainWindow._show_evidence_tab

    window = Host()
    window.tabs = QTabWidget(window)
    window.incidents_tab = IncidentsTab(store, client)
    window.evidence_tab = EvidenceTab(client)
    window.evidence_tab.incident_lookup = store.incident
    window.evidence_tab.incident_navigator = window.show_incident
    section = QTabWidget()
    section.addTab(_scrollable(window.incidents_tab), "incidents")
    section.addTab(_scrollable(window.evidence_tab), "evidence")
    window.tabs.addTab(section, "section")
    window._evidence_location = _locate_widget(window.tabs, window.evidence_tab)
    window.section = section
    window.resize(1000, 500)
    window.tabs.resize(1000, 500)
    window.show()                       # real geometry for clicks and scrolling (offscreen)
    try:
        yield window, client, store, monkeypatch
    finally:
        window.hide()
        window.deleteLater()


# ------------------------------------------------------------- helpers ---


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _details(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def _overview(window):
    table = window.evidence_tab.overview
    return {table.item(r, 0).text(): table.item(r, 1).text() for r in range(table.rowCount())}


def _overview_tone(window, label):
    table = window.evidence_tab.overview
    for r in range(table.rowCount()):
        if table.item(r, 0).text() == label:
            return table.item(r, 1).data(256), table.item(r, 1).font().bold()
    raise AssertionError(label)


def _timeline_ids(window):
    table = window.evidence_tab.timeline.table
    return [table.item(r, 5).text() for r in range(table.rowCount())]


def _field(window, label):
    table = window.evidence_tab.detail
    for r in range(table.rowCount()):
        item = table.item(r, 0)
        if item is not None and item.text() == label:
            return table.item(r, 1)
    raise AssertionError(label)


def _row_of(window, incident_id):
    table = window.incidents_tab.incident_table
    for r in range(table.rowCount()):
        if table.item(r, 0).data(256) == incident_id:
            return r
    raise AssertionError(incident_id)


def _activate(window, incident_id):
    """Keyboard: select the incident row and press Enter."""
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    table = window.incidents_tab.incident_table
    row = _row_of(window, incident_id)
    table.setFocus()
    table.setCurrentCell(row, 0)
    table.selectRow(row)
    QTest.keyClick(table.viewport(), Qt.Key.Key_Return)


def _two_incidents(window, store, monkeypatch):
    a_events = [_event(store, 10_100.0), _event(store, 10_200.0)]
    b_events = [_event(store, 50_100.0, kind="usb_attach")]
    inc_a = _incident(store, monkeypatch, 10_150.0, a_events, correlation_id="A")
    inc_b = _incident(store, monkeypatch, 50_100.0, b_events, correlation_id="B",
                      severity="warning", title="USB device", risk_score=55)
    window.incidents_tab._render_incidents()
    return inc_a, a_events, inc_b, b_events


# ---------------------------------------------------- Feature A + B flow ---


def test_open_a_then_b_by_keyboard_never_shows_a_under_b(host):
    window, client, store, monkeypatch = host
    inc_a, a_events, inc_b, b_events = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    assert len(_searches(client)) == 1 and _searches(client)[0]["incident_id"] == inc_a
    assert window.tabs.currentIndex() == 0 and window.section.currentIndex() == 1  # evidence
    request_a = _searches(client)[-1]
    assert _overview(window)["Completeness"] == "Loading referenced events…"
    window.evidence_tab.on_search_result(_serve(store, request_a))
    view = _overview(window)
    assert view["Incident"] == inc_a
    assert view["Title"] == "SSH brute force" and view["Subject"] == "198.51.100.7"
    assert view["Recorded severity"].startswith("Critical · risk score 85/100")
    assert view["Handling state"] == "Open"
    assert view["First seen"] == "1970-01-01 02:49:10.000 +00:00"
    assert view["Events loaded"].startswith("2 events in this view (at most 500): 2 referenced")
    assert view["Completeness"].startswith("Search finished")
    # select an event: the existing Inspector request, original ID
    window.evidence_tab.timeline.table.selectRow(0)
    assert _details(client)[-1]["event_id"] == a_events[0].event_id
    assert _overview(window)["Selected event"] == (
        f"{a_events[0].event_id} — ● Referenced by incident {inc_a}")
    assert window.evidence_tab.inspector_source.text() == "Opened from the investigation timeline."
    stale_detail = _details(client)[-1]
    # back to incidents, open B (double-click this time)
    window.evidence_tab.overview_back_btn.click()
    assert window.section.currentIndex() == 0
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    table = window.incidents_tab.incident_table
    rect = table.visualItemRect(table.item(_row_of(window, inc_b), 0))
    QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
    assert len(_searches(client)) == 1                     # a single click only selects
    QTest.mouseDClick(table.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
    request_b = _searches(client)[-1]
    assert request_b["incident_id"] == inc_b and len(_searches(client)) == 2
    # immediately: B's context, no A rows, A's detail released
    assert _overview(window)["Incident"] == inc_b
    assert _timeline_ids(window) == []
    assert "Events loaded" in _overview(window)
    assert _overview(window)["Events loaded"].startswith("0 events")
    assert window.evidence_tab.inspector_source.text() == ""
    window.evidence_tab.on_event_detail({"request_id": stale_detail["request_id"],
                                         "event": {"event_id": a_events[0].event_id}})
    assert window.evidence_tab.detail.item(1, 0).text() != "Event ID"   # stale: ignored
    window.evidence_tab.on_search_result(_serve(store, request_a))      # late A reply
    assert _timeline_ids(window) == []
    window.evidence_tab.on_search_result(_serve(store, request_b))
    assert _timeline_ids(window) == [b_events[0].event_id]
    assert _overview(window)["Recorded severity"].startswith("Warning · risk score 55/100")


def test_returning_keeps_context_and_selection_without_new_requests(host):
    window, client, store, monkeypatch = host
    inc_a, a_events, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    window.evidence_tab.on_search_result(_serve(store, _searches(client)[-1]))
    window.evidence_tab.timeline.table.selectRow(1)
    before = len(client.sent)
    window.evidence_tab.overview_back_btn.click()
    assert window.incidents_tab._selected_incident_id() == inc_a
    window._show_evidence_tab()
    assert len(client.sent) == before                                   # nothing re-sent
    assert _overview(window)["Incident"] == inc_a
    assert _overview(window)["Selected event"].startswith(a_events[1].event_id)
    assert window.evidence_tab.timeline.selected_entry()[0]["event_id"] == a_events[1].event_id


def test_back_to_an_incident_not_in_the_list_says_so(host):
    window, client, store, monkeypatch = host
    window.evidence_tab.incident_lookup = lambda _id: None
    window.evidence_tab.open_incident_timeline("INC-GONE", 10_000.0, 10_600.0)
    window.evidence_tab.overview_back_btn.click()
    assert "INC-GONE is not in the Incidents tab list" in window.evidence_tab.overview_notice.text()
    assert _overview(window)["Incident record"] == (
        "The stored incident record could not be read; only the incident ID is known.")
    window.evidence_tab.open_incident_timeline("INC-OTHER", 10_000.0, 10_600.0)
    assert window.evidence_tab.overview_notice.text() == ""            # notice belonged to the old one


def test_close_investigation_releases_everything_and_ignores_late_replies(host):
    window, client, store, monkeypatch = host
    inc_a, a_events, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    request = _searches(client)[-1]
    window.evidence_tab.on_search_result(_serve(store, request))
    window.evidence_tab.timeline.table.selectRow(0)
    detail = _details(client)[-1]
    before = len(client.sent)
    window.evidence_tab.overview_clear_btn.click()
    assert len(client.sent) == before
    assert list(_overview(window).values()) == [
        window.evidence_tab.overview.item(0, 1).text()] and "No investigation is open" in \
        window.evidence_tab.overview.item(0, 1).text()
    assert _timeline_ids(window) == []
    assert not window.evidence_tab.overview_back_btn.isEnabled()
    assert not window.evidence_tab.overview_clear_btn.isEnabled()
    window.evidence_tab.on_event_detail({"request_id": detail["request_id"],
                                         "event": {"event_id": a_events[0].event_id}})
    window.evidence_tab.on_search_result(_serve(store, request))
    assert _timeline_ids(window) == []
    assert window.evidence_tab.detail.item(1, 0).text() != "Event ID"


def test_timeline_clear_button_also_closes_the_overview(host):
    window, client, store, monkeypatch = host
    inc_a, _a, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    window.evidence_tab.timeline.clear_btn.click()
    assert "No investigation is open" in window.evidence_tab.overview.item(0, 1).text()


# ------------------------------------------- Inspector ownership (S3-R2) ---


def test_inspector_kept_detail_is_released_when_another_incident_opens_elsewhere(host):
    window, client, store, monkeypatch = host
    inc_a, a_events, inc_b, _b = _two_incidents(window, store, monkeypatch)
    tab = window.evidence_tab
    _activate(window, inc_a)
    tab.on_search_result(_serve(store, _searches(client)[-1]))
    tab.timeline.table.selectRow(0)
    detail = _details(client)[-1]
    tab.on_event_detail({"request_id": detail["request_id"],
                         "event": {"event_id": a_events[0].event_id, "ts": 10_100.0,
                                   "incident_ids": [inc_a], "alert_ids": [7]}})
    tab.inspector_incident_btn.click()                       # from the Inspector: kept
    assert _field(window, "Event ID").text() == a_events[0].event_id
    assert tab.inspector_source.text().startswith("Kept from the Event Inspector")
    _activate(window, inc_b)                                 # from the Incidents tab: released
    assert tab.detail.item(1, 0).text() != "Event ID"
    assert tab.inspector_source.text() == ""


def test_explorer_detail_is_not_touched_by_opening_an_incident(host):
    window, client, store, monkeypatch = host
    inc_a, _a, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    tab = window.evidence_tab
    tab.open_event("explorer-event")
    request = _details(client)[-1]
    tab.on_event_detail({"request_id": request["request_id"],
                         "event": {"event_id": "explorer-event", "ts": 1.0}})
    _activate(window, inc_a)
    assert _field(window, "Event ID").text() == "explorer-event"
    assert tab.inspector_source.text() == (
        "Opened from the Evidence Explorer table or another screen.")


def test_switching_selected_events_relabels_selection_and_keeps_ownership(host):
    window, client, store, monkeypatch = host
    inc_a, a_events, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    tab = window.evidence_tab
    near = _event(store, 10_130.0, kind="totally_new_kind")
    _activate(window, inc_a)
    tab.on_search_result(_serve(store, _searches(client)[-1]))
    tab.timeline.table.selectRow(0)
    first = _details(client)[-1]
    tab.timeline.nearby_btn.click()
    tab.on_search_result(_serve(store, _searches(client)[-1]))
    row = _timeline_ids(window).index(near.event_id)
    tab.timeline.table.selectRow(row)
    second = _details(client)[-1]
    assert second["event_id"] == near.event_id
    assert _overview(window)["Selected event"] == (
        f"{near.event_id} — ○ Near in time — reference not checked")
    assert "1 only near in time" in _overview(window)["Events loaded"]
    tab.on_event_detail({"request_id": first["request_id"], "event": {"event_id": "old"}})
    assert tab.detail.item(1, 0).text() != "Event ID"                  # stale first reply
    tab.timeline.table.clearSelection()
    assert _overview(window)["Selected event"] == "No timeline row is selected."
    # unknown kind keeps its raw value next to the readable fallback
    type_cell = tab.timeline.table.item(row, 3).text()
    assert type_cell == "Unclassified type — totally_new_kind"
    known = tab.timeline.table.item(_timeline_ids(window).index(a_events[0].event_id), 3).text()
    assert known.endswith(" — ssh_login") and not known.startswith("Unclassified")


# --------------------------------------------------- errors, metadata ---


def test_error_reply_and_disconnected_client_are_shown_as_incomplete(host):
    window, client, store, monkeypatch = host
    inc_a, _a, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    request = _searches(client)[-1]
    window.evidence_tab.on_command_error({"cmd": "expert_search_events", "error": "timeout",
                                          "request_id": request["request_id"]})
    assert _overview(window)["Completeness"] == "Could not load: timeout"
    assert _overview_tone(window, "Completeness") == ("warning", True)
    client.connected = False
    _activate(window, inc_a)
    assert _overview(window)["Completeness"] == "Could not load: not_connected"


def test_missing_or_unusable_incident_times_refuse_without_a_search(host):
    window, client, store, monkeypatch = host
    tab = window.evidence_tab
    records = {"INC-BAD": {"incident_id": "INC-BAD", "title": "t", "subject": "s",
                           "state": "open", "severity": "critical", "risk_score": 90,
                           "alert_count": 1, "first_seen": 1e300, "last_seen": math.nan}}
    tab.incident_lookup = records.get
    assert not tab.open_incident_timeline("INC-BAD")
    view = _overview(window)
    assert _searches(client) == []
    assert view["First seen"] == "invalid time value (cannot be displayed)"
    assert view["Completeness"] == "No valid timestamp to build a timeline from."
    assert view["Search window"] == "No timeline is open for this incident."
    assert tab.overview_back_btn.isEnabled() and tab.overview_clear_btn.isEnabled()
    tab.overview_clear_btn.click()
    assert "No investigation is open" in tab.overview.item(0, 1).text()
    assert not tab.open_incident_timeline("INC-NONE")                  # no record, no times
    assert _overview(window)["Incident record"].startswith("The stored incident record could not")


@pytest.mark.parametrize("instant,shown", [(0.0, "1970-01-01 00:00:00.000 +00:00"),
                                           (-1.0, "1969-12-31 23:59:59.000 +00:00")])
def test_zero_and_negative_incident_times_are_real_instants(host, instant, shown):
    window, client, store, monkeypatch = host
    events = [_event(store, instant)]
    incident_id = _incident(store, monkeypatch, instant, events, correlation_id="Z")
    window.incidents_tab._render_incidents()
    _activate(window, incident_id)
    window.evidence_tab.on_search_result(_serve(store, _searches(client)[-1]))
    view = _overview(window)
    assert view["First seen"] == shown and view["Last seen"] == shown
    assert _timeline_ids(window) == [events[0].event_id]


def test_truncated_references_and_row_budget_are_flagged(host):
    window, client, store, monkeypatch = host
    tab = window.evidence_tab
    tab.incident_lookup = lambda _id: None
    tab.open_incident_timeline("INC-BIG", 10_000.0, 10_600.0)
    request = _searches(client)[-1]
    events = [{"event_id": f"e{i}", "ts": 10_000.0 + i, "row_id": i, "kind": "k",
               "source": "s", "raw_retained": False} for i in range(500)]
    tab.on_search_result({"request_id": request["request_id"], "events": events,
                          "next_cursor": "c", "refs_truncated": True, "refs_limit": 500})
    view = _overview(window)
    assert view["Events loaded"].startswith("500 events in this view (at most 500)")
    assert "INCOMPLETE: the incident has more than 500 references" in view["Completeness"]
    assert "INCOMPLETE: reached the 500-row limit" in view["Completeness"]
    assert tab.timeline.table.rowCount() == 500


def test_window_cap_for_a_long_incident_is_stated(host):
    window, client, store, monkeypatch = host
    tab = window.evidence_tab
    tab.incident_lookup = lambda _id: None
    tab.open_incident_timeline("INC-LONG", 0.0, 30 * 86400.0)
    assert "only the last 7 days were checked" in _overview(window)["Search window"]


# ------------------------------------------------ Feature C: attention ---


def test_incident_table_severity_text_is_primary_and_colour_only_emphasises(host):
    window, client, store, monkeypatch = host
    _incident(store, monkeypatch, 1_000.0, [], correlation_id="C1", severity="critical")
    _incident(store, monkeypatch, 2_000.0, [], correlation_id="C2", severity="warning")
    _incident(store, monkeypatch, 3_000.0, [], correlation_id="C3", severity="custom-level")
    window.incidents_tab._render_incidents()
    table = window.incidents_tab.incident_table
    cells = {table.item(r, 2).text(): table.item(r, 2).font().bold() for r in range(3)}
    assert cells == {"Critical": True, "Warning": True, "custom-level": False}
    assert table.horizontalHeaderItem(2).text() == "Severity"
    assert {table.item(r, 4).text() for r in range(3)} == {"Open"}            # translated state
    assert all(table.item(r, 3).text().endswith("/100") for r in range(3))    # risk kept


def test_inspector_emphasises_stored_alert_and_incident_links_only_when_present(host):
    window, client, store, monkeypatch = host
    tab = window.evidence_tab
    tab.open_event("ev-1")
    reply = _details(client)[-1]
    tab.on_event_detail({"request_id": reply["request_id"],
                         "event": {"event_id": "ev-1", "ts": 1.0, "alert_ids": [42, 43],
                                   "incident_ids": []}})
    alerts = _field(window, "Related alerts")
    assert alerts.text() == "42, 43" and alerts.font().bold()
    incidents = _field(window, "Related incidents")
    assert incidents.text() == "—" and not incidents.font().bold()


def test_literal_untrusted_text_and_original_ids(host):
    window, client, store, monkeypatch = host
    tab = window.evidence_tab
    weird = "INC-<b>x</b>"
    tab.incident_lookup = {weird: {"incident_id": weird, "title": "<i>t</i>\nnext",
                                   "subject": " s ", "state": "open", "severity": "warning",
                                   "risk_score": 60, "alert_count": 2,
                                   "first_seen": 10_000.0, "last_seen": 10_000.0}}.get
    tab.open_incident_timeline(weird)
    assert _searches(client)[-1]["incident_id"] == weird               # original ID sent
    view = _overview(window)
    assert view["Incident"] == weird and view["Title"] == "<i>t</i>?next"
    assert view["Subject"] == '" s "'


# --------------------------------------------------- D: language, safety ---


def test_language_switch_relabels_the_overview_without_requests(host):
    from shield.ui import i18n

    window, client, store, monkeypatch = host
    inc_a, _a, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    window.evidence_tab.on_search_result(_serve(store, _searches(client)[-1]))
    before = len(client.sent)
    i18n.set_lang("vi")
    window.evidence_tab.retranslate()
    window.incidents_tab.retranslate()
    view = _overview(window)
    assert view["Sự cố"] == inc_a
    assert view["Mức độ đã ghi"].startswith("Nguy cấp · điểm rủi ro 85/100")
    assert window.evidence_tab.overview_back_btn.text() == "Về sự cố trong tab Sự cố"
    table = window.incidents_tab.incident_table
    assert table.item(_row_of(window, inc_a), 2).text() == "Nguy cấp"
    i18n.set_lang("en")
    window.evidence_tab.retranslate()
    assert _overview(window)["Incident"] == inc_a
    assert len(client.sent) == before


def test_selecting_incident_rows_and_rendering_send_nothing(host):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    window, client, store, monkeypatch = host
    _two_incidents(window, store, monkeypatch)
    table = window.incidents_tab.incident_table
    table.setFocus()
    table.selectRow(0)
    QTest.keyClick(table.viewport(), Qt.Key.Key_Down)
    window.incidents_tab.refresh()
    window.evidence_tab.retranslate()
    assert client.sent == []
    assert window.incidents_tab._selected_incident_id()                 # selection survives refresh


def test_catalog_bindings_and_explorer_table_are_untouched(host):
    window, client, store, monkeypatch = host
    tab = window.evidence_tab
    tab._f_kind.setText(" spaced ")
    tab._exact_bindings = {"kind": ("﻿spaced", " spaced "), "source": None}
    tab.search()
    explorer = _searches(client)[-1]
    tab.on_search_result({"request_id": explorer["request_id"], "next_cursor": "",
                          "events": [{"event_id": "x1", "ts": 1.0, "kind": "k", "data": {}}]})
    inc_a, _a, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    _activate(window, inc_a)
    assert tab._f_kind.text() == " spaced "
    assert tab._exact_bindings["kind"] == ("﻿spaced", " spaced ")
    assert [e["event_id"] for e in tab._rows] == ["x1"]
    assert _searches(client)[-1]["kind"] == ""                          # timeline scope only


def test_reveal_scrolls_the_investigation_into_view(host):
    window, client, store, monkeypatch = host
    inc_a, _a, _inc_b, _b = _two_incidents(window, store, monkeypatch)
    from PySide6.QtWidgets import QApplication, QScrollArea

    area = window.evidence_tab.parentWidget()
    while not isinstance(area, QScrollArea):
        area = area.parentWidget()
    _activate(window, inc_a)
    QApplication.processEvents()
    assert area.verticalScrollBar().value() > 0
