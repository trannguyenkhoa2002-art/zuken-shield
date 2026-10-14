"""Sprint 6 Stage B2 — Command Center → existing investigation workflows.

The Command Center hands the selected event to the EXISTING Sprint 2–4 screens
of the full Shield window (Dynamic Event Catalog, Investigation Timeline,
Investigation Workspace) through the Stage B1 `ShieldNavigator`.

Real Qt widgets, offscreen; the real existing `MainWindow` on a disposable
fixture Store with its `SocketClient` never started. Each launched window's
client records what it is asked to send (and reports it as sent), so the real
EvidenceTab request paths run and every request is attributed to the exact
client that carried it. No production agent, socket, database or network.
"""

from __future__ import annotations

import math
import os
import tempfile
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QObject, Qt, Signal  # noqa: E402

NOW = 1_800_000_000.0


class FakeClient(QObject):
    message_received = Signal(dict)
    connection_status = Signal(bool)

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[dict] = []

    def send_command(self, msg: dict) -> bool:
        self.sent.append(dict(msg))
        return True

    def deliver(self, msg_type: str, data: dict) -> None:
        self.message_received.emit({"type": msg_type, "data": data})


def ev(event_id: str, kind: str = "process_exec", source: str = "auditd", ts=NOW, ingested=NOW + 0.5,
       **extra) -> dict:
    return {"event_id": event_id, "ts": ts, "kind": kind, "source": source, "origin": "local",
            "ts_ingested": ingested, "data": {}, **extra}


@pytest.fixture(scope="module")
def app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.fixture
def lang():
    from shield.ui import i18n

    previous = i18n.current_lang()
    i18n.set_lang("en")
    yield i18n
    i18n.set_lang(previous)


def make_window(app, client, *, navigator=None):
    from shield.ui.reference.window import ReferenceWindow

    win = ReferenceWindow(animate=False, mode="live", client=client, navigator=navigator)
    win.binding._debounce.setInterval(0)
    win.resize(1536, 1024)
    win.show()
    app.processEvents()
    return win


def wait(app, ms: int = 5) -> None:
    from PySide6.QtTest import QTest

    QTest.qWait(ms)
    app.processEvents()


class SpyNavigator(QObject):
    """Records the handoffs the Command Center asks for (window wiring tests)."""

    message = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[tuple] = []

    def available(self, name: str) -> bool:
        return True

    def open_page(self, name):
        self.calls.append(("page", name))

    def open_event(self, event_id):
        self.calls.append(("event", event_id))

    def open_incident(self, incident_id, event_id=""):
        self.calls.append(("incident", incident_id, event_id))

    def open_around(self, event):
        self.calls.append(("around", dict(event)))

    def open_catalog(self, kind, source=""):
        self.calls.append(("catalog", kind, source))

    def close(self):
        self.calls.append(("close",))


@pytest.fixture
def wired(app, lang):
    client, nav = FakeClient(), SpyNavigator()
    win = make_window(app, client, navigator=nav)
    client.connection_status.emit(True)
    search = client.sent[-1]
    try:
        yield win, client, nav, search
    finally:
        win.close()
        app.processEvents()


def deliver_rows(client, search, events) -> None:
    client.deliver("expert_search_events_result",
                   {"request_id": search["request_id"], "events": events, "next_cursor": ""})


def select(app, win, row: int) -> dict:
    win.recent.view.selectRow(row)
    wait(app)
    return [m for m in win.client.sent if m.get("cmd") == "expert_get_event"][-1]


def deliver_detail(client, request, event) -> None:
    client.deliver("expert_get_event_result", {"request_id": request["request_id"], "event": event})


# --- pure content: what the two approved panels may say -----------------------------------


def test_catalog_content_names_the_real_category_and_never_counts(lang):
    from shield.ui.reference.live import catalog_content

    idle = catalog_content("idle", None)
    assert idle["enabled"] is False and idle["target"] is None
    assert "No type counts" in idle["text"]
    shown = catalog_content("shown", ev("e1", kind="process_exec", source="auditd"))
    assert shown["enabled"] and shown["target"] == ("process_exec", "auditd")
    assert "Processes: process_exec" in shown["text"]
    assert "%" not in shown["text"] and not any(ch.isdigit() for ch in shown["text"])


def test_catalog_content_unknown_kind_is_unclassified_not_dropped(lang):
    from shield.ui.reference.live import catalog_content

    content = catalog_content("shown", ev("e1", kind="totally_new_kind", source="custom_probe"))
    assert content["target"] == ("totally_new_kind", "custom_probe")
    assert "Other / unclassified: totally_new_kind" in content["text"]
    assert "Unclassified type." in content["text"]


def test_catalog_target_keeps_identifiers_verbatim_and_display_safe(lang):
    from shield.ui.reference.live import catalog_content

    content = catalog_content("shown", ev("e1", kind=" spaced\nkind ", source="﻿src"))
    assert content["target"] == (" spaced\nkind ", "﻿src")       # the search uses the raw values
    assert "\n kind" not in content["text"] and '" spaced?kind "' in content["text"]


def test_timeline_content_separates_occurrence_and_ingestion(lang):
    from shield.ui.reference.live import timeline_content
    from shield.ui.timeline_view import format_time

    event = ev("e1", ts=NOW, ingested=NOW + 7.25)
    content = timeline_content("shown", event)
    assert f"Occurred: {format_time(NOW)}" in content["text"]
    assert f"Received by Shield: {format_time(NOW + 7.25)}" in content["text"]
    assert content["enabled"] and content["anchor"] == event and content["anchor"] is not event
    legacy = timeline_content("shown", ev("e2", ingested=0))
    assert "Received by Shield: not recorded" in legacy["text"] and legacy["enabled"]
    epoch = timeline_content("shown", ev("e3", ts=0))                     # 0 is a real instant
    assert epoch["enabled"] and "Occurred: missing" not in epoch["text"]


@pytest.mark.parametrize("bad, label", [(None, "missing"), ("", "missing"),
                                        (math.nan, "invalid"), (math.inf, "invalid"),
                                        ("soon", "invalid"), (10 ** 20, "invalid")])
def test_timeline_content_missing_or_invalid_time_opens_nothing(lang, bad, label):
    from shield.ui.reference.live import timeline_content

    content = timeline_content("shown", ev("e1", ts=bad))
    assert content["enabled"] is False and content["anchor"] is None
    assert f"Occurred: {label}" in content["text"] and "no timeline around this event" in content["text"]
    assert "1970" not in content["text"]


def test_timeline_content_states_and_scope(lang):
    from shield.ui.reference.live import error_label, timeline_content

    for state in ("idle", "pending", "not_found", "no_id", "failed", "not_sent"):
        content = timeline_content(state, None, error_label("query_busy") if state == "failed" else "")
        assert content["enabled"] is False and content["anchor"] is None
        assert "does not build a timeline from the bounded Recent Events list" in content["text"]
    busy = error_label("query_busy")
    assert f"Timeline unavailable for this selection: {busy}" in timeline_content("failed", None, busy)["text"]
    assert "the agent has no such event" in timeline_content("not_found", None)["text"]
    assert "the row has no event ID" in timeline_content("no_id", None)["text"]
    no_id = timeline_content("shown", ev(""))                              # shown but no ID: nothing to anchor
    assert no_id["enabled"] is False and no_id["anchor"] is None


def test_b2_texts_in_vietnamese(lang):
    from shield.ui.reference.live import catalog_content, timeline_content

    lang.set_lang("vi")
    timeline = timeline_content("shown", ev("e1", ingested=0))["text"]
    assert "Thời điểm xảy ra:" in timeline and "Shield nhận lúc: không ghi lại" in timeline
    assert "Bảng điều khiển không dựng dòng thời gian" in timeline
    catalog = catalog_content("shown", ev("e1", kind="process_exec"))["text"]
    assert "Shield không có số đếm theo loại." in catalog and "Tiến trình: process_exec" in catalog
    assert "Chọn một event" in timeline_content("idle", None)["text"]


# --- window wiring: panels follow the selected event by ID ---------------------------------


def test_panels_follow_selection_and_reject_late_detail(app, wired):
    win, client, nav, search = wired
    deliver_rows(client, search, [ev("A", kind="ssh_auth_failure", source="journal"),
                                  ev("B", kind="usb_added", source="kernel", ts=NOW - 5)])
    first = select(app, win, 0)
    second = select(app, win, 1)                                           # rapid change
    assert win._around_anchor is None and win._catalog_target is None    # pending, nothing to open
    deliver_detail(client, first, ev("A", kind="ssh_auth_failure", source="journal"))  # late reply
    assert win._around_anchor is None and "Selected event: A" not in win.timeline._unavailable
    deliver_detail(client, second, ev("B", kind="usb_added", source="kernel", ts=NOW - 5))
    assert win._around_anchor["event_id"] == "B" and win._catalog_target == ("usb_added", "kernel")
    assert "Selected event: B" in win.timeline._unavailable and win.timeline.expand_btn.isEnabled()
    win.timeline.expand_btn.click()
    win.top_types.activated.emit()
    assert nav.calls[-2] == ("around", ev("B", kind="usb_added", source="kernel", ts=NOW - 5))
    assert nav.calls[-1] == ("catalog", "usb_added", "kernel")
    win.recent.view.clearSelection()
    wait(app)
    assert win._around_anchor is None and not win.timeline.expand_btn.isEnabled()


def test_disabled_handoffs_send_nothing(app, wired):
    from PySide6.QtCore import QPointF
    from PySide6.QtGui import QMouseEvent
    from PySide6.QtTest import QTest

    win, client, nav, search = wired
    deliver_rows(client, search, [ev("A", ts=None)])
    request = select(app, win, 0)
    deliver_detail(client, request, ev("A", ts=None))
    assert not win.timeline.expand_btn.isEnabled()
    win.timeline.expand_btn.click()
    assert all(call[0] != "around" for call in nav.calls)
    # Top types is activatable for a selected type; with nothing selected it is not.
    win.recent.view.clearSelection()
    wait(app)
    press = QMouseEvent(QMouseEvent.Type.MouseButtonRelease, QPointF(40, 40), QPointF(40, 40),
                        Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    win.top_types.mouseReleaseEvent(press)
    QTest.keyClick(win.top_types, Qt.Key.Key_Return)
    assert all(call[0] != "catalog" for call in nav.calls)
    assert win.top_types.focusPolicy() == Qt.FocusPolicy.NoFocus


def test_top_types_keyboard_and_click_activation(app, wired):
    from PySide6.QtCore import QPointF
    from PySide6.QtGui import QMouseEvent
    from PySide6.QtTest import QTest

    win, client, nav, search = wired
    deliver_rows(client, search, [ev("A", kind="file_modified", source="fim")])
    request = select(app, win, 0)
    deliver_detail(client, request, ev("A", kind="file_modified", source="fim"))
    assert win.top_types.focusPolicy() == Qt.FocusPolicy.StrongFocus
    QTest.keyClick(win.top_types, Qt.Key.Key_Space)
    release = QMouseEvent(QMouseEvent.Type.MouseButtonRelease, QPointF(40, 40), QPointF(40, 40),
                          Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
    win.top_types.mouseReleaseEvent(release)
    assert [c for c in nav.calls if c[0] == "catalog"] == [("catalog", "file_modified", "fim")] * 2


def test_incident_link_carries_the_selected_event(app, wired):
    win, client, nav, search = wired
    deliver_rows(client, search, [ev("A", incident_ids=["inc-9"])])
    request = select(app, win, 0)
    deliver_detail(client, request, ev("A", incident_ids=["inc-9"]))
    win.inspector._link("incident")
    assert nav.calls[-1] == ("incident", "inc-9", "A")


def test_no_counts_from_the_bounded_sample(app, wired):
    win, client, _nav, search = wired
    deliver_rows(client, search, [ev(f"E{i}", kind="process_exec") for i in range(7)])
    request = select(app, win, 0)
    deliver_detail(client, request, ev("E0", kind="process_exec"))
    text = win.top_types._unavailable
    assert "7" not in text and "%" not in text and "Processes: process_exec" in text


def test_dashboard_close_retires_panels_and_handoffs(app, lang):
    client, nav = FakeClient(), SpyNavigator()
    win = make_window(app, client, navigator=nav)
    client.connection_status.emit(True)
    deliver_rows(client, client.sent[-1], [ev("A")])
    request = select(app, win, 0)
    win.close()
    app.processEvents()
    sent = len(client.sent)
    deliver_detail(client, request, ev("A"))                               # late reply after close
    win.timeline.expand_btn.click()
    win.top_types.activated.emit()
    assert len(client.sent) == sent and nav.calls == [("close",)]
    assert win._around_anchor is None and win._catalog_target is None


def test_forensic_strings_render_literally_in_b2_panels(app, wired):
    win, client, _nav, search = wired
    hostile = ev("<b>id</b>", kind="<i>k</i>", source="<a href='x'>s</a>")
    deliver_rows(client, search, [hostile])
    request = select(app, win, 0)
    deliver_detail(client, request, hostile)
    assert "Selected event: <b>id</b>" in win.timeline._unavailable
    assert "<i>k</i>" in win.top_types._unavailable                      # painted with drawText: literal


# --- navigator handoffs to the REAL existing screens ------------------------------------------


@pytest.fixture
def fixture_db(lang, monkeypatch):
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    from _reference_fake_agent import build_fixture

    work = Path(tempfile.mkdtemp(prefix="b2db-", dir=os.environ.get("TMPDIR")))
    db = work / "fixture.db"
    info = build_fixture(db, now=time.time())
    monkeypatch.setenv("SHIELD_DB", str(db))
    return db, info


@pytest.fixture
def navigator(app, fixture_db, monkeypatch):
    """Real existing MainWindow factory; its SocketClient never starts. Every
    window's sends are recorded per client instance."""
    from shield.ui import client as client_module
    from shield.ui.reference.live import ShieldNavigator

    monkeypatch.setattr(client_module.SocketClient, "start", lambda self: None)
    built: list = []
    nav = ShieldNavigator()
    messages: list[str] = []
    nav.message.connect(messages.append)
    original = nav._factory

    def factory():
        window = original()
        window.sent = []

        def send_command(msg: dict, _sent=window.sent) -> bool:
            _sent.append(dict(msg))
            return True

        window.client.send_command = send_command
        built.append(window)
        return window

    nav._factory = factory
    try:
        yield nav, built, messages, fixture_db[1]
    finally:
        nav.close()
        app.processEvents()


def expert(window, cmd: str) -> list[dict]:
    return [m for m in window.sent if m.get("cmd") == cmd]


def connected(nav):
    window = nav._main()
    window.client.connection_status.emit(True)
    return window


def test_catalog_handoff_runs_the_existing_catalog_search(app, navigator):
    nav, _built, messages, _info = navigator
    window = connected(nav)
    assert nav.open_catalog("process_exec", "auditd")
    tab = window.evidence_tab
    assert tab.category_combo.currentData() == "processes"
    searches = expert(window, "expert_search_events")
    assert len(searches) == 1                                              # the catalog's own search
    assert searches[0]["kind"] == "process_exec" and searches[0]["source"] == ""   # auditd not listed yet
    assert tab._exact_bindings["kind"] == ("process_exec", "process_exec")
    assert "from any source (source auditd is not listed" in messages[-1]
    assert messages[-1].startswith("Opened in the full Shield application")
    # once that window has seen the pair, the exact source is used
    tab.on_event(ev("live-1", kind="process_exec", source="auditd", ts=time.time()))
    assert nav.open_catalog("process_exec", "auditd")
    searches = expert(window, "expert_search_events")
    assert searches[-1]["kind"] == "process_exec" and searches[-1]["source"] == "auditd"
    assert "process_exec from auditd" in messages[-1]
    assert tab._session.state == "pending"                                 # existing session owns it


def test_catalog_handoff_unknown_kind_selects_category_and_sends_nothing(app, navigator):
    nav, _built, messages, _info = navigator
    window = connected(nav)
    before = len(window.sent)
    assert nav.open_catalog("totally_new_kind", "custom_probe")
    assert window.evidence_tab.category_combo.currentData() == "other"
    assert window.sent[before:] == [] and not nav._queued
    assert "not listed in Shield's catalog yet" in messages[-1] and "no search was sent" in messages[-1]


def test_catalog_handoff_unknown_kind_listed_once_observed(app, navigator):
    nav, _built, _messages, _info = navigator
    window = connected(nav)
    window.evidence_tab.on_event(ev("x", kind="totally_new_kind", source="custom_probe", ts=time.time()))
    assert nav.open_catalog("totally_new_kind", "custom_probe")
    last = expert(window, "expert_search_events")[-1]
    assert (last["kind"], last["source"]) == ("totally_new_kind", "custom_probe")


def test_around_handoff_uses_the_existing_timeline_and_inspector(app, navigator):
    from shield.ui.timeline_view import TARGET_EVENT

    nav, _built, messages, _info = navigator
    window = connected(nav)
    anchor = ev("ev-proc-2", ts=time.time() - 120)
    assert nav.open_around(anchor)
    model = window.evidence_tab.timeline.model
    assert model.target == TARGET_EVENT and model.anchor["event_id"] == "ev-proc-2"
    searches, details = expert(window, "expert_search_events"), expert(window, "expert_get_event")
    assert len(searches) == 1 and searches[0]["incident_id"] == "" and searches[0]["limit"] <= 100
    assert [d["event_id"] for d in details] == ["ev-proc-2"]
    assert messages[-1] == "Opened in the full Shield application: timeline around event ev-proc-2."
    # repeated click: nothing relaunched
    assert nav.open_around(anchor)
    assert len(expert(window, "expert_search_events")) == 1 and len(expert(window, "expert_get_event")) == 1
    assert messages[-1].startswith("Already open")


@pytest.mark.parametrize("ts", [None, math.nan, "x"])
def test_around_handoff_refused_without_usable_time(app, navigator, ts):
    nav, built, messages, _info = navigator
    assert nav.open_around(ev("e1", ts=ts)) is False
    assert built == [] and nav.window is None                              # no window, nothing sent
    assert "no usable occurrence time" in messages[-1]


def test_incident_handoff_preserves_event_and_does_not_duplicate(app, navigator):
    from shield.ui.timeline_view import TARGET_INCIDENT

    nav, _built, messages, info = navigator
    window = connected(nav)
    incident = info["incident_id"]
    assert nav.open_incident(incident, "ev-ssh-1")
    tab = window.evidence_tab
    assert tab.timeline.model.target == TARGET_INCIDENT and tab.timeline.model.incident_id == incident
    searches, details = expert(window, "expert_search_events"), expert(window, "expert_get_event")
    assert [s["incident_id"] for s in searches] == [incident]
    assert [d["event_id"] for d in details] == ["ev-ssh-1"]               # selected event kept
    assert tab._context.incident_id == incident and tab._context.record is not None
    assert messages[-1] == f"Opened in the full Shield application: investigation of incident {incident}."
    for _ in range(3):                                                     # repeated clicks
        assert nav.open_incident(incident, "ev-ssh-1")
    assert len(expert(window, "expert_search_events")) == 1 and len(expert(window, "expert_get_event")) == 1
    assert messages[-1].startswith("Already open")
    # a different event of the same investigation: its detail, no new investigation
    nav.open_incident(incident, "ev-proc-2")
    assert len(expert(window, "expert_search_events")) == 1
    assert [d["event_id"] for d in expert(window, "expert_get_event")] == ["ev-ssh-1", "ev-proc-2"]


def test_incident_handoff_with_no_linked_event(app, navigator):
    nav, _built, _messages, info = navigator
    window = connected(nav)
    assert nav.open_incident(info["incident_id"])
    assert expert(window, "expert_get_event") == []
    assert len(expert(window, "expert_search_events")) == 1


def test_missing_incident_is_reported_and_nothing_is_searched(app, navigator):
    nav, _built, messages, _info = navigator
    window = connected(nav)
    assert nav.open_incident("no-such-incident", "ev-ssh-1")
    assert expert(window, "expert_search_events") == []                   # never a guessed window
    assert messages[-1] == "Incident no-such-incident: no stored record was found. No timeline search was sent."
    assert window.evidence_tab._context.refused
    # no incident is created: the store still has no such record
    assert window.store.incident("no-such-incident") is None


def test_unreadable_incident_record_is_reported_verbatim(app, navigator):
    from shield.ui.investigation_view import IncidentRecordUnavailable

    nav, _built, messages, info = navigator
    window = connected(nav)

    def locked(_incident_id):
        raise IncidentRecordUnavailable("database is locked")

    window.evidence_tab.incident_lookup = locked
    assert nav.open_incident(info["incident_id"])
    assert expert(window, "expert_search_events") == []
    assert messages[-1] == (f"Incident {info['incident_id']}: its stored record could not be read "
                            "(database is locked). No timeline search was sent.")


def test_incident_without_usable_time_is_reported(app, navigator):
    nav, _built, messages, info = navigator
    window = connected(nav)
    window.evidence_tab.incident_lookup = lambda incident_id: {"incident_id": incident_id, "first_seen": None,
                                                               "last_seen": None}
    assert nav.open_incident(info["incident_id"])
    assert expert(window, "expert_search_events") == []
    assert messages[-1].endswith("the stored record has no usable time. No timeline search was sent.")


@pytest.mark.parametrize("code, shown", [("query_busy", "query_busy"), ("query_timeout", "query_timeout"),
                                         ("audit_failed", "audit_failed")])
def test_handoff_query_errors_are_shown_by_the_existing_timeline(app, navigator, code, shown):
    from shield.ui.evidence_view import SEARCH_ERROR

    nav, _built, _messages, info = navigator
    window = connected(nav)
    nav.open_incident(info["incident_id"], "ev-ssh-1")
    request = expert(window, "expert_search_events")[0]
    window.on_message({"type": "command_error",
                       "data": {"cmd": "expert_search_events", "error": code, "request_id": request["request_id"]}})
    model = window.evidence_tab.timeline.model
    assert model.linked.state == SEARCH_ERROR and model.linked.error == shown
    status = window.evidence_tab.timeline.status_label.text()
    assert status and "Search finished" not in status
    # a failed investigation may be retried: it is not "already open"
    nav.open_incident(info["incident_id"], "ev-ssh-1")
    assert len(expert(window, "expert_search_events")) == 2


@pytest.mark.parametrize("code", ["query_busy", "query_timeout", "audit_failed"])
def test_command_center_query_error_states(app, wired, code):
    from shield.ui.reference.live import error_label

    win, client, _nav, search = wired
    client.deliver("command_error", {"cmd": "expert_search_events", "error": code,
                                     "request_id": search["request_id"]})
    assert error_label(code) in win.recent.status_label.toolTip()
    deliver_rows(client, search, [ev("A")])                                # late page of a failed search
    assert win.recent.model.rowCount() == 0
    client.deliver("expert_search_events_result", {"request_id": "other", "events": [ev("Z")]})
    assert win.recent.model.rowCount() == 0


def test_detail_error_makes_the_timeline_panel_unavailable(app, wired):
    from shield.ui.reference.live import error_label

    win, client, _nav, search = wired
    deliver_rows(client, search, [ev("A")])
    request = select(app, win, 0)
    client.deliver("command_error", {"cmd": "expert_get_event", "error": "audit_failed",
                                     "request_id": request["request_id"]})
    assert f"Timeline unavailable for this selection: {error_label('audit_failed')}" in win.timeline._unavailable
    assert not win.timeline.expand_btn.isEnabled() and win._catalog_target is None


# --- lifecycle: B2 handoffs inherit the B1 connection gate ------------------------------------


def emit_from_thread(client, connected_: bool) -> None:
    worker = threading.Thread(target=client.connection_status.emit, args=(connected_,))
    worker.start()
    worker.join(5)
    assert not worker.is_alive()


def test_connection_loss_during_handoff_times_out_without_sending(app, navigator):
    nav, _built, messages, info = navigator
    assert nav.open_incident(info["incident_id"], "ev-ssh-1")             # queued: not connected
    window = nav.window
    assert len(nav._queued) == 1 and messages[-1].startswith("Waiting")
    window.client.connection_status.emit(False)                            # lost before connecting
    assert len(nav._queued) == 1 and expert(window, "expert_search_events") == []
    nav._wait.timeout.emit()                                               # the existing give-up path
    assert nav._queued == [] and messages[-1].startswith("The Shield window could not reach the agent")
    window.client.connection_status.emit(True)                             # late connection: nothing replays
    assert expert(window, "expert_search_events") == [] and expert(window, "expert_get_event") == []


def test_rapid_handoffs_keep_only_the_latest_intent(app, navigator):
    nav, _built, _messages, info = navigator
    nav.open_catalog("process_exec")
    nav.open_around(ev("ev-proc-2", ts=time.time()))
    nav.open_incident(info["incident_id"], "ev-ssh-1")                     # latest
    window = nav.window
    assert len(nav._queued) == 1
    window.client.connection_status.emit(True)
    searches = expert(window, "expert_search_events")
    assert [s["incident_id"] for s in searches] == [info["incident_id"]]  # no catalog/around search
    assert [d["event_id"] for d in expert(window, "expert_get_event")] == ["ev-ssh-1"]


def test_old_client_queued_notification_cannot_run_a_b2_handoff(app, navigator):
    nav, built, _messages, info = navigator
    assert nav.open_catalog("process_exec")                               # A: queued
    first = nav.window
    emit_from_thread(first.client, True)                                   # old True queued in Qt
    assert first.close() is True                                           # retired, no events processed
    assert nav.open_incident(info["incident_id"], "ev-ssh-1")             # B: fresh window, queued
    second = nav.window
    assert second is not first and second.client is not first.client and second.store is not first.store
    app.processEvents()                                                    # stale A delivery
    assert expert(second, "expert_search_events") == [] and expert(second, "expert_get_event") == []
    assert expert(first, "expert_search_events") == [] and len(nav._queued) == 1
    emit_from_thread(second.client, True)                                  # B's own connection
    app.processEvents()
    assert [s["incident_id"] for s in expert(second, "expert_search_events")] == [info["incident_id"]]
    emit_from_thread(second.client, True)                                  # duplicate: no repeat
    app.processEvents()
    assert len(expert(second, "expert_search_events")) == 1 and len(built) == 2


def test_repeated_close_reopen_with_b2_handoffs(app, navigator):
    nav, built, _messages, _info = navigator
    for i in range(3):
        nav.open_around(ev(f"ev-{i}", ts=time.time()))
        built[-1].client.connection_status.emit(True)
        assert len(expert(built[-1], "expert_search_events")) == 1
        built[-1].close()
        built[-1].client.connection_status.emit(True)                     # old: inert
        assert nav.window is None
    assert nav.retired_count == 3 and len(built) == 3
    assert all(len(expert(w, "expert_search_events")) == 1 for w in built)


def test_refused_close_keeps_the_window_for_a_handoff(app, fixture_db, monkeypatch):
    from shield.ui import client as client_module
    from shield.ui.__main__ import MainWindow
    from shield.ui.reference.live import ShieldNavigator

    monkeypatch.setattr(client_module.SocketClient, "start", lambda self: None)

    class Refusing(MainWindow):
        refuse = True

        def closeEvent(self, event) -> None:  # noqa: N802
            if self.refuse:
                event.ignore()
                return
            super().closeEvent(event)

    built: list = []

    def factory():
        window = Refusing()
        window.sent = []
        window.client.send_command = lambda msg, _s=window.sent: (_s.append(dict(msg)), True)[1]
        built.append(window)
        return window

    nav = ShieldNavigator(factory=factory)
    try:
        nav.open_catalog("process_exec")
        window = nav.window
        assert window.close() is False                                     # refused: still usable
        window.client.connection_status.emit(True)
        assert nav.window is window and nav.retired_count == 0
        assert len(expert(window, "expert_search_events")) == 1
    finally:
        for window in built:
            window.refuse = False
        nav.close()
        app.processEvents()


def test_navigator_close_drops_queued_b2_intent(app, navigator):
    nav, _built, _messages, info = navigator
    nav.open_incident(info["incident_id"], "ev-ssh-1")
    window = nav.window
    nav.close()
    window.client.connection_status.emit(True)
    assert expert(window, "expert_search_events") == [] and expert(window, "expert_get_event") == []
    assert nav.open_catalog("process_exec") is False and nav.open_around(ev("e", ts=1.0)) is False


def test_notices_are_plain_text_and_translated(app, navigator):
    nav, _built, messages, _info = navigator
    window = connected(nav)
    from shield.ui import i18n

    i18n.set_lang("vi")
    nav.open_incident("<b>x</b>")
    assert messages[-1] == ("Sự cố <b>x</b>: không tìm thấy bản ghi đã lưu. "
                            "Không gửi tìm kiếm dòng thời gian nào.")
    assert expert(window, "expert_search_events") == []


# --- B1 race found by the B2 end-to-end probe: "connected" before the gate subscribed ---------


@pytest.fixture
def early(app, fixture_db, monkeypatch):
    """Real MainWindow whose client reports connected (real signal, from a
    finite thread) DURING construction — queued to the window before the
    navigator's gate exists, as a fast real socket can do."""
    from shield.ui import client as client_module
    from shield.ui.__main__ import MainWindow
    from shield.ui.reference.live import ShieldNavigator

    monkeypatch.setattr(client_module.SocketClient, "start", lambda self: None)
    built: list = []
    state = {"early": True}

    def factory():
        window = MainWindow()
        window.sent = []
        window.client.send_command = lambda msg, _s=window.sent: (_s.append(dict(msg)), True)[1]
        if state["early"]:
            emit_from_thread(window.client, True)
        built.append(window)
        return window

    nav = ShieldNavigator(factory=factory)
    try:
        yield nav, built, state, fixture_db[1]
    finally:
        nav.close()
        app.processEvents()


def test_connection_reported_before_subscription_still_runs_the_intent_once(app, early):
    nav, built, _state, info = early
    assert nav.open_incident(info["incident_id"], "ev-ssh-1")
    window = built[0]
    assert not window._connected and len(nav._queued) == 1               # nothing processed yet
    app.processEvents()
    assert window._connected and nav._queued == []
    assert [s["incident_id"] for s in expert(window, "expert_search_events")] == [info["incident_id"]]
    assert [d["event_id"] for d in expert(window, "expert_get_event")] == ["ev-ssh-1"]
    window.client.connection_status.emit(True)                             # later notifications: no repeat
    nav._gate.recheck()
    app.processEvents()
    assert len(expert(window, "expert_search_events")) == 1 and len(expert(window, "expert_get_event")) == 1


def test_recheck_never_runs_an_intent_for_an_unconnected_or_retired_window(app, early):
    nav, built, state, _info = early
    state["early"] = False
    nav.open_event("ev-ssh-1")
    first, old_gate = built[0], nav._gate
    app.processEvents()                                                    # recheck: window not connected
    assert len(nav._queued) == 1 and expert(first, "expert_get_event") == []
    first.close()
    nav.open_event("ev-usb-3")                                             # fresh window, queued
    second = built[1]
    first._connected = True                                                # old window "connected"
    old_gate.recheck()                                                     # retired gate: inert
    nav._on_gate_recheck(old_gate)
    app.processEvents()
    assert len(nav._queued) == 1 and expert(second, "expert_get_event") == []
    second.client.connection_status.emit(True)
    assert [d["event_id"] for d in expert(second, "expert_get_event")] == ["ev-usb-3"]


def test_early_connection_with_stale_old_notification_and_new_window(app, early):
    """Task 060 sequence with the recheck present: the old client's queued True
    must still never run the new window's intent."""
    nav, built, state, info = early
    state["early"] = False
    nav.open_catalog("process_exec")
    first = built[0]
    emit_from_thread(first.client, True)
    first.close()
    nav.open_incident(info["incident_id"])
    second = built[1]
    app.processEvents()
    assert expert(second, "expert_search_events") == [] and len(nav._queued) == 1
    emit_from_thread(second.client, True)
    app.processEvents()
    assert [s["incident_id"] for s in expert(second, "expert_search_events")] == [info["incident_id"]]
