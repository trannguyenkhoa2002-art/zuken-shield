"""Sprint 6 Stage B1 — regression tests for Codex Task 055 findings B1-R1..R6
(B1-R2 extended by Codex Tasks 057 and 059).

Real Qt widgets, offscreen; a fake client object or a private fake agent; the
real existing `MainWindow` on a disposable fixture Store. No production agent,
socket, database or network.
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QObject, Qt, Signal  # noqa: E402

QUERY_COMMANDS = {"expert_search_events", "expert_get_event"}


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


def ev(event_id: str, ts: float = 1_800_000_000.0, kind: str = "process_exec", source: str = "auditd",
       **extra) -> dict:
    return {"event_id": event_id, "ts": ts, "kind": kind, "source": source, "origin": "local",
            "ts_ingested": ts + 0.5, "data": {"exe": f"/usr/bin/{event_id}"}, **extra}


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


def wait(app, ms: int) -> None:
    from PySide6.QtTest import QTest

    QTest.qWait(ms)
    app.processEvents()


def make_window(app, client, *, debounce: int = 0, navigator=None):
    from shield.ui.reference.window import ReferenceWindow

    win = ReferenceWindow(animate=False, mode="live", client=client, navigator=navigator)
    win.binding._debounce.setInterval(debounce)
    win.resize(1536, 1024)
    win.show()
    app.processEvents()
    return win


@pytest.fixture
def live(app, lang):
    client = FakeClient()
    win = make_window(app, client)
    try:
        yield win, client
    finally:
        assert {m.get("cmd") for m in client.sent} <= QUERY_COMMANDS, client.sent
        win.close()
        app.processEvents()


def connect(client) -> dict:
    client.connection_status.emit(True)
    return client.sent[-1]


def page(client, request, events, cursor=""):
    client.deliver("expert_search_events_result",
                   {"request_id": request["request_id"], "events": events, "next_cursor": cursor})


def details(client) -> list[dict]:
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def selected_ids(win) -> list[str]:
    rows = win.recent.view.selectionModel().selectedRows()
    return [win.recent.model.events[r.row()].event_id for r in rows]


# --- B1-R1: literal evidence rendering --------------------------------------------------


def assert_renders_literally(app, label, literal: str) -> None:
    """Rendering-level check (not just `.text()`): the label is PlainText,
    selecting exactly len(literal) visible characters yields the literal, and
    its pixels equal those of a reference PlainText label with that text."""
    from PySide6.QtWidgets import QLabel

    assert label.textFormat() == Qt.TextFormat.PlainText, label.textFormat()
    flags = label.textInteractionFlags()
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    label.setSelection(0, len(literal))
    assert label.selectedText().replace(" ", "\n") == literal
    label.setSelection(0, 0)
    label.setTextInteractionFlags(flags)
    reference = QLabel(label.parentWidget())
    reference.setTextFormat(Qt.TextFormat.PlainText)
    reference.setFont(label.font())
    reference.setStyleSheet(label.styleSheet())
    reference.setWordWrap(label.wordWrap())
    reference.setAlignment(label.alignment())
    reference.setGeometry(label.geometry())
    reference.setText(label.text())
    app.processEvents()
    assert label.grab().toImage() == reference.grab().toImage()
    reference.deleteLater()


def tooltip_shows(tip: str) -> str:
    """What a tooltip actually displays: Qt renders it as rich text when it
    looks like HTML, so its displayed text is the document's plain text."""
    from PySide6.QtGui import QTextDocument
    from PySide6.QtGui import Qt as GQt

    if GQt.mightBeRichText(tip):
        document = QTextDocument()
        document.setHtml(tip)
        return document.toPlainText()
    return tip


HOSTILE_KIND = "<b>INJECTED</b>"
HOSTILE_SOURCE = '<i>src</i> & "quoted" &amp;'
HOSTILE_RAW = "<b>RAW LINE</b> & <script>alert(1)</script>"


def _show_hostile_event(app, win, client):
    event = ev('id"><a href="evil">x', kind=HOSTILE_KIND, source=HOSTILE_SOURCE,
               raw_retained=True, raw=HOSTILE_RAW, incident_ids=['<a href="https://evil">'])
    request = connect(client)
    page(client, request, [event])
    win.recent.view.selectRow(0)
    wait(app, 20)
    client.deliver("expert_get_event_result", {"request_id": details(client)[-1]["request_id"],
                                               "event": event})
    return event


def test_r1_inspector_renders_kind_source_and_raw_literally(app, live):
    win, client = live
    event = _show_hostile_event(app, win, client)
    ins = win.inspector
    assert_renders_literally(app, ins.event_title, HOSTILE_KIND)          # unknown kind → raw title
    fields = {lab.text(): val for lab, val, _c in ins.rows}
    assert_renders_literally(app, fields["Kind"], HOSTILE_KIND)
    assert_renders_literally(app, fields["Source"], HOSTILE_SOURCE)
    assert_renders_literally(app, ins.details, HOSTILE_RAW)
    assert tooltip_shows(fields["Source"].toolTip()) == HOSTILE_SOURCE
    assert tooltip_shows(ins.details.toolTip()) == HOSTILE_RAW
    # table tooltips (Kind / Source columns) display the literal strings
    model = win.recent.model
    assert tooltip_shows(model.data(model.index(0, 3), Qt.ItemDataRole.ToolTipRole)) == HOSTILE_SOURCE
    assert HOSTILE_KIND in tooltip_shows(model.data(model.index(0, 2), Qt.ItemDataRole.ToolTipRole))
    assert event["event_id"] == ins._link_targets["explorer"]


def test_r1_links_carry_only_fixed_actions_and_escaped_text(app, live):
    win, client = live
    event = _show_hostile_event(app, win, client)
    links = {lab.text(): val.text() for lab, val in win.inspector.related}
    for markup in (links["Explorer"], links["Investigation"]):
        assert "evil" not in markup and 'id"' not in markup                # no evidence in markup
    assert '<a href="explorer"' in links["Explorer"] and '<a href="incident"' in links["Investigation"]
    opened, incidents = [], []
    win.inspector.explorer_requested.connect(opened.append)
    win.inspector.incident_requested.connect(incidents.append)
    for bogus in ("https://evil", "explorer:evil", "incident:evil", "javascript:alert(1)", ""):
        win.inspector._link(bogus)
    assert opened == [] and incidents == []
    win.inspector._link("explorer")
    win.inspector._link("incident")
    assert opened == [event["event_id"]] and incidents == ['<a href="https://evil">']
    # plain related values (counts / signature) are PlainText too
    plain_vals = [val for lab, val in win.inspector.related if lab.text() in ("Linked alerts", "Signature")]
    assert all(v.textFormat() == Qt.TextFormat.PlainText for v in plain_vals)


def test_r1_error_texts_render_literally(app, live):
    win, client = live
    request = connect(client)
    client.deliver("command_error", {"cmd": "expert_search_events", "error": "<b>boom</b> & co",
                                     "request_id": request["request_id"]})
    status = "Could not load: <b>boom</b> & co"
    assert win.recent.status_label.accessibleName() == status
    assert_renders_literally(app, win.recent.status_label, status)
    assert tooltip_shows(win.recent.status_label.toolTip()) == status
    win.binding.refresh()                                                  # explicit new search
    page(client, client.sent[-1], [ev("e1")])
    win.recent.view.selectRow(0)
    wait(app, 20)
    client.deliver("command_error", {"cmd": "expert_get_event", "error": "<i>bad</i>",
                                     "request_id": details(client)[-1]["request_id"]})
    assert_renders_literally(app, win.inspector.details,
                             "<i>bad</i>. This is a query failure, NOT a missing event.")


def test_r1_agent_error_reason_and_notices_render_literally(app, lang):
    from shield.ui.reference.live import ShieldNavigator
    from shield.ui.reference.window import ReferenceWindow

    win = ReferenceWindow(animate=False, mode="live", client=None, agent_error="<b>no</b> socket & path")
    win.show()
    app.processEvents()
    try:
        assert_renders_literally(app, win.topbar.agent_sub, "<b>no</b> socket & path")

        def broken():
            raise SystemExit("<b>db</b> unavailable")

        nav = ShieldNavigator(factory=broken)
        nav.message.connect(win._notice)
        nav.open_page("Incidents")
        assert_renders_literally(app, win.toast, "Could not open the Shield pages: <b>db</b> unavailable")
    finally:
        win.close()


# --- B1-R2: a closed MainWindow is never reused --------------------------------------------


@pytest.fixture
def fixture_db(lang, monkeypatch):
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    from _reference_fake_agent import build_fixture

    work = Path(tempfile.mkdtemp(prefix="r2db-", dir=os.environ.get("TMPDIR")))
    db = work / "fixture.db"
    info = build_fixture(db, now=time.time())
    monkeypatch.setenv("SHIELD_DB", str(db))
    return db, info


@pytest.fixture
def navigator(app, fixture_db, monkeypatch):
    """Real existing MainWindow factory; its SocketClient never starts."""
    from shield.ui import client as client_module
    from shield.ui.reference.live import ShieldNavigator

    monkeypatch.setattr(client_module.SocketClient, "start", lambda self: None)
    nav = ShieldNavigator()
    try:
        yield nav, fixture_db[1]
    finally:
        nav.close()
        app.processEvents()


def test_r2_closed_main_window_is_replaced_by_a_fresh_one(app, navigator):
    import sqlite3

    from shield.ui.__main__ import _locate_widget

    nav, info = navigator
    assert nav.open_page("Incidents")
    first = nav.window
    first_store, first_client = first.store, first.client
    first.close()
    wait(app, 10)
    assert nav.window is None and nav.retired_count == 1
    with pytest.raises(sqlite3.ProgrammingError):
        first_store.conn.execute("SELECT 1")                               # its Store really closed
    assert nav.open_page("Incidents")
    second = nav.window
    assert second is not first
    assert second.store is not first_store and second.client is not first_client
    assert second.store.incident(info["incident_id"]) is not None          # fresh Store usable
    assert second.tabs.currentIndex() == _locate_widget(second.tabs, second.incidents_tab)[0]
    assert second.isVisible()


def test_r2_queued_navigation_never_targets_a_retired_window(app, navigator, monkeypatch):
    from shield.ui.__main__ import EvidenceTab

    nav, _info = navigator
    opened = []
    monkeypatch.setattr(EvidenceTab, "open_event", lambda self, event_id: opened.append(event_id))
    assert nav.open_event("ev-ssh-1")                                      # queued: not connected
    old = nav.window
    old_client = old.client
    old.close()
    wait(app, 10)
    assert nav._queued == [] and nav.window is None
    old_client.connection_status.emit(True)                                # late callback, old window
    assert opened == []
    assert nav.open_event("ev-usb-3")                                      # fresh window, own queue
    nav.window.client.connection_status.emit(True)
    assert opened == ["ev-usb-3"]


def test_r2_repeated_close_is_safe_and_does_not_reclose(app, navigator, monkeypatch):
    from shield.ui.__main__ import MainWindow

    nav, _info = navigator
    closes = []
    original = MainWindow.closeEvent
    monkeypatch.setattr(MainWindow, "closeEvent", lambda self, e: (closes.append(self), original(self, e)))
    assert nav.open_page("Incidents")
    window = nav.window
    window.close()
    wait(app, 10)
    nav.close()                                                            # must not close it again
    nav.close()
    assert closes == [window]
    assert nav.closed and not nav.open_page("Incidents")                   # closed navigator refuses


# --- B1-R2 round 2 (Task 058): no wait between close and the callback ----------------------
#
# These tests never call wait()/processEvents() between closing the launched
# window and delivering its client's connection callback: the Task 057 race
# lived exactly in that interval.


@pytest.fixture
def spied(app, fixture_db, monkeypatch):
    """Navigator over the REAL MainWindow class (disposable Store, client never
    started), counting factory builds and recording EvidenceTab.open_event."""
    from shield.ui import client as client_module
    from shield.ui.__main__ import EvidenceTab, MainWindow
    from shield.ui.reference.live import ShieldNavigator

    monkeypatch.setattr(client_module.SocketClient, "start", lambda self: None)
    opened: list[str] = []
    monkeypatch.setattr(EvidenceTab, "open_event", lambda self, event_id: opened.append(event_id))

    class RefusingMainWindow(MainWindow):
        """Controlled close refusal: the real MainWindow, until `refuse` is cleared."""

        refuse = False

        def closeEvent(self, event) -> None:  # noqa: N802
            if self.refuse:
                event.ignore()
                return
            super().closeEvent(event)

    built: list = []

    def factory():
        window = RefusingMainWindow()
        built.append(window)
        return window

    nav = ShieldNavigator(factory=factory)
    try:
        yield nav, opened, built, fixture_db[1]
    finally:
        nav.close()
        for window in built:
            window.refuse = False
        app.processEvents()


def test_r2a_immediate_post_close_callback_cannot_run_queued_navigation(app, spied):
    nav, opened, built, _info = spied
    assert nav.open_event("A")                                             # queued: not connected
    first, old_client = nav.window, built[0].client
    assert len(nav._queued) == 1
    assert first.close() is True                                           # accepted close …
    assert nav.window is None and nav._queued == []                        # … retired synchronously
    old_client.connection_status.emit(True)                                # SAME turn, no wait
    assert opened == []
    app.processEvents()                                                    # deferred check afterwards
    old_client.connection_status.emit(True)
    assert opened == [] and nav.window is None and nav.retired_count == 1


def test_r2b_fresh_window_after_immediate_close(app, spied):
    import sqlite3

    nav, opened, built, info = spied
    assert nav.open_event("A")
    first = nav.window
    first.close()
    first.client.connection_status.emit(True)                              # no wait
    assert nav.open_event("B")                                             # fresh window
    second = nav.window
    assert len(built) == 2 and second is built[1] and second is not first
    assert second.store is not first.store and second.client is not first.client
    with pytest.raises(sqlite3.ProgrammingError):
        first.store.conn.execute("SELECT 1")
    assert second.store.incident(info["incident_id"]) is not None
    first.client.connection_status.emit(True)                              # old client: ignored
    assert opened == []
    second.client.connection_status.emit(True)                             # new connection ready
    assert opened == ["B"]                                                 # A never leaks
    first.client.connection_status.emit(True)
    assert opened == ["B"]


def test_r2c_refused_close_keeps_the_window_and_its_resources(app, spied):
    nav, opened, built, info = spied
    assert nav.open_event("A")
    window = nav.window
    window.refuse = True
    assert window.close() is False                                         # refused
    assert window.isVisible() and nav.window is window                     # still owned and usable
    assert window.store.incident(info["incident_id"]) is not None          # Store not closed
    window.client.connection_status.emit(True)                             # same turn
    assert opened == ["A"]                                                 # valid intent still runs
    app.processEvents()                                                    # fallback check keeps it
    assert nav.window is window
    assert nav.open_page("Incidents") and nav.window is window and len(built) == 1
    window.refuse = False
    assert window.close() is True                                          # now accepted
    assert nav.window is None and nav.retired_count == 1


def test_r2d_callbacks_around_retirement_and_repeated_reopen(app, lang, spied):
    nav, opened, built, _info = spied
    # (1) callback after deferred retirement
    nav.open_event("A")
    built[-1].close()
    app.processEvents()
    built[-1].client.connection_status.emit(True)
    assert opened == []
    # (2) repeated close of the same (already retired) window is harmless
    built[-1].close()
    assert nav.window is None and nav.retired_count == 1
    # (3) repeated open → immediate close → old callback, three times
    for i in range(3):
        nav.open_event(f"X{i}")
        built[-1].close()
        built[-1].client.connection_status.emit(True)
    assert opened == [] and nav.retired_count == 4 and len(built) == 4
    # (4) a fresh window works; every old client's callback stays inert
    nav.open_event("FINAL")
    current = nav.window
    for old in built[:-1]:
        old.client.connection_status.emit(True)
    assert opened == [] and nav.window is current
    current.client.connection_status.emit(True)
    assert opened == ["FINAL"]
    # (5) an unrelated dashboard binding keeps its own subscription
    client = FakeClient()
    win = make_window(app, client, navigator=nav)
    try:
        client.connection_status.emit(True)
        assert not win.binding.closed
        assert client.sent and client.sent[-1]["cmd"] == "expert_search_events"
    finally:
        win.close()


def test_r2e_refused_then_navigator_close_closes_the_open_window(app, spied):
    nav, _opened, built, _info = spied
    nav.open_page("Incidents")
    window = nav.window
    window.refuse = True
    window.close()                                                         # refused, observed
    window.refuse = False
    nav.close()                                                            # must still close it
    assert not window.isVisible() and nav.window is None and nav.closed


# --- B1-R2 round 3 (Task 060): stale QUEUED notifications across window lifetimes -----------
#
# The old client's real `connection_status` is emitted from a finite Python
# thread, so Qt queues the delivery to the GUI thread; the test joins the thread
# and does NOT process events until the next window exists. Each launched
# window's client instance records what it is asked to send (and reports the
# send as accepted, like a connected client) so the REAL EvidenceTab request
# path is exercised and attributed to the exact client that carried it. (The
# closed old MainWindow's own, unchanged connection handler may still issue its
# routine start-up commands on its own stopped client; only navigation requests
# — `expert_get_event` — are the navigator's and are asserted absent.)


def emit_from_thread(client, connected: bool) -> None:
    import threading

    worker = threading.Thread(target=client.connection_status.emit, args=(connected,))
    worker.start()
    worker.join(5)
    assert not worker.is_alive()


def record_sends(window) -> list[dict]:
    sent: list[dict] = []

    def send_command(msg: dict) -> bool:
        sent.append(dict(msg))
        return True

    window.client.send_command = send_command
    return sent


def detail_requests(sent: list[dict]) -> list[str]:
    return [m["event_id"] for m in sent if m.get("cmd") == "expert_get_event"]


def test_r2f_stale_queued_true_cannot_run_or_consume_the_next_windows_intent(app, navigator):
    nav, _info = navigator
    # Phase A
    assert nav.open_event("ev-ssh-1")                                      # A queued, disconnected
    first = nav.window
    first_store, first_client = first.store, first.client
    sent_a = record_sends(first)
    emit_from_thread(first_client, True)                                   # queued in Qt, not run
    assert first.close() is True                                           # accepted, no events processed
    assert nav.window is None and nav._queued == []
    assert nav.open_event("ev-usb-3")                                      # B: fresh window, queued
    second = nav.window
    sent_b = record_sends(second)
    assert second is not first and second.store is not first_store and second.client is not first_client
    assert len(nav._queued) == 1 and nav._queued[0][0] == nav._token and not second._connected
    app.processEvents()                                                    # the stale A delivery runs now
    assert detail_requests(sent_b) == [] and sent_b == []                  # B not executed, nothing sent
    assert len(nav._queued) == 1 and not second._connected                 # B still queued, disconnected
    assert second.evidence_tab._detail.state == "idle"
    assert detail_requests(sent_a) == [] and nav.window is second          # no A navigation, A not reused
    # Phase B
    second.client.connection_status.emit(True)                             # B's own connection
    app.processEvents()
    assert detail_requests(sent_b) == ["ev-usb-3"] and nav._queued == []   # exactly once, on B's client
    assert second.evidence_tab._detail.state == "pending"
    second.client.connection_status.emit(True)                             # duplicate legitimate
    emit_from_thread(second.client, True)
    app.processEvents()
    assert detail_requests(sent_b) == ["ev-usb-3"] and detail_requests(sent_a) == []


def test_r2f_stale_queued_false_and_late_emits_never_touch_the_next_window(app, navigator):
    nav, _info = navigator
    assert nav.open_event("ev-ssh-1")
    first = nav.window
    sent_a = record_sends(first)
    emit_from_thread(first.client, False)                                  # old False queued
    emit_from_thread(first.client, True)                                   # then old True
    first.close()
    assert nav.open_event("ev-usb-3")
    second = nav.window
    sent_b = record_sends(second)
    emit_from_thread(first.client, True)                                   # emitted after B exists
    app.processEvents()
    assert detail_requests(sent_a) == [] and sent_b == [] and len(nav._queued) == 1
    assert not second._connected
    emit_from_thread(second.client, True)                                  # B legit, queued delivery:
    app.processEvents()                                                    # no sender() needed
    assert detail_requests(sent_b) == ["ev-usb-3"] and detail_requests(sent_a) == []


def test_r2f_retired_gate_called_directly_is_inert(app, navigator):
    """What a queued delivery with no sender looks like: the retired receiver
    itself is invoked. It must not authorize anything."""
    nav, _info = navigator
    nav.open_event("ev-ssh-1")
    first = nav.window
    old_gate = nav._gate
    first.close()
    assert old_gate.retired and nav._gate is None
    nav.open_event("ev-usb-3")
    second = nav.window
    sent_b = record_sends(second)
    second._connected = True                                               # even if B looked connected
    old_gate.on_status(True)
    nav._on_gate_status(old_gate, True)
    assert sent_b == [] and len(nav._queued) == 1
    second._connected = False
    nav._gate.on_status(True)                                              # current gate, window offline
    assert sent_b == [] and len(nav._queued) == 1


def test_r2f_old_client_destroyed_after_queuing(app, navigator):
    from shiboken6 import Shiboken

    nav, _info = navigator
    nav.open_event("ev-ssh-1")
    first = nav.window
    old_client = first.client
    emit_from_thread(old_client, True)
    first.close()
    Shiboken.delete(old_client)                                            # C++ client gone, event queued
    nav.open_event("ev-usb-3")
    second = nav.window
    sent_b = record_sends(second)
    app.processEvents()
    assert sent_b == [] and len(nav._queued) == 1
    second.client.connection_status.emit(True)
    assert detail_requests(sent_b) == ["ev-usb-3"]


def test_r2f_repeated_generations_each_ignore_every_older_queue(app, spied):
    nav, opened, built, _info = spied
    for i in range(4):
        nav.open_event(f"X{i}")
        emit_from_thread(built[-1].client, True)                           # queued for that lifetime
        built[-1].close()                                                  # retired before delivery
    nav.open_event("FINAL")
    current = nav.window
    for old in built[:-1]:
        emit_from_thread(old.client, True)
    app.processEvents()
    assert opened == [] and nav.window is current and len(nav._queued) == 1
    assert nav.retired_count == 4 and len(built) == 5
    emit_from_thread(current.client, True)
    app.processEvents()
    assert opened == ["FINAL"]
    emit_from_thread(current.client, True)
    app.processEvents()
    assert opened == ["FINAL"]


def test_r2f_queued_notification_after_navigator_close(app, spied):
    nav, opened, built, _info = spied
    nav.open_event("A")
    window = nav.window
    emit_from_thread(window.client, True)
    nav.close()                                                            # closes window, retires gate
    app.processEvents()
    window.client.connection_status.emit(True)
    assert opened == [] and nav.closed and nav.window is None and not window.isVisible()


def test_r2f_accepted_close_then_immediate_direct_old_notification(app, navigator):
    nav, _info = navigator
    nav.open_event("ev-ssh-1")
    first = nav.window
    sent_a = record_sends(first)
    first.close()
    first.client.connection_status.emit(True)                              # direct, same turn
    assert detail_requests(sent_a) == [] and nav._queued == [] and nav.window is None


def test_r2f_refused_close_is_not_retirement_for_queued_legitimate_notification(app, spied):
    nav, opened, built, _info = spied
    nav.open_event("A")
    window = nav.window
    window.refuse = True
    assert window.close() is False                                         # refused
    emit_from_thread(window.client, True)                                  # legit, queued delivery
    app.processEvents()
    assert opened == ["A"] and nav.window is window and nav.retired_count == 0
    emit_from_thread(window.client, True)
    app.processEvents()
    assert opened == ["A"]


def test_r2f_worker_thread_notification_executes_in_the_gui_thread(app, spied, monkeypatch):
    import threading

    nav, opened, _built, _info = spied
    nav.open_event("A")
    window = nav.window
    assert nav._gate.thread() is app.thread() is window.thread()           # receiver affinity
    ran_in: list = []
    original = nav._on_gate_status
    monkeypatch.setattr(nav, "_on_gate_status",
                        lambda gate, connected: (ran_in.append(threading.current_thread()),
                                                 original(gate, connected)))
    emit_from_thread(window.client, True)
    assert ran_in == [] and opened == []                                   # queued, not run in the worker
    app.processEvents()
    assert ran_in == [threading.main_thread()] and opened == ["A"]

# --- B1-R3: closing the dashboard retires all of its work --------------------------------


def test_r3_close_before_debounce_sends_nothing_later(app, lang):
    client = FakeClient()
    win = make_window(app, client, debounce=120)
    page(client, connect(client), [ev("a")])
    win.recent.view.selectRow(0)
    sent = len(client.sent)
    win.close()
    wait(app, 220)
    assert len(client.sent) == sent and details(client) == []
    assert win.binding.closed


def test_r3_late_replies_after_close_are_rejected(app, lang):
    client = FakeClient()
    win = make_window(app, client)
    search = connect(client)
    page(client, search, [ev("a")])
    win.recent.view.selectRow(0)
    wait(app, 20)
    detail_request = details(client)[-1]
    win.binding.refresh()                                                  # a search now pending
    pending_search = client.sent[-1]
    seen = []
    win.binding.detail_changed.connect(lambda *a: seen.append(("detail", a)))
    win.binding.rows_changed.connect(lambda rows: seen.append(("rows", rows)))
    win.binding.status_changed.connect(lambda *a: seen.append(("status", a)))
    sent = len(client.sent)
    win.close()
    client.deliver("expert_get_event_result", {"request_id": detail_request["request_id"], "event": ev("a")})
    client.deliver("command_error", {"cmd": "expert_get_event", "error": "query_timeout",
                                     "request_id": detail_request["request_id"]})
    page(client, pending_search, [ev("late")])
    client.connection_status.emit(False)
    client.connection_status.emit(True)                                    # would trigger a search
    client.deliver("evidence_event", ev("pushed"))
    wait(app, 20)
    assert seen == []
    assert len(client.sent) == sent
    assert win.binding.detail_event is None and win.binding.detail.state == "idle"
    win.close()                                                            # repeated close is harmless
    assert len(client.sent) == sent


def test_r3_no_send_from_retired_binding_even_if_called_directly(app, lang):
    from shield.ui.reference.live import row_for_event

    client = FakeClient()
    win = make_window(app, client)
    connect(client)
    win.close()
    sent = len(client.sent)
    binding = win.binding
    binding.refresh()
    binding.load_more()
    binding.set_live(True)
    binding.select(row_for_event(ev("x")))
    binding._request_selected_detail()
    wait(app, 20)
    assert len(client.sent) == sent


def test_r3_queued_navigation_is_discarded_when_the_dashboard_closes(app, lang, navigator, monkeypatch):
    from shield.ui.__main__ import EvidenceTab

    nav, _info = navigator
    opened = []
    monkeypatch.setattr(EvidenceTab, "open_event", lambda self, event_id: opened.append(event_id))
    client = FakeClient()
    win = make_window(app, client, navigator=nav)
    assert nav.open_event("ev-ssh-1")                                      # queued
    main = nav.window
    main_client = main.client
    win.close()                                                            # retires the navigator
    wait(app, 10)
    assert nav.closed and nav._queued == [] and nav.window is None
    main_client.connection_status.emit(True)
    assert opened == []
    assert not main.isVisible()


# --- B1-R4: selection and Inspector ownership by event ID ----------------------------------


def test_r4_live_arrival_keeps_selection_and_detail_ownership(app, live):
    win, client = live
    connect(client)
    win.recent.toggle.setChecked(True)
    client.deliver("evidence_event", ev("A"))
    win.recent.view.selectRow(0)
    wait(app, 20)
    req_a = details(client)[-1]
    client.deliver("evidence_event", ev("B", ts=1_800_000_100.0))
    assert [r.event_id for r in win.recent.model.events] == ["B", "A"]
    assert selected_ids(win) == ["A"]                                      # still A, now row 1
    assert len(details(client)) == 1                                       # no re-request
    client.deliver("expert_get_event_result", {"request_id": req_a["request_id"], "event": ev("A")})
    assert win.inspector.rows[0][1].text() == "A"


def test_r4_page_append_keeps_selection(app, live):
    win, client = live
    first = connect(client)
    page(client, first, [ev("A"), ev("B")], cursor="c1")
    win.recent.view.selectRow(0)
    wait(app, 20)
    req_a = details(client)[-1]
    assert win.binding.load_more()
    page(client, client.sent[-1], [ev("C"), ev("D")])
    assert selected_ids(win) == ["A"] and len(details(client)) == 1
    client.deliver("expert_get_event_result", {"request_id": req_a["request_id"], "event": ev("A")})
    assert win.inspector.rows[0][1].text() == "A"


@pytest.mark.parametrize("late", ["success", "error"])
def test_r4_evicted_selection_clears_inspector_and_rejects_late_replies(app, live, monkeypatch, late):
    from shield.ui.reference import live as live_module

    monkeypatch.setattr(live_module, "DISPLAY_BUDGET", 2)
    win, client = live
    connect(client)
    win.recent.toggle.setChecked(True)
    client.deliver("evidence_event", ev("A"))
    win.recent.view.selectRow(0)
    wait(app, 20)
    req_a = details(client)[-1]
    client.deliver("evidence_event", ev("B"))
    client.deliver("evidence_event", ev("C"))                              # A evicted
    assert [r.event_id for r in win.recent.model.events] == ["C", "B"]
    assert selected_ids(win) == []
    assert win.binding.selected_id == "" and win.inspector.event_title.text() == "No event selected"
    if late == "success":
        client.deliver("expert_get_event_result", {"request_id": req_a["request_id"], "event": ev("A")})
    else:
        client.deliver("command_error", {"cmd": "expert_get_event", "error": "query_timeout",
                                         "request_id": req_a["request_id"]})
    assert win.inspector.event_title.text() == "No event selected"
    assert all(not val.isVisible() for _lab, val, _c in win.inspector.rows)


def test_r4_repeated_replacements_and_rapid_changes(app, live):
    win, client = live
    connect(client)
    win.recent.toggle.setChecked(True)
    for name in ("A", "B", "C"):
        client.deliver("evidence_event", ev(name))
    win.recent.view.selectRow(2)                                           # A
    wait(app, 20)
    for i in range(5):
        client.deliver("evidence_event", ev(f"n{i}"))
        assert selected_ids(win) == ["A"]
    assert [d["event_id"] for d in details(client)] == ["A"]
    win.recent.view.selectRow(0)                                           # rapid user changes
    win.recent.view.selectRow(1)
    wait(app, 20)
    last = details(client)[-1]
    assert last["event_id"] == win.recent.model.events[1].event_id
    client.deliver("evidence_event", ev("z"))
    assert selected_ids(win) == [last["event_id"]]
    client.deliver("expert_get_event_result", {"request_id": last["request_id"],
                                               "event": ev(last["event_id"])})
    assert win.inspector.rows[0][1].text() == last["event_id"]


# --- B1-R5: wording matches the actual scope -------------------------------------------------


def test_r5_scope_wording_in_both_languages(app, lang):
    from shield.ui.i18n import STRINGS

    for key, (vi, en) in STRINGS.items():
        if key.startswith("ref."):
            for text in (vi, en):
                low = text.lower()
                assert "read-only" not in low and "read only" not in low and "chỉ đọc" not in low, key
    for code, sub, title_part in (("en", "Dashboard queries only", "dashboard queries only"),
                                  ("vi", "Bảng chỉ gửi truy vấn", "bảng điều khiển chỉ gửi truy vấn")):
        lang.set_lang(code)
        client = FakeClient()
        win = make_window(app, client)
        try:
            client.connection_status.emit(True)
            assert win.topbar.agent_sub.text() == sub
            assert title_part in win.windowTitle()
            tip = tooltip_shows(win.topbar.agent_title.toolTip())
            if code == "en":
                for phrase in ("does NOT mean the machine is secure", "search and detail queries only",
                               "audit", "Shield pages opened in this window", "existing permissions"):
                    assert phrase in tip, phrase
                assert "opens in this window" in win.rail.items["Incidents"].toolTip()
            else:
                for phrase in ("KHÔNG có nghĩa là máy an toàn", "chỉ gửi truy vấn", "kiểm toán",
                               "trong cùng cửa sổ này"):
                    assert phrase in tip, phrase
        finally:
            win.close()


# --- B1-R6: a cursor does not prove another page exists ---------------------------------------


def _events(prefix: str, n: int) -> list[dict]:
    return [ev(f"{prefix}{i}", ts=1_800_000_000.0 - i) for i in range(n)]


@pytest.mark.parametrize("pages, expected", [
    ([(100, "c1"), (0, "")], ["100 events · more may be available", "100 events · last 24 h"]),
    ([(100, "c1"), (100, "c2"), (0, "")],
     ["100 events · more may be available", "200 events · more may be available", "200 events · last 24 h"]),
    ([(100, "c1"), (37, "")], ["100 events · more may be available", "137 events · last 24 h"]),
    ([(100, "c1"), (100, "")], ["100 events · more may be available", "200 events · last 24 h"]),
])
def test_r6_cursor_wording_is_uncertain(app, live, pages, expected):
    win, client = live
    request = connect(client)
    statuses = []
    for i, (count, cursor) in enumerate(pages):
        page(client, request, _events(f"p{i}-", count), cursor)
        statuses.append(win.recent.status_label.accessibleName())
        if cursor:
            assert win.binding.load_more()
            request = client.sent[-1]
    assert statuses == expected
    assert not any("more available" in s and "may" not in s for s in statuses)


def test_r6_vietnamese_wording(app, lang):
    lang.set_lang("vi")
    client = FakeClient()
    win = make_window(app, client)
    try:
        page(client, connect(client), _events("v", 100), "c1")
        assert win.recent.status_label.accessibleName() == "100 sự kiện · có thể còn kết quả"
        assert_renders_literally(app, win.recent.status_label, "100 sự kiện · có thể còn kết quả")
    finally:
        win.close()


def test_r6_exactly_one_full_page_against_real_queries(app, lang, monkeypatch):
    """Real SocketClient + fake agent + REAL EvidenceQueries over a Store with
    exactly 100 recent events: the first page carries a cursor although nothing
    follows; the UI says 'may', then reports the truthful total."""
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    from _reference_fake_agent import FakeAgent

    from shield.agent.store import Store
    from shield.common.models import Event
    from shield.ui.client import SocketClient
    from shield.ui.reference.window import ReferenceWindow

    work = Path(tempfile.mkdtemp(prefix="r6db-", dir=os.environ.get("TMPDIR")))
    db = work / "exact100.db"
    store = Store(db, allow_migration=True)
    now = time.time()
    for i in range(100):
        store.insert_event(Event(now - 60 - i, "auditd", "process_exec", {"pid": i}, event_id=f"x{i:03d}",
                                 ts_ingested=now - 59 - i))
    store.close()
    agent = FakeAgent(db).start()
    client = SocketClient(agent.sock_path)
    win = ReferenceWindow(animate=False, mode="live", client=client)
    win.resize(1536, 1024)
    win.show()
    client.start()
    try:
        end = time.monotonic() + 6
        while time.monotonic() < end and win.recent.model.rowCount() < 100:
            wait(app, 20)
        assert win.recent.model.rowCount() == 100
        assert win.recent.status_label.accessibleName() == "100 events · more may be available"
        assert win.binding.load_more()
        end = time.monotonic() + 6
        while time.monotonic() < end and win.binding.session.pending:
            wait(app, 20)
        assert win.recent.model.rowCount() == 100
        assert win.recent.status_label.accessibleName() == "100 events · last 24 h"
        searches = [r for r in agent.requests if r.get("cmd") == "expert_search_events"]
        assert len(searches) == 2 and searches[1]["cursor"]
    finally:
        win.close()
        agent.stop()
        app.processEvents()
