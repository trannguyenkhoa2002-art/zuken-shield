"""Sprint 6 Stage B1 — the approved reference window on EXISTING Shield IPC.

Two layers:
- deterministic: a fake client object (existing signal names, recorded sends)
  drives `ReferenceWindow(mode="live")` message by message;
- integration: the REAL `SocketClient` against a private fake agent
  (`tests/_reference_fake_agent.py`) answering through the real
  `EvidenceQueries` over a deterministic fixture database.

No production agent, socket, database or network is involved.
"""

from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QObject, Signal  # noqa: E402

QUERY_COMMANDS = {"expert_search_events", "expert_get_event"}


class FakeClient(QObject):
    message_received = Signal(dict)
    connection_status = Signal(bool)

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[dict] = []
        self.accept = True

    def send_command(self, msg: dict) -> bool:
        self.sent.append(dict(msg))
        return self.accept

    def deliver(self, msg_type: str, data: dict) -> None:
        self.message_received.emit({"type": msg_type, "data": data})


def ev(event_id: str, ts, kind: str = "process_exec", source: str = "auditd", **extra) -> dict:
    return {"event_id": event_id, "ts": ts, "kind": kind, "source": source, "origin": "local",
            "ts_ingested": (ts + 0.5) if isinstance(ts, (int, float)) else 0.0,
            "data": {"exe": f"/usr/bin/{event_id}"}, **extra}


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


@pytest.fixture
def live(app, lang):
    from shield.ui.reference.window import ReferenceWindow

    client = FakeClient()
    win = ReferenceWindow(animate=False, mode="live", client=client)
    win.binding._debounce.setInterval(0)
    win.resize(1536, 1024)
    win.show()
    app.processEvents()
    try:
        yield win, client
    finally:
        assert {m.get("cmd") for m in client.sent} <= QUERY_COMMANDS, client.sent
        win.close()
        app.processEvents()


def connect(win, client):
    client.connection_status.emit(True)
    return client.sent[-1]


def result(client, request, events, next_cursor=""):
    client.deliver("expert_search_events_result",
                   {"request_id": request["request_id"], "events": events, "next_cursor": next_cursor})


# --- agent state ------------------------------------------------------------------


def test_initial_state_is_connecting_and_shows_no_healthy_posture(app, live):
    win, client = live
    assert win.topbar.agent_title.text() == "Connecting to agent…"
    assert not win.topbar.marker.isVisible()
    assert all(c.isVisible() and c.decorative for c in win.globe.callouts)   # Task 054: empty glass
    assert win.health._live is not None and win.health._live[0] == ""      # agent: unknown
    assert "not measured" in win.health.toolTip()
    for card in win.cards:
        assert card._unavailable == "Not available"
        assert card.stat.value not in card.accessibleName()               # no sample number
    assert win.timeline._unavailable and win.top_types._unavailable
    assert win.recent.model.rowCount() == 0                                # no synthetic rows
    assert win.inspector.event_title.text() == "No event selected"
    assert not win.inspector.badge.isVisible()


def test_connected_sends_one_bounded_recent_search(app, live):
    win, client = live
    request = connect(win, client)
    assert request["cmd"] == "expert_search_events"
    assert request["end_time"] - request["start_time"] == 86400
    assert request["limit"] == 100 and request["cursor"] == ""
    assert request["request_id"].startswith("evsearch-")
    assert win.topbar.agent_title.text() == "Agent connected"
    assert "does NOT mean the machine is secure" in win.topbar.agent_title.toolTip()
    assert win.health._live[0] == "#2fe3c6"
    assert "not measured" in win.health.toolTip()                          # still no score
    assert win.recent.status_label.toolTip() == "Loading…"


def test_disconnected_and_error_states(app, live, lang):
    win, client = live
    client.connection_status.emit(False)
    assert win.topbar.agent_title.text() == "Agent disconnected"
    assert win.health._live[0] == "#f4615f"
    from shield.ui.reference.window import ReferenceWindow

    broken = ReferenceWindow(animate=False, mode="live", client=None, agent_error="no socket path")
    try:
        assert broken.topbar.agent_title.text() == "Agent connection error"
        assert broken.topbar.agent_sub.text() == "no socket path"
        assert broken.recent.empty_label.text() == "Agent not connected — no data yet."
    finally:
        broken.close()


def test_globe_callouts_are_empty_noninteractive_decoration(app, live):
    """Task 054 option B: the approved cards stay, every sample value is gone,
    and nothing can select, focus, explain or activate them."""
    from PySide6.QtCore import QPoint, Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QLabel

    from shield.ui.reference import synthetic

    win, client = live
    sample_text = {v for c in synthetic.CALLOUTS for v in (c.title, c.detail, c.count)}
    fired = []
    for callout in win.globe.callouts:
        callout.activated.connect(fired.append)
        assert callout.isVisible() and callout.disc.isVisible()
        assert callout.disc.icon is None                                   # no event-type glyph
        assert not any(lab.isVisible() or lab.text() for lab in callout.findChildren(QLabel))
        assert callout.toolTip() == "" and callout.accessibleName() == ""
        assert callout.focusPolicy() == Qt.FocusPolicy.NoFocus
        assert callout.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        QTest.mouseClick(callout, Qt.MouseButton.LeftButton, pos=QPoint(40, 20))
        QTest.keyClick(callout, Qt.Key.Key_Return)
    visible_text = {lab.text() for lab in win.globe.findChildren(QLabel) if lab.isVisible()}
    assert not (visible_text & sample_text)
    assert fired == [] and not win.toast.isVisible()
    assert client.sent == []                                               # no request of any kind
    assert "NOT the geographic location" in win.globe.toolTip()


# --- Recent Events ----------------------------------------------------------------


def test_rows_preserve_identity_order_and_strings(app, live):
    win, client = live
    request = connect(win, client)
    events = [ev("e3", 1_800_000_300.0, "ssh_auth_failure", "journal"),
              ev("e2", 1_800_000_200.0, "totally_new_kind", "custom_probe"),
              ev("e1", None, "usb_attach", "kernel")]
    result(client, request, events)
    model = win.recent.model
    assert model.rowCount() == 3
    rows = [model.events[i] for i in range(3)]
    assert [r.event_id for r in rows] == ["e3", "e2", "e1"]                 # agent order kept
    assert [r.type for r in rows] == ["ssh_auth_failure", "totally_new_kind", "usb_attach"]
    assert [r.source for r in rows] == ["journal", "custom_probe", "kernel"]
    assert rows[0].raw == events[0]                                         # provenance intact
    assert rows[2].time == "missing"                                        # never 1970
    assert "Ingested: not recorded" in rows[2].tooltips[0]
    assert "EVT-2026" not in repr([r.event_id for r in rows])
    assert win.recent.status_label.toolTip() == "3 events · last 24 h"


def test_stale_and_superseded_replies_are_ignored(app, live):
    win, client = live
    first = connect(win, client)
    win.binding.refresh()
    second = client.sent[-1]
    assert first["request_id"] != second["request_id"]
    result(client, first, [ev("old", 1.0)])
    assert win.recent.model.rowCount() == 0
    result(client, second, [ev("new", 2.0)])
    assert [r.event_id for r in win.recent.model.events] == ["new"]
    result(client, second, [ev("dup", 3.0)])                                # replayed reply
    assert win.recent.model.rowCount() == 1


def test_pagination_keeps_the_frozen_scope(app, live):
    win, client = live
    first = connect(win, client)
    result(client, first, [ev("p1", 5.0)], next_cursor="cursor-1")
    assert win.recent.status_label.toolTip() == "1 events · more may be available"     # B1-R6
    assert win.binding.load_more()
    page = client.sent[-1]
    for key in ("start_time", "end_time", "kind", "source", "origin", "event_id", "incident_id"):
        assert page[key] == first[key], key
    assert page["cursor"] == "cursor-1" and page["request_id"] != first["request_id"]
    assert not win.binding.load_more()                                      # one page at a time
    result(client, page, [ev("p2", 4.0)])
    assert [r.event_id for r in win.recent.model.events] == ["p1", "p2"]
    assert win.binding.session.budget == 500


@pytest.mark.parametrize("code, words", [
    ("query_timeout", "time budget"), ("query_busy", "query_busy"),
    ("audit_failed", "results withheld"), ("query_failed", "query_failed"),
])
def test_query_errors_are_named_and_never_an_empty_success(app, live, code, words):
    win, client = live
    request = connect(win, client)
    client.deliver("command_error", {"cmd": "expert_search_events", "error": code,
                                     "request_id": request["request_id"]})
    status = win.recent.status_label.toolTip()
    assert status.startswith("Could not load:") and words in status
    assert "does NOT mean there are no events" in win.recent.empty_label.text()
    assert win.recent.model.rowCount() == 0


def test_legitimate_zero_differs_from_missing_data(app, live):
    win, client = live
    assert win.recent.empty_label.text() == "Agent not connected — no data yet."
    request = connect(win, client)
    result(client, request, [])
    assert win.recent.empty_label.text() == "No events in the last 24 hours."
    assert win.recent.status_label.toolTip() == "0 events · last 24 h"


def test_connection_loss_while_pending_is_named(app, live):
    win, client = live
    request = connect(win, client)
    client.connection_status.emit(False)
    assert "connection_lost" in win.recent.status_label.toolTip()
    result(client, request, [ev("late", 1.0)])                              # late reply dropped
    assert win.recent.model.rowCount() == 0


def test_send_failure_is_not_connected(app, live):
    win, client = live
    client.accept = False
    connect(win, client)
    assert "not_connected" in win.recent.status_label.toolTip()


# --- Inspector ----------------------------------------------------------------------


def _loaded(win, client, events):
    request = connect(win, client)
    result(client, request, events)


def _detail_requests(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def test_selection_requests_the_selected_event_and_late_replies_cannot_overwrite(app, live):
    win, client = live
    _loaded(win, client, [ev("a", 3.0), ev("b", 2.0)])
    win.recent.view.selectRow(0)
    wait(app, 20)
    req_a = _detail_requests(client)[-1]
    assert req_a["event_id"] == "a"
    win.recent.view.selectRow(1)
    wait(app, 20)
    req_b = _detail_requests(client)[-1]
    assert req_b["event_id"] == "b"
    client.deliver("expert_get_event_result", {"request_id": req_a["request_id"], "event": ev("a", 3.0)})
    assert win.inspector.event_title.text() == "Loading event…"            # A cannot overwrite B
    client.deliver("expert_get_event_result", {"request_id": req_b["request_id"],
                                               "event": ev("b", 2.0, raw_retained=False)})
    values = [val.text() for _lab, val, _copy in win.inspector.rows]
    assert values[0] == "b" and "Not retained" in values
    assert win.inspector.details.text().startswith("Shield did not retain")


def test_fast_selection_is_coalesced(app, live):
    win, client = live
    win.binding._debounce.setInterval(120)
    _loaded(win, client, [ev("x", 3.0), ev("y", 2.0), ev("z", 1.0)])
    for row in (0, 1, 2):
        win.recent.view.selectRow(row)
        app.processEvents()
    wait(app, 250)
    assert [r["event_id"] for r in _detail_requests(client)] == ["z"]


def test_not_found_is_distinguished_from_query_failure(app, live):
    win, client = live
    _loaded(win, client, [ev("gone", 3.0), ev("err", 2.0)])
    win.recent.view.selectRow(0)
    wait(app, 20)
    client.deliver("expert_get_event_result", {"request_id": _detail_requests(client)[-1]["request_id"],
                                               "event": None})
    assert win.inspector.event_title.text() == "Event not found"
    assert "has no such event" in win.inspector.details.text()
    win.recent.view.selectRow(1)
    wait(app, 20)
    client.deliver("command_error", {"cmd": "expert_get_event", "error": "query_timeout",
                                     "request_id": _detail_requests(client)[-1]["request_id"]})
    assert win.inspector.event_title.text() == "Could not load event"
    assert "query_timeout" in win.inspector.details.text()
    assert "NOT a missing event" in win.inspector.details.text()


def test_inspector_shows_payload_values_and_links_without_claims(app, live):
    win, client = live
    event = ev("linked", 1_800_000_000.0, "ssh_auth_failure", "journal", raw_retained=True,
               raw="Failed password for root", incident_ids=["INC-9"], alert_ids=[3, 4],
               signature_status="unsigned")
    _loaded(win, client, [event])
    win.recent.view.selectRow(0)
    wait(app, 20)
    client.deliver("expert_get_event_result", {"request_id": _detail_requests(client)[-1]["request_id"],
                                               "event": event})
    assert not win.inspector.badge.isVisible()
    assert win.inspector.details.text() == "Failed password for root"
    related = {lab.text(): val.text() for lab, val in win.inspector.related}
    assert related["Linked alerts"] == "2" and related["Linked incidents"] == "1"
    # B1-R1: markup names a fixed action; the target lives outside the markup.
    assert 'href="explorer"' in related["Explorer"] and "linked" not in related["Explorer"]
    assert 'href="incident"' in related["Investigation"] and "INC-9" not in related["Investigation"]
    assert win.inspector._link_targets == {"explorer": "linked", "incident": "INC-9"}
    seen = []
    win.inspector.incident_requested.connect(seen.append)
    win.inspector._link("incident")
    assert seen == ["INC-9"]


def test_investigation_link_absent_without_linked_incident(app, live):
    win, client = live
    event = ev("lonely", 1_800_000_000.0)
    _loaded(win, client, [event])
    win.recent.view.selectRow(0)
    wait(app, 20)
    client.deliver("expert_get_event_result", {"request_id": _detail_requests(client)[-1]["request_id"],
                                               "event": event})
    related = {lab.text(): val.text() for lab, val in win.inspector.related}
    assert related["Investigation"] == "None linked"


# --- live stream -----------------------------------------------------------------------


def test_live_toggle_follows_existing_mode_rules(app, live):
    win, client = live
    first = connect(win, client)
    win.recent.toggle.setChecked(True)
    assert win.binding.mode == "live" and not win.binding.session.pending
    result(client, first, [ev("history", 1.0)])                             # cancelled search
    assert win.recent.model.rowCount() == 0
    client.deliver("evidence_event", ev("pushed-1", 10.0))
    client.deliver("evidence_event", ev("pushed-2", 11.0))
    assert [r.event_id for r in win.recent.model.events] == ["pushed-2", "pushed-1"]
    win.recent.pause_btn.click()
    client.deliver("evidence_event", ev("hidden", 12.0))
    assert win.recent.model.rowCount() == 2
    assert "1 new events not shown" in win.recent.status_label.toolTip()
    win.recent.toggle.setChecked(False)
    assert client.sent[-1]["cmd"] == "expert_search_events"                # fresh 24 h search


# --- navigation --------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["Forensics", "Search", "Filters", "Indicators"])
def test_unsupported_navigation_says_unavailable(app, live, name):
    win, _client = live
    win.rail.items[name].click()
    assert win.toast.isVisible()
    assert win.toast.text() == f"{name} is not available in this version."


def test_navigator_failure_is_reported(app, live):
    from shield.ui.reference.live import ShieldNavigator

    win, _client = live
    messages = []

    def broken():
        raise SystemExit("database unavailable")

    nav = ShieldNavigator(factory=broken)
    nav.message.connect(messages.append)
    assert nav.open_page("Incidents") is False
    assert messages == ["Could not open the Shield window: database unavailable"]


@pytest.fixture
def fixture_db(lang, monkeypatch):
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    from _reference_fake_agent import build_fixture

    work = Path(tempfile.mkdtemp(prefix="b1db-", dir=os.environ.get("TMPDIR")))
    db = work / "fixture.db"
    info = build_fixture(db, now=time.time())
    monkeypatch.setenv("SHIELD_DB", str(db))
    return db, info


def test_navigation_opens_existing_destinations(app, live, fixture_db, monkeypatch):
    """Real existing MainWindow on the fixture DB; its client never connects
    (start patched) until the test emits the connection signal."""
    from shield.ui import client as client_module
    from shield.ui.__main__ import EvidenceTab, MainWindow, _locate_widget
    from shield.ui.reference.live import ShieldNavigator

    _db, info = fixture_db
    monkeypatch.setattr(client_module.SocketClient, "start", lambda self: None)
    opened, incidents = [], []
    monkeypatch.setattr(EvidenceTab, "open_event", lambda self, event_id: opened.append(event_id))
    monkeypatch.setattr(MainWindow, "open_incident_timeline",
                        lambda self, incident_id, *a, **k: incidents.append(incident_id))
    win, _client = live
    nav = ShieldNavigator(parent=win)
    messages = []
    nav.message.connect(messages.append)
    try:
        assert nav.open_event("ev-ssh-1")
        main = nav.window
        assert main.tabs.currentIndex() == _locate_widget(main.tabs, main.evidence_tab)[0]
        assert opened == [] and messages[-1].startswith("Waiting for the Shield window")
        main.client.connection_status.emit(True)                            # existing window connects
        assert opened == ["ev-ssh-1"]
        assert nav.open_incident(info["incident_id"])                      # already connected
        assert incidents == [info["incident_id"]]
        assert nav.open_page("Incidents")
        assert main.tabs.currentIndex() == _locate_widget(main.tabs, main.incidents_tab)[0]
        assert not nav.open_page("Forensics")
    finally:
        nav.close()


# --- language ------------------------------------------------------------------------------


def test_vietnamese_state_texts(app, lang):
    from shield.ui.reference.window import ReferenceWindow

    lang.set_lang("vi")
    client = FakeClient()
    win = ReferenceWindow(animate=False, mode="live", client=client)
    try:
        assert win.topbar.agent_title.text() == "Đang kết nối agent…"
        assert win.recent.empty_label.text() == "Chưa kết nối agent — chưa có dữ liệu."
        assert win.cards[0]._unavailable == "Chưa có dữ liệu"
        request = connect(win, client)
        client.deliver("command_error", {"cmd": "expert_search_events", "error": "query_timeout",
                                         "request_id": request["request_id"]})
        assert win.recent.status_label.toolTip().startswith("Không tải được:")
        assert "KHÔNG có nghĩa" in win.recent.empty_label.text()
    finally:
        win.close()


# --- synthetic preview stays intact ------------------------------------------------------


def test_synthetic_mode_is_unchanged_by_default(app, lang):
    from shield.ui.reference.window import ReferenceWindow

    win = ReferenceWindow(animate=False)
    win.resize(1536, 1024)
    win.show()
    app.processEvents()
    try:
        assert win.mode == "synthetic" and win.binding is None
        assert win.topbar.marker.isVisible()
        assert all(c.isVisible() for c in win.globe.callouts)
        assert win.recent.model.rowCount() == 5 and not win.recent.status_label.isVisible()
        assert win.health._live is None and win.cards[0]._unavailable is None
    finally:
        win.close()


# --- integration: real SocketClient + fake agent + real EvidenceQueries ---------------------


@pytest.fixture
def agent_window(app, fixture_db, monkeypatch):
    import sys

    sys.path.insert(0, str(Path(__file__).parent))
    from _reference_fake_agent import FakeAgent

    from shield.ui.client import SocketClient
    from shield.ui.reference.window import ReferenceWindow

    db, info = fixture_db
    agent = FakeAgent(db).start()
    client = SocketClient(agent.sock_path)
    win = ReferenceWindow(animate=False, mode="live", client=client)
    win.binding._debounce.setInterval(0)
    win.resize(1536, 1024)
    win.show()
    client.start()
    try:
        yield win, agent, info
    finally:
        win.close()          # stops the client thread
        agent.stop()
        app.processEvents()


def _wait_until(app, predicate, timeout_s=6.0):
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if predicate():
            return True
        wait(app, 20)
    return predicate()


def test_integration_real_client_loads_selects_and_recovers(app, agent_window):
    win, agent, info = agent_window
    assert _wait_until(app, lambda: win.recent.model.rowCount() == 6)
    ids = [r.event_id for r in win.recent.model.events]
    assert ids == info["recent_ids"] and info["old_id"] not in ids          # 24 h scope, newest first
    win.recent.view.selectRow(0)
    assert _wait_until(app, lambda: win.inspector.rows[0][1].text() == "ev-ssh-1")
    related = {lab.text(): val.text() for lab, val in win.inspector.related}
    assert related["Linked incidents"] == "1" and 'href="incident"' in related["Investigation"]
    assert win.inspector._link_targets["incident"] == info["incident_id"]
    assert win.inspector.details.text().startswith("Failed password for root")
    assert {r.get("cmd") for r in agent.requests} <= QUERY_COMMANDS
    # agent-side failure, then connection loss and automatic reconnection
    agent.errors["expert_search_events"] = "query_timeout"
    win.binding.refresh()
    assert _wait_until(app, lambda: "query_timeout" in win.recent.status_label.toolTip())
    del agent.errors["expert_search_events"]
    agent.disconnect_all()
    assert _wait_until(app, lambda: win.topbar.agent_title.text() == "Agent disconnected")
    assert _wait_until(app, lambda: win.topbar.agent_title.text() == "Agent connected", 8.0)
    assert _wait_until(app, lambda: win.recent.model.rowCount() == 6)      # fresh search after reconnect


def test_integration_event_loop_stays_responsive(app, agent_window):
    from PySide6.QtCore import QTimer

    win, agent, _info = agent_window
    agent.delays["expert_get_event"] = 0.4                                  # slow agent reply
    gaps, last = [], [time.perf_counter()]

    def beat():
        now = time.perf_counter()
        gaps.append(now - last[0])
        last[0] = now

    timer = QTimer()
    timer.setInterval(10)
    timer.timeout.connect(beat)
    timer.start()
    assert _wait_until(app, lambda: win.recent.model.rowCount() == 6)
    for row in range(6):
        win.recent.view.selectRow(row)
        wait(app, 30)
    assert _wait_until(app, lambda: win.inspector.rows[0][1].text() == "ev-unknown-6", 8.0)
    timer.stop()
    # The UI only waits on signals: a 0.4 s agent reply must not freeze the loop.
    # Generous bound: the host's powersave governor can briefly drop to 200 MHz.
    assert max(gaps) < 0.35, max(gaps)


def test_every_reference_translation_key_exists_in_both_languages():
    """`scripts/check-i18n.py` scans top-level UI files only; this covers the
    nested reference package, including the dynamic agent-state keys."""
    import re

    from shield.ui.i18n import STRINGS
    from shield.ui.reference.live import AGENT_STATES

    pkg = Path(__file__).resolve().parent.parent / "shield" / "ui" / "reference"
    used = set()
    for path in pkg.glob("*.py"):
        used |= set(re.findall(r'\bt\(\s*"(ref\.[a-z0-9_.]+)"', path.read_text(encoding="utf-8")))
    used |= {f"ref.agent.{state}" for state in AGENT_STATES}
    used |= {f"ref.agent.{state}_sub" for state in AGENT_STATES if state != "error"}
    assert len(used) > 60
    for key in sorted(used):
        assert key in STRINGS, key
        vi, en = STRINGS[key]
        assert vi.strip() and en.strip(), key
        assert sorted(re.findall(r"{(\w+)}", vi)) == sorted(re.findall(r"{(\w+)}", en)), key
