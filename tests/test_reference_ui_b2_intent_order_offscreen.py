"""Sprint 6 Stage B2 — B2-R1 regressions (Codex Task 064): navigation intent order.

Invariant: once a newer navigation request is accepted, no asynchronous work of
an older pending request (queued connection notification, gate recheck,
timeout) may run, cancel, report or consume it — checked where the side effect
happens. Work that already ran legitimately is not undone.

Real `MainWindow` (disposable fixture Store), the real `SocketClient` class
whose `start` is controlled: it emits the client's REAL `connection_status`
signal from a finite joined thread inside `MainWindow.__init__` (before the
navigator subscribes), and connects a GUI-thread QObject slot that issues the
NEWER request after MainWindow's own status slot and before the gate recheck —
the interleaving Codex reported. Sends are recorded per client instance and
acknowledged; the real EvidenceTab / timeline / catalog / Inspector paths run.
No agent, socket, database or network.
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QObject, Slot  # noqa: E402


@pytest.fixture(scope="module")
def app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.fixture
def fixture_db(monkeypatch):
    import sys

    from shield.ui import i18n

    sys.path.insert(0, str(Path(__file__).parent))
    from _reference_fake_agent import build_fixture

    from shield.agent.store import Store

    previous = i18n.current_lang()
    i18n.set_lang("en")
    work = Path(tempfile.mkdtemp(prefix="b2r1db-", dir=os.environ.get("TMPDIR")))
    db = work / "fixture.db"
    info = build_fixture(db, now=time.time())
    store = Store(db, allow_migration=True)
    second = store.open_or_update_incident(
        correlation_id="PROC_SUSPECT", subject="curl", title="Process review", severity="info",
        risk_score=10, evidence_refs=["ev-proc-2"], recommended_action="Review")
    store.close()
    info["incident_b"] = str(second["incident_id"])
    monkeypatch.setenv("SHIELD_DB", str(db))
    yield info
    i18n.set_lang(previous)


def emit_from_thread(client, connected: bool) -> None:
    worker = threading.Thread(target=client.connection_status.emit, args=(connected,))
    worker.start()
    worker.join(5)
    assert not worker.is_alive()


class Interleave(QObject):
    """GUI-thread receiver of the launched client's status: runs the NEWER
    request once, after MainWindow's status slot and before the gate recheck."""

    def __init__(self) -> None:
        super().__init__()
        self.next = None

    @Slot(bool)
    def connected(self, on: bool) -> None:
        action, self.next = self.next, None
        if on and action is not None:
            action()


@pytest.fixture
def race(app, fixture_db, monkeypatch):
    from shield.ui import client as client_module
    from shield.ui.reference.live import ShieldNavigator

    sends: list = []
    monkeypatch.setattr(client_module.SocketClient, "send_command",
                        lambda self, msg: (sends.append((self, dict(msg))), True)[1])
    interleave = Interleave()
    mode = {"early": True}

    def start(self) -> None:
        self.connection_status.connect(interleave.connected)
        if mode["early"]:
            emit_from_thread(self, True)        # queued to MainWindow before the gate exists

    monkeypatch.setattr(client_module.SocketClient, "start", start)
    nav = ShieldNavigator()
    messages: list[str] = []
    nav.message.connect(messages.append)
    try:
        yield nav, sends, interleave, mode, messages, fixture_db
    finally:
        nav.close()
        app.processEvents()


def sent(sends, window, cmd: str) -> list[dict]:
    return [m for c, m in sends if c is window.client and m.get("cmd") == cmd]


def anchor(event_id: str) -> dict:
    return {"event_id": event_id, "ts": time.time() - 30, "kind": "process_exec", "source": "auditd"}


def settle_and_poke(app, nav, window) -> None:
    """Every later path that could run an obsolete intent: processing, a direct
    and a cross-thread duplicate notification, and an explicit gate recheck."""
    app.processEvents()
    window.client.connection_status.emit(True)
    emit_from_thread(window.client, True)
    if nav._gate is not None:
        nav._gate.recheck()
    app.processEvents()


# --- the reported counterexample and its cross-destination variants ---------------------------


def test_codex_counterexample_around_a_then_connected_around_b(app, race):
    nav, sends, interleave, _mode, messages, _info = race
    interleave.next = lambda: nav.open_around(anchor("ev-usb-3"))         # B, newer
    assert nav.open_around(anchor("ev-proc-2"))                           # A, queued
    window = nav.window
    assert len(nav._queued) == 1 and not window._connected
    app.processEvents()
    tab = window.evidence_tab
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-usb-3"]
    assert tab.timeline.model.anchor["event_id"] == "ev-usb-3" and tab._detail.event_id == "ev-usb-3"
    assert nav._queued == [] and not nav._wait.isActive()
    assert messages[-1] == "Opened in the full Shield application: timeline around event ev-usb-3."
    settle_and_poke(app, nav, window)
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-usb-3"]
    assert len(sent(sends, window, "expert_search_events")) == 1
    assert tab.timeline.model.anchor["event_id"] == "ev-usb-3"


def test_catalog_then_connected_timeline(app, race):
    nav, sends, interleave, _mode, _messages, _info = race
    interleave.next = lambda: nav.open_around(anchor("ev-usb-3"))
    assert nav.open_catalog("process_exec", "auditd")                     # older, queued
    window = nav.window
    app.processEvents()
    settle_and_poke(app, nav, window)
    searches = sent(sends, window, "expert_search_events")
    assert len(searches) == 1 and searches[0]["kind"] == "" and searches[0]["incident_id"] == ""
    assert window.evidence_tab._exact_bindings["kind"] is None            # the catalog search never ran
    assert window.evidence_tab.timeline.model.anchor["event_id"] == "ev-usb-3"


def test_timeline_then_connected_investigation(app, race):
    from shield.ui.timeline_view import TARGET_INCIDENT

    nav, sends, interleave, _mode, messages, info = race
    interleave.next = lambda: nav.open_incident(info["incident_id"], "ev-ssh-1")
    assert nav.open_around(anchor("ev-proc-2"))
    window = nav.window
    app.processEvents()
    settle_and_poke(app, nav, window)
    model = window.evidence_tab.timeline.model
    assert model.target == TARGET_INCIDENT and model.incident_id == info["incident_id"]
    assert [s["incident_id"] for s in sent(sends, window, "expert_search_events")] == [info["incident_id"]]
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-ssh-1"]
    assert model.anchor is None and window.evidence_tab._context.incident_id == info["incident_id"]
    assert messages[-1].endswith(f"investigation of incident {info['incident_id']}.")


def test_investigation_a_then_connected_investigation_b(app, race):
    nav, sends, interleave, _mode, _messages, info = race
    interleave.next = lambda: nav.open_incident(info["incident_b"], "ev-proc-2")
    assert nav.open_incident(info["incident_id"], "ev-ssh-1")
    window = nav.window
    app.processEvents()
    settle_and_poke(app, nav, window)
    assert [s["incident_id"] for s in sent(sends, window, "expert_search_events")] == [info["incident_b"]]
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-proc-2"]
    assert window.evidence_tab._context.incident_id == info["incident_b"]
    assert window.evidence_tab._context.record["title"] == "Process review"


def test_event_a_then_connected_event_b(app, race):
    nav, sends, interleave, _mode, _messages, _info = race
    interleave.next = lambda: nav.open_event("ev-usb-3")
    assert nav.open_event("ev-ssh-1")
    window = nav.window
    app.processEvents()
    settle_and_poke(app, nav, window)
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-usb-3"]
    assert window.evidence_tab._detail.event_id == "ev-usb-3"


def test_same_event_requested_twice_runs_once(app, race):
    nav, sends, interleave, _mode, _messages, _info = race
    same = anchor("ev-proc-2")
    interleave.next = lambda: nav.open_around(same)
    assert nav.open_around(same)
    window = nav.window
    app.processEvents()
    settle_and_poke(app, nav, window)
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-proc-2"]
    assert len(sent(sends, window, "expert_search_events")) == 1


def test_rail_navigation_supersedes_a_pending_handoff(app, race):
    nav, sends, _interleave, mode, _messages, _info = race
    mode["early"] = False
    assert nav.open_around(anchor("ev-proc-2"))                           # pending
    window = nav.window
    assert nav.open_page("Incidents")                                     # newer navigation
    assert nav._queued == []
    window.client.connection_status.emit(True)
    app.processEvents()
    assert sent(sends, window, "expert_get_event") == [] and sent(sends, window, "expert_search_events") == []


def test_unlisted_catalog_request_supersedes_a_pending_handoff(app, race):
    nav, sends, _interleave, mode, messages, info = race
    mode["early"] = False
    assert nav.open_incident(info["incident_id"], "ev-ssh-1")
    window = nav.window
    assert nav.open_catalog("totally_new_kind", "custom_probe")          # newest: nothing to search
    assert nav._queued == [] and "not listed" in messages[-1]
    window.client.connection_status.emit(True)
    app.processEvents()
    assert sent(sends, window, "expert_search_events") == [] and sent(sends, window, "expert_get_event") == []
    assert window.evidence_tab.category_combo.currentData() == "other"


def test_invalid_request_does_not_supersede_a_valid_pending_one(app, race):
    nav, sends, _interleave, mode, _messages, info = race
    mode["early"] = False
    assert nav.open_incident(info["incident_id"])
    window = nav.window
    assert nav.open_around({"event_id": "x", "ts": None}) is False        # refused: not a navigation
    assert len(nav._queued) == 1
    window.client.connection_status.emit(True)
    app.processEvents()
    assert [s["incident_id"] for s in sent(sends, window, "expert_search_events")] == [info["incident_id"]]


# --- B: old executed (connected) → newer queued while disconnected --------------------------------


def test_old_executed_then_newer_queued_during_disconnect(app, race):
    nav, sends, _interleave, mode, _messages, info = race
    mode["early"] = False
    window = nav._main()
    window.client.connection_status.emit(True)
    assert nav.open_event("ev-ssh-1")                                      # A runs legitimately
    old = sent(sends, window, "expert_get_event")[-1]
    window.client.connection_status.emit(False)                           # connection lost
    assert nav.open_incident(info["incident_b"], "ev-proc-2")             # B queued
    assert len(nav._queued) == 1
    # A's late completion and a late A error: neither touches B's pending state
    window.on_message({"type": "expert_get_event_result",
                       "data": {"request_id": old["request_id"], "event": {"event_id": "ev-ssh-1"}}})
    window.on_message({"type": "command_error", "data": {"cmd": "expert_get_event", "error": "query_busy",
                                                         "request_id": old["request_id"]}})
    assert len(nav._queued) == 1 and nav._wait.isActive()
    window.client.connection_status.emit(True)                            # the correct client reconnects
    settle_and_poke(app, nav, window)
    assert [s["incident_id"] for s in sent(sends, window, "expert_search_events")] == [info["incident_b"]]
    assert [d["event_id"] for d in sent(sends, window, "expert_get_event")] == ["ev-ssh-1", "ev-proc-2"]
    current = sent(sends, window, "expert_get_event")[-1]
    window.on_message({"type": "command_error", "data": {"cmd": "expert_get_event", "error": "query_busy",
                                                         "request_id": old["request_id"]}})
    assert window.evidence_tab._detail.event_id == "ev-proc-2"            # obsolete error: ignored
    assert window.evidence_tab._detail.active_request_id == current["request_id"]


# --- E: failure and retry ------------------------------------------------------------------------


def test_superseded_wait_never_reports_a_timeout(app, race):
    nav, _sends, interleave, _mode, messages, _info = race
    interleave.next = lambda: nav.open_event("ev-usb-3")
    nav.open_event("ev-ssh-1")
    app.processEvents()
    assert not nav._wait.isActive()
    nav._give_up()                                                        # even if a stale timeout fired
    assert not any("could not reach the agent" in m for m in messages)


def test_timeout_then_retry_runs_the_current_request_once(app, race):
    nav, sends, _interleave, mode, messages, info = race
    mode["early"] = False
    nav.open_incident(info["incident_id"], "ev-ssh-1")
    window = nav.window
    nav._wait.timeout.emit()
    assert nav._queued == [] and messages[-1].startswith("The Shield window could not reach the agent")
    assert sent(sends, window, "expert_search_events") == []             # timeout is not success
    nav.open_incident(info["incident_id"], "ev-ssh-1")                    # retry
    window.client.connection_status.emit(True)
    settle_and_poke(app, nav, window)
    assert [s["incident_id"] for s in sent(sends, window, "expert_search_events")] == [info["incident_id"]]
    assert messages[-1].endswith(f"investigation of incident {info['incident_id']}.")


def test_missing_incident_is_not_reported_as_unavailable_destination(app, race):
    nav, sends, interleave, _mode, messages, _info = race
    interleave.next = lambda: nav.open_incident("no-such-incident")
    nav.open_event("ev-ssh-1")
    app.processEvents()
    assert messages[-1] == "Incident no-such-incident: no stored record was found. No timeline search was sent."
    assert sent(sends, nav.window, "expert_get_event") == []              # the older event never ran


# --- D: lifetimes -------------------------------------------------------------------------------


def test_newer_request_on_fresh_window_after_accepted_close(app, race):
    nav, sends, _interleave, mode, _messages, info = race
    mode["early"] = False
    nav.open_around(anchor("ev-proc-2"))
    first = nav.window
    emit_from_thread(first.client, True)                                  # stale, queued
    assert first.close() is True
    nav.open_incident(info["incident_id"], "ev-ssh-1")                    # fresh window, queued
    second = nav.window
    assert second is not first
    app.processEvents()
    assert sent(sends, second, "expert_search_events") == [] and sent(sends, first, "expert_get_event") == []
    second.client.connection_status.emit(True)
    settle_and_poke(app, nav, second)
    assert [s["incident_id"] for s in sent(sends, second, "expert_search_events")] == [info["incident_id"]]
    assert sent(sends, first, "expert_search_events") == []


def test_dashboard_retirement_drops_pending_and_newer_intents(app, race):
    nav, sends, _interleave, mode, _messages, info = race
    mode["early"] = False
    nav.open_around(anchor("ev-proc-2"))
    nav.open_incident(info["incident_id"])
    window = nav.window
    nav.close()
    window.client.connection_status.emit(True)
    app.processEvents()
    assert sent(sends, window, "expert_search_events") == [] and sent(sends, window, "expert_get_event") == []
    assert nav.open_event("ev-ssh-1") is False
