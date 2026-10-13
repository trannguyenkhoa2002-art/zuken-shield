"""Sprint 5 — the UI reports timeout / busy / cancellation / lost connection
truthfully and never stays on "Searching…". Real EvidenceTab, offscreen,
fake IPC client; replies correlated by `request_id`."""

from __future__ import annotations

import os
import time

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

TIMEOUT_EN = ("the query exceeded its time budget and was stopped — results are NOT complete; "
              "this does not mean there are no events (query_timeout)")
LOST_EN = ("the connection to the agent was lost before a result arrived — this does not mean "
           "there are no events (connection_lost)")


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


@pytest.fixture
def tab(app, monkeypatch):
    from shield.ui import i18n
    from shield.ui.__main__ import EvidenceTab

    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    previous = i18n.current_lang()
    i18n.set_lang("en")
    client = FakeClient()
    widget = EvidenceTab(client)
    widget.incident_lookup = {"INC-A": {"incident_id": "INC-A", "title": "t", "subject": "s",
                                        "state": "open", "severity": "warning", "risk_score": 60,
                                        "alert_count": 1, "first_seen": 10_000.0,
                                        "last_seen": 10_600.0}}.get
    try:
        yield widget, client
    finally:
        i18n.set_lang(previous)
        monkeypatch.undo()
        time.tzset()


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _err(request, code):
    return {"cmd": request["cmd"], "error": code, "request_id": request["request_id"]}


def _overview(widget):
    table = widget.overview
    return {table.item(r, 0).text(): table.item(r, 1).text() for r in range(table.rowCount())}


# ------------------------------------------------------------ error wording


@pytest.mark.parametrize("code,needle", [
    ("query_timeout", TIMEOUT_EN),
    ("query_busy", "the agent is running too many queries; the request was refused, try again"
                   " (query_busy)"),
    ("query_cancelled", "the query was cancelled because the agent is stopping (query_cancelled)"),
    ("query_failed", "query_failed"),          # existing codes stay verbatim
    ("timeout", "timeout"),
])
def test_explorer_search_errors_are_terminal_and_described(tab, code, needle):
    from shield.ui.evidence_view import SEARCH_ERROR

    widget, client = tab
    widget.search()
    request = _searches(client)[-1]
    widget.on_command_error(_err(request, code))
    assert widget._session.state == SEARCH_ERROR and not widget._session.pending
    assert widget.status_label.text() == f"Search failed or was refused: {needle}"
    assert widget.table.rowCount() == 0 and not widget.more_btn.isEnabled()
    widget.on_search_result({"request_id": request["request_id"], "next_cursor": "",
                             "events": [{"event_id": "late", "ts": 1.0, "kind": "k",
                                         "data": {}}]})
    assert widget.table.rowCount() == 0                # a late success is not accepted
    widget.search()                                     # a later healthy search works
    fresh = _searches(client)[-1]
    widget.on_search_result({"request_id": fresh["request_id"], "next_cursor": "",
                             "events": [{"event_id": "ok", "ts": 1.0, "kind": "k", "data": {}}]})
    assert widget.table.rowCount() == 1


def test_timeline_and_summary_never_call_a_timed_out_search_complete(tab):
    widget, client = tab
    assert widget.open_incident_timeline("INC-A")
    request = _searches(client)[-1]
    widget.on_command_error(_err(request, "query_timeout"))
    assert f"Could not load: {TIMEOUT_EN}" in widget.timeline.status_label.text()
    completeness = _overview(widget)["Completeness"]
    assert completeness == f"Could not load: {TIMEOUT_EN}"
    assert "Search finished" not in completeness
    assert _overview(widget)["Events loaded"].startswith("0 events")
    assert widget.timeline.table.rowCount() == 0


def test_detail_timeout_is_a_named_failure(tab):
    widget, client = tab
    widget.open_event("ev-1")
    request = [m for m in client.sent if m.get("cmd") == "expert_get_event"][-1]
    widget.on_command_error(_err(request, "query_timeout"))
    assert widget.detail.item(1, 0).text().startswith("Event detail could not be loaded")
    assert widget.detail.item(1, 1).text() == TIMEOUT_EN


def test_vietnamese_wording_and_language_switch(tab):
    from shield.ui import i18n

    widget, client = tab
    widget.search()
    widget.on_command_error(_err(_searches(client)[-1], "query_busy"))
    i18n.set_lang("vi")
    widget.retranslate()
    assert "agent đang chạy quá nhiều truy vấn" in widget.status_label.text()
    assert widget.status_label.text().endswith("(query_busy)")


# ------------------------------------------------------- lost connection


def test_a_lost_connection_ends_every_pending_request_without_sending(tab):
    widget, client = tab
    widget.search()
    explorer = _searches(client)[-1]
    assert widget.open_incident_timeline("INC-A")
    linked = _searches(client)[-1]
    widget.open_event("ev-1")
    detail = [m for m in client.sent if m.get("cmd") == "expert_get_event"][-1]
    sent = len(client.sent)
    widget.on_agent_disconnected()
    assert len(client.sent) == sent
    assert widget.status_label.text() == f"Search failed or was refused: {LOST_EN}"
    assert f"Could not load: {LOST_EN}" in widget.timeline.status_label.text()
    assert _overview(widget)["Completeness"] == f"Could not load: {LOST_EN}"
    assert widget.detail.item(1, 1).text() == LOST_EN
    # late replies after a reconnect are not accepted
    widget.on_search_result({"request_id": explorer["request_id"], "next_cursor": "",
                             "events": [{"event_id": "late", "ts": 1.0, "kind": "k", "data": {}}]})
    widget.on_search_result({"request_id": linked["request_id"], "next_cursor": "",
                             "events": [{"event_id": "late", "ts": 10_100.0, "kind": "k"}]})
    widget.on_event_detail({"request_id": detail["request_id"], "event": {"event_id": "ev-1"}})
    assert widget.table.rowCount() == 0 and widget.timeline.table.rowCount() == 0
    assert widget.detail.item(1, 1).text() == LOST_EN
    # a new search after reconnecting works normally
    widget.search()
    fresh = _searches(client)[-1]
    widget.on_search_result({"request_id": fresh["request_id"], "next_cursor": "",
                             "events": [{"event_id": "ok", "ts": 1.0, "kind": "k", "data": {}}]})
    assert widget.table.rowCount() == 1


def test_a_lost_connection_leaves_completed_results_alone(tab):
    widget, client = tab
    widget.search()
    request = _searches(client)[-1]
    widget.on_search_result({"request_id": request["request_id"], "next_cursor": "",
                             "events": [{"event_id": "ok", "ts": 1.0, "kind": "k", "data": {}}]})
    before = widget.status_label.text()
    widget.on_agent_disconnected()
    assert widget.status_label.text() == before and widget.table.rowCount() == 1


def test_main_window_forwards_a_disconnect_to_the_evidence_tab():
    import ast
    import inspect

    from shield.ui import __main__ as main

    source = inspect.getsource(main)
    tree = ast.parse(source)
    method = next(n for n in ast.walk(tree)
                  if isinstance(n, ast.FunctionDef) and n.name == "on_connection_status")
    body = ast.get_source_segment(source, method)
    assert "if not connected:\n            self.evidence_tab.on_agent_disconnected()" in body


def test_a_disconnect_through_the_real_main_window_handler_ends_searching(tab):
    """API-neutral: drives the existing `MainWindow.on_connection_status` with a
    real EvidenceTab (other window parts are mocks). On the Sprint 4 base the
    explorer stayed on "Searching…" forever after the agent went away."""
    from unittest.mock import MagicMock

    from shield.ui.__main__ import MainWindow
    from shield.ui.evidence_view import SEARCH_PENDING

    widget, client = tab
    widget.search()
    assert widget._session.state == SEARCH_PENDING
    window = MagicMock()
    window.evidence_tab = widget
    sent = len(client.sent)
    MainWindow.on_connection_status(window, False)
    assert widget._session.state != SEARCH_PENDING and not widget._session.pending
    assert "Searching" not in widget.status_label.text()
    assert "(connection_lost)" in widget.status_label.text()
    assert len(client.sent) == sent
