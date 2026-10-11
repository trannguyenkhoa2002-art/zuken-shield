"""Sprint 1 — offscreen smoke of the real EvidenceTab wiring.

Skipped where PySide6 is not installed (the project's CI cannot import it).
Uses a fake IPC client; no agent, socket or database is involved.
"""

from __future__ import annotations

import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class FakeClient:
    def __init__(self) -> None:
        self.sent: list[dict] = []
        self.connected = True

    def send_command(self, msg: dict) -> bool:
        self.sent.append(dict(msg))
        return self.connected


@pytest.fixture(scope="module")
def app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.fixture
def tab(app):
    from shield.ui.__main__ import EvidenceTab

    client = FakeClient()
    return EvidenceTab(client), client


def _page(request, count, ts):
    return {"request_id": request["request_id"], "next_cursor": f"{ts}:1",
            "events": [{"ts": ts, "kind": "k", "event_id": f"{ts}-{i}", "data": {}}
                       for i in range(count)]}


def test_stale_search_results_are_not_rendered(tab):
    widget, client = tab
    widget.search()
    first = client.sent[-1]
    widget.search()
    widget.on_search_result(_page(first, 3, 10))
    assert widget.table.rowCount() == 0


def test_pages_reuse_the_frozen_scope_and_stop_at_the_budget(tab):
    widget, client = tab
    widget._f_kind.setText("process_exec")
    widget.search()
    request = client.sent[-1]
    origin = (request["start_time"], request["end_time"], request["kind"])
    widget._f_kind.setText("edited-after-search")
    for page in range(5):
        widget.on_search_result(_page(request, 100, 1000 - page))
        if page < 4:
            widget.search(more=True)
            request = client.sent[-1]
            assert (request["start_time"], request["end_time"], request["kind"]) == origin
    assert widget.table.rowCount() == 500
    assert not widget.more_btn.isEnabled()
    assert "500/500" in widget.status_label.text()


def test_errors_route_to_the_current_search_only(tab):
    widget, client = tab
    widget.search()
    current = client.sent[-1]
    widget.on_command_error({"cmd": "expert_search_events", "request_id": "old", "error": "stale"})
    assert "stale" not in widget.status_label.text()
    widget.on_command_error({"cmd": "expert_search_events",
                             "request_id": current["request_id"], "error": "bad filter"})
    assert "bad filter" in widget.status_label.text()


def test_incident_truncation_is_visible_and_not_called_complete(tab):
    widget, client = tab
    widget.search()
    request = client.sent[-1]
    widget.on_search_result({"request_id": request["request_id"], "events": [],
                             "next_cursor": "", "refs_truncated": True, "refs_limit": 500})
    text = widget.status_label.text()
    assert "500" in text and "all results" not in text


def test_stale_detail_is_not_rendered(tab):
    widget, client = tab
    widget.open_event("a")
    first = client.sent[-1]
    widget.open_event("b")
    second = client.sent[-1]
    before = widget.detail.rowCount()
    widget.on_event_detail({"request_id": first["request_id"],
                            "event": {"event_id": "a", "kind": "k", "data": {"pid": 1}}})
    assert widget.detail.rowCount() == before
    widget.on_event_detail({"request_id": second["request_id"],
                            "event": {"event_id": "b", "kind": "k", "data": {"pid": 2}}})
    assert widget.detail.rowCount() > before


def test_a_failed_send_does_not_hang_the_search(tab):
    widget, client = tab
    client.connected = False
    widget.search()
    assert not widget.more_btn.isEnabled()
    assert "not_connected" in widget.status_label.text()


# --- remediation round 1 (Codex R1–R7) ---


def _text(table) -> str:
    cells = []
    for row in range(table.rowCount()):
        for col in range(table.columnCount()):
            item = table.item(row, col)
            if item is not None:
                cells.append(item.text())
    return "\n".join(cells)


def _t(key):
    from shield.ui.i18n import t

    return t(key)


def _searched_rows(widget, client, count=3, ids=True):
    widget.search()
    request = client.sent[-1]
    events = [{"ts": 100 - i, "kind": "k", "event_id": (f"row-{i}" if ids else ""),
               "data": {"pid": i}} for i in range(count)]
    widget.on_search_result({"request_id": request["request_id"], "events": events,
                             "next_cursor": ""})
    return request


def _detail_reply(request, event_id="old-A"):
    return {"request_id": request["request_id"],
            "event": {"event_id": event_id, "kind": "k", "data": {"pid": 9}}}


def _invariant(widget):
    assert widget.table.rowCount() == len(widget._rows) <= 500


# R1 — detail lifecycle


def test_a_new_search_invalidates_a_pending_detail(tab):
    widget, client = tab
    widget.open_event("old-A")
    pending = client.sent[-1]
    widget.search()
    widget.on_event_detail(_detail_reply(pending))
    assert "old-A" not in _text(widget.detail)
    assert _t("evidence.pick_one") in _text(widget.detail)


def test_deselection_invalidates_a_pending_detail(tab):
    widget, client = tab
    _searched_rows(widget, client)
    widget.table.setCurrentCell(0, 0)
    pending = client.sent[-1]
    assert pending["cmd"] == "expert_get_event" and pending["event_id"] == "row-0"
    sent = len(client.sent)
    widget.table.setCurrentCell(-1, -1)                      # deselect
    assert widget.table.currentRow() == -1 and len(client.sent) == sent
    widget.on_event_detail(_detail_reply(client.sent[-1], "row-0"))
    assert "row-0" not in _text(widget.detail)
    assert _t("evidence.pick_one") in _text(widget.detail)


def test_selecting_a_row_without_an_id_invalidates_a_pending_detail(tab):
    widget, client = tab
    widget.open_event("old-A")
    pending = client.sent[-1]
    widget.on_event({"ts": 1, "kind": "local-only", "event_id": "", "data": {"pid": 3}})
    sent_before = len(client.sent)
    widget.table.setCurrentCell(0, 0)
    assert len(client.sent) == sent_before                  # nothing to fetch
    assert "local-only" in _text(widget.detail)
    widget.on_event_detail(_detail_reply(pending))
    assert "old-A" not in _text(widget.detail) and "local-only" in _text(widget.detail)


def test_a_failed_detail_send_is_reported_and_leaves_nothing_pending(tab):
    widget, client = tab
    client.connected = False
    widget.open_event("unsent")
    assert widget._detail.active_request_id == ""
    assert _t("evidence.detail.not_sent") in _text(widget.detail)
    assert _t("evidence.not_found") not in _text(widget.detail)


def test_a_current_detail_query_failure_is_not_reported_as_not_found(tab):
    widget, client = tab
    widget.open_event("x")
    request = client.sent[-1]
    widget.on_command_error({"cmd": "expert_get_event", "error": "query_failed",
                             "request_id": request["request_id"]})
    text = _text(widget.detail)
    assert _t("evidence.detail.failed") in text and "query_failed" in text
    assert _t("evidence.not_found") not in text


def test_a_stale_detail_error_does_not_touch_the_current_detail(tab):
    widget, client = tab
    widget.open_event("a")
    old = client.sent[-1]
    widget.open_event("b")
    current = client.sent[-1]
    widget.on_command_error({"cmd": "expert_get_event", "error": "audit_failed",
                             "request_id": old["request_id"]})
    assert "audit_failed" not in _text(widget.detail)
    widget.on_event_detail(_detail_reply(current, "b"))
    assert "b" in _text(widget.detail)


def test_a_definitive_absence_is_reported_as_not_found(tab):
    widget, client = tab
    widget.open_event("gone")
    request = client.sent[-1]
    widget.on_event_detail({"request_id": request["request_id"], "event": None})
    assert _t("evidence.not_found") in _text(widget.detail)


def test_cross_screen_open_event_still_renders(tab):
    widget, client = tab
    _searched_rows(widget, client)
    widget.open_event("from-incident")
    request = client.sent[-1]
    assert request == {"cmd": "expert_get_event", "event_id": "from-incident",
                       "request_id": request["request_id"]}
    widget.on_event_detail(_detail_reply(request, "from-incident"))
    assert "from-incident" in _text(widget.detail)


# R2 — uncorrelated legacy errors


def test_a_late_id_less_error_does_not_cancel_the_current_search(tab):
    widget, client = tab
    widget.search()
    widget.search()
    current = client.sent[-1]
    pending_text = widget.status_label.text()
    assert widget.owns_error({"cmd": "expert_search_events", "error": "old A error"})
    widget.on_command_error({"cmd": "expert_search_events", "error": "old A error"})
    assert widget.status_label.text() == pending_text      # B still pending, not failed
    assert "old A error" in widget.notice_label.text()     # but the error is not hidden
    widget.on_search_result(_page(current, 2, 50))
    assert widget.table.rowCount() == 2
    assert "old A error" not in widget.status_label.text()


def test_a_current_correlated_search_error_is_still_visible(tab):
    widget, client = tab
    widget.search()
    current = client.sent[-1]
    widget.on_command_error({"cmd": "expert_search_events", "error": "audit_failed",
                             "request_id": current["request_id"]})
    assert "audit_failed" in widget.status_label.text()
    assert not widget.more_btn.isEnabled()


# R3 — one display budget, deterministic mode transitions


def _live(i):
    return {"ts": 1000 + i, "kind": "live", "event_id": f"live-{i}", "data": {}}


def test_a_pending_history_page_never_enters_the_live_table(tab):
    """Codex reproduction: search, Live on, 500 live events, then the page."""
    widget, client = tab
    widget.search()
    pending = client.sent[-1]
    widget.live_btn.setChecked(True)
    for i in range(500):
        widget.on_event(_live(i))
    widget.on_search_result(_page(pending, 100, 10))
    _invariant(widget)
    assert widget.table.rowCount() == 500
    assert all(row["kind"] == "live" for row in widget._rows)
    assert not widget.more_btn.isEnabled()


def test_repeated_live_toggles_during_partial_pagination_stay_bounded(tab):
    widget, client = tab
    widget.search()
    first = client.sent[-1]
    widget.on_search_result(_page(first, 100, 900))
    assert widget.more_btn.isEnabled()
    widget.search(more=True)
    second = client.sent[-1]
    for _ in range(3):
        widget.live_btn.setChecked(True)
        widget.on_event(_live(0))
        widget.live_btn.setChecked(False)
        widget.on_event(_live(1))
        _invariant(widget)
    widget.on_search_result(_page(second, 100, 800))          # obsolete page
    _invariant(widget)
    assert all(row["kind"] == "live" for row in widget._rows)
    assert not widget.more_btn.isEnabled()
    sent = len(client.sent)
    widget.search(more=True)                                  # no search to continue
    assert len(client.sent) == sent
    assert "/500" in widget.status_label.text()          # truthful viewer status


def test_a_new_search_after_live_arrivals_is_capped_and_unmixed(tab):
    widget, client = tab
    for i in range(500):
        widget.on_event(_live(i))
    _invariant(widget)
    widget.search()
    request = client.sent[-1]
    assert widget.table.rowCount() == 0
    for page in range(5):
        widget.on_search_result(_page(request, 100, 500 - page))
        widget.on_event(_live(page))                          # paused: dropped
        _invariant(widget)
        if page < 4:
            widget.search(more=True)
            request = client.sent[-1]
    assert widget.table.rowCount() == 500
    assert all(row["kind"] == "k" for row in widget._rows)
    assert "500/500" in widget.status_label.text()


# R4 — paused feed events never overwrite the historical status


def _assert_status_survives_paused_events(widget):
    before = widget.status_label.text()
    for i in range(3):
        widget.on_event(_live(i))
    assert widget.status_label.text() == before
    assert "3" in widget.notice_label.text()
    widget.retranslate()
    assert widget.status_label.text() == before


def test_paused_events_keep_the_incomplete_results_notice(tab):
    widget, client = tab
    widget.search()
    request = client.sent[-1]
    widget.on_search_result({"request_id": request["request_id"], "events": [],
                             "next_cursor": "", "refs_truncated": True, "refs_limit": 500})
    assert _t("evidence.search.refs_truncated").split("{")[0] in widget.status_label.text()
    _assert_status_survives_paused_events(widget)


def test_paused_events_keep_the_pending_status(tab):
    widget, client = tab
    widget.search()
    _assert_status_survives_paused_events(widget)


def test_paused_events_keep_the_current_error(tab):
    widget, client = tab
    widget.search()
    request = client.sent[-1]
    widget.on_command_error({"cmd": "expert_search_events", "error": "bad filter",
                             "request_id": request["request_id"]})
    _assert_status_survives_paused_events(widget)
    assert "bad filter" in widget.status_label.text()


def test_paused_events_keep_the_display_budget_notice(tab):
    widget, client = tab
    widget.search()
    request = client.sent[-1]
    for page in range(5):
        widget.on_search_result(_page(request, 100, 1000 - page))
        if page < 4:
            widget.search(more=True)
            request = client.sent[-1]
    _assert_status_survives_paused_events(widget)
    assert "500/500" in widget.status_label.text()


# R7 — honest continuation


def test_a_full_page_says_more_may_be_available(tab):
    widget, client = tab
    widget.search()
    request = client.sent[-1]
    widget.on_search_result(_page(request, 100, 10))
    assert widget.status_label.text() == _t("evidence.search.more").format(rows=100)
    widget.search(more=True)
    request = client.sent[-1]
    widget.on_search_result({"request_id": request["request_id"], "events": [],
                             "next_cursor": ""})
    assert widget.status_label.text() == _t("evidence.search.complete").format(rows=100)
    assert not widget.more_btn.isEnabled()


# --- remediation round 2 (Codex RR1–RR3) ---
# Assertions are behavioural (requests sent, Qt text format, rendered size,
# mode/table state) so they discriminate on the round-1 candidate itself.


def _detail_requests(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


# RR1 — actual Qt selection membership


def test_clear_selection_with_a_retained_current_index_is_a_deselection(tab):
    widget, client = tab
    _searched_rows(widget, client)
    widget.table.setCurrentCell(0, 0)
    pending = client.sent[-1]
    assert pending["event_id"] == "row-0"
    before = len(_detail_requests(client))
    widget.table.clearSelection()
    assert widget.table.currentRow() == 0 and not widget.table.selectedIndexes()
    assert len(_detail_requests(client)) == before           # no unsolicited request
    widget.on_event_detail(_detail_reply(client.sent[-1], "row-0"))
    widget.on_command_error({"cmd": "expert_get_event", "error": "late",
                             "request_id": client.sent[-1]["request_id"]})
    text = _text(widget.detail)
    assert "row-0" not in text and "late" not in text
    assert _t("evidence.pick_one") in text


def test_a_valid_single_row_selection_still_fetches_and_renders(tab):
    widget, client = tab
    _searched_rows(widget, client)
    widget.table.setCurrentCell(1, 0)
    request = client.sent[-1]
    assert request["event_id"] == "row-1"
    widget.on_event_detail(_detail_reply(request, "row-1"))
    assert "row-1" in _text(widget.detail)


def test_cross_screen_open_event_works_after_a_deselection(tab):
    widget, client = tab
    _searched_rows(widget, client)
    widget.table.setCurrentCell(0, 0)
    widget.table.clearSelection()
    widget.open_event("from-alert")
    request = client.sent[-1]
    assert request["event_id"] == "from-alert"
    widget.on_event_detail(_detail_reply(request, "from-alert"))
    assert "from-alert" in _text(widget.detail)


# RR2 — dynamic error text is rendered literally


MARKUP = "<b>INJECTED</b> & <a href='https://example.invalid/'>click</a> <i>x</i>\nsecond line"


def _literal(label):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel

    assert label.textFormat() == Qt.TextFormat.PlainText
    reference = QLabel()
    reference.setTextFormat(Qt.TextFormat.PlainText)
    reference.setWordWrap(label.wordWrap())
    reference.setText(label.text())
    assert label.sizeHint() == reference.sizeHint()


def test_a_correlated_error_with_markup_is_rendered_literally(tab):
    widget, client = tab
    widget.search()
    current = client.sent[-1]
    widget.on_command_error({"cmd": "expert_search_events", "error": MARKUP,
                             "request_id": current["request_id"]})
    assert MARKUP in widget.status_label.text()              # current error visible
    assert not widget._session.pending
    _literal(widget.status_label)


def test_a_legacy_error_with_markup_is_literal_and_does_not_touch_the_request(tab):
    widget, client = tab
    widget.search()
    widget.search()
    current = client.sent[-1]
    pending_text = widget.status_label.text()
    widget.on_command_error({"cmd": "expert_search_events", "error": MARKUP})
    assert MARKUP in widget.notice_label.text()
    assert widget.status_label.text() == pending_text
    assert widget._session.owns(current["request_id"])
    _literal(widget.notice_label)
    widget.on_search_result(_page(current, 2, 50))           # A -> B -> late -> B
    assert widget.table.rowCount() == 2
    _literal(widget.status_label)


# RR3 — bounded numeric input, validated before any state change


BAD_NUMBERS = ["9" * 5000, "４２", "²", "٤٢", "-1", "+1",
               "true", "false", "1.5", "1e3", "0x10", "1 2"]


@pytest.mark.parametrize("field", ["pid", "port", "alert_id"])
@pytest.mark.parametrize("value", BAD_NUMBERS, ids=lambda v: f"len{len(v)}-{v[:6]!r}")
def test_invalid_numeric_input_starts_nothing_and_changes_nothing(tab, field, value):
    widget, client = tab
    widget.on_event(_live(1))                                # a live row on screen
    status = widget.status_label.text()
    sent = len(client.sent)
    getattr(widget, f"_f_{field}").setText(value)
    widget.search()                                          # must not raise
    assert len(client.sent) == sent                          # nothing, not even unfiltered
    assert widget.live_btn.isChecked() and widget.table.rowCount() == 1
    assert widget._rows[0]["kind"] == "live"
    assert widget.status_label.text() == status
    assert field in widget.notice_label.text()


def test_invalid_input_keeps_existing_search_results_and_status(tab):
    widget, client = tab
    _searched_rows(widget, client, count=3)
    status = widget.status_label.text()
    sent = len(client.sent)
    widget._f_pid.setText("9" * 5000)
    widget.search()
    assert len(client.sent) == sent
    assert widget.table.rowCount() == 3 and widget.status_label.text() == status


@pytest.mark.parametrize("field, ok, too_big", [
    ("pid", "2147483647", "2147483648"),
    ("port", "65535", "65536"),
    ("alert_id", "9223372036854775807", "9223372036854775808"),
])
def test_numeric_input_bounds_match_the_agent(tab, field, ok, too_big):
    widget, client = tab
    box = getattr(widget, f"_f_{field}")
    box.setText(too_big)
    sent = len(client.sent)
    widget.search()
    assert len(client.sent) == sent
    box.setText(f" {ok} ")
    widget.search()                                          # invalid, then valid
    request = client.sent[-1]
    value = request["alert_id"] if field == "alert_id" else request["filters"][field]
    assert value == int(ok)
    assert widget.notice_label.text() == ""                  # input error cleared


def test_a_valid_input_with_a_failed_send_ends_in_a_truthful_error(tab):
    widget, client = tab
    client.connected = False
    widget._f_port.setText("443")
    widget.search()
    assert client.sent[-1]["filters"] == {"port": 443}
    assert not widget._session.pending and not widget.more_btn.isEnabled()
    assert "not_connected" in widget.status_label.text()
