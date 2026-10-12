"""Sprint 3 remediation round 3 — S3-R2-QA1: Evidence Explorer time cells
through the real EvidenceTab, offscreen.

A fake IPC client; no agent, socket or production database. Search replies are
delivered exactly as the agent sends them: correlated by `request_id`. Only
`EvidenceTab` is imported, so on Round 2 these tests fail for behavioural
reasons (an escaping OverflowError, a half-inserted row, a missing time shown
as 1970) or for the deliberate cell format — never on import.
"""

from __future__ import annotations

import math
import os
import time

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

INVALID = "invalid time value (cannot be displayed)"
MISSING = "time unavailable"
T_10000 = "1970-01-01 02:46:40.000 +00:00"
T_10001 = "1970-01-01 02:46:41.000 +00:00"

UNREPRESENTABLE = [
    pytest.param(1e300, id="1e300"),
    pytest.param(-1e300, id="-1e300"),
    pytest.param(10 ** 400, id="10**400"),
    pytest.param(-(10 ** 400), id="-10**400"),
    pytest.param(math.nan, id="nan"),
    pytest.param(math.inf, id="inf"),
    pytest.param(-math.inf, id="-inf"),
]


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
    previous = i18n.get_lang() if hasattr(i18n, "get_lang") else i18n._lang
    i18n.set_lang("en")
    client = FakeClient()
    widget = EvidenceTab(client)
    try:
        yield widget, client
    finally:
        i18n.set_lang(previous)
        monkeypatch.undo()
        time.tzset()


def _t(key):
    from shield.ui.i18n import t

    return t(key)


def _ev(event_id, ts=..., **extra):
    event = {"event_id": event_id, "kind": extra.pop("kind", "ssh_login"),
             "source": extra.pop("source", "journal"), "data": {"pid": 7},
             "origin": "local", **extra}
    if ts is not ...:
        event["ts"] = ts
    return event


def _search(widget, client):
    widget.search()
    return client.sent[-1]


def _reply(request, events, next_cursor=""):
    return {"request_id": request["request_id"], "events": events, "next_cursor": next_cursor}


def _ids(widget):
    return [widget.table.item(r, 0).data(256) for r in range(widget.table.rowCount())]


def _times(widget):
    return [widget.table.item(r, 0).text() for r in range(widget.table.rowCount())]


def _consistent(widget):
    """Table, internal rows and per-row identity agree; every cell exists."""
    table = widget.table
    assert table.rowCount() == len(widget._rows) <= widget.MAX_ROWS
    for row, event in enumerate(widget._rows):
        assert all(table.item(row, col) is not None for col in range(table.columnCount()))
        assert table.item(row, 0).data(256) == event.get("event_id", "")


def _field(widget, label):
    table = widget.detail
    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item is not None and item.text() == label:
            return table.item(row, 1).text()
    raise AssertionError(f"no Inspector row {label!r}")


def _details(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


# ------------------------------------------- Codex's three-event trace ---


@pytest.mark.parametrize("bad_ts", UNREPRESENTABLE)
def test_qa1_valid_invalid_valid_reply_renders_all_rows_and_finishes(tab, bad_ts):
    widget, client = tab
    request = _search(widget, client)
    bad = _ev("bad", bad_ts, kind="process_exec", source="auditd")
    widget.on_search_result(_reply(request, [_ev("good", 10_000.0), bad,
                                             _ev("after", 10_001.0)]))
    # all three rows, original IDs, in reply order
    _consistent(widget)
    assert [e["event_id"] for e in widget._rows] == ["good", "bad", "after"]
    assert _ids(widget) == ["good", "bad", "after"]
    assert _times(widget) == [T_10000, INVALID, T_10001]
    assert [widget.table.item(1, c).text() for c in (1, 2)] == ["process_exec", "auditd"]
    assert widget._rows[1] is bad and widget._rows[1]["ts"] is bad_ts        # not rewritten
    # session and visible status agree with the table
    session = widget._session
    assert (session.state, session.rows_received, session.pending) == ("complete", 3, False)
    assert widget.status_label.text() == _t("evidence.search.complete").format(rows=3)
    assert not widget.more_btn.isEnabled()
    # the invalid row opens the existing safe Inspector with its ORIGINAL ID
    widget.table.selectRow(1)
    detail = _details(client)[-1]
    assert detail == {"cmd": "expert_get_event", "event_id": "bad",
                      "request_id": detail["request_id"]}
    widget.on_event_detail({"request_id": detail["request_id"], "event": bad})
    assert _field(widget, "Observed at") == INVALID
    assert _field(widget, "Event ID") == "bad"
    # the later valid row stays accessible
    widget.table.selectRow(2)
    assert _details(client)[-1]["event_id"] == "after"


@pytest.mark.parametrize("event", [
    pytest.param(_ev("no-ts"), id="absent"),
    pytest.param(_ev("null-ts", None), id="null"),
    pytest.param(_ev("empty-ts", ""), id="empty"),
])
def test_qa1_a_missing_event_time_is_unavailable_not_1970(tab, event):
    widget, client = tab
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("good", 10_000.0), event,
                                             _ev("after", 10_001.0)]))
    _consistent(widget)
    assert _times(widget)[1] == MISSING                  # not 1970, not the current clock
    assert _times(widget) == [T_10000, MISSING, T_10001]
    assert widget._rows[1] is event and widget._rows[1].get("ts", ...) == event.get("ts", ...)
    widget.table.selectRow(1)
    detail = _details(client)[-1]
    assert detail["event_id"] == event["event_id"]
    widget.on_event_detail({"request_id": detail["request_id"], "event": event})
    assert _field(widget, "Observed at") == "—"


@pytest.mark.parametrize("ts,shown", [
    pytest.param(0.0, "1970-01-01 00:00:00.000 +00:00", id="zero"),
    pytest.param(0, "1970-01-01 00:00:00.000 +00:00", id="int-zero"),
    pytest.param(-0.25, "1969-12-31 23:59:59.750 +00:00", id="negative-fraction"),
    pytest.param(-86400.5, "1969-12-30 23:59:59.500 +00:00", id="negative-day"),
    pytest.param(10_000.9996, "1970-01-01 02:46:41.000 +00:00", id="carry"),
])
def test_qa1_signed_valid_times_render_as_real_instants(tab, ts, shown):
    widget, client = tab
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("e", ts)]))
    assert _times(widget) == [shown]
    assert widget._rows[0]["ts"] is ts


def test_qa1_mixed_pages_paginate_with_frozen_scope_and_exact_counts(tab):
    widget, client = tab
    widget._f_kind.setText("ssh_login")
    request = _search(widget, client)
    scope = (request["start_time"], request["end_time"], request["kind"])
    odd = [1e300, None, math.nan, -(10 ** 400), 0.0, -0.25]
    page1 = [_ev(f"p1-{i}", odd[(i // 3) % len(odd)] if i % 3 == 0 else 10_000.0 + i)
             for i in range(100)]
    widget.on_search_result(_reply(request, page1, next_cursor="c1"))
    _consistent(widget)
    assert widget.status_label.text() == _t("evidence.search.more").format(rows=100)
    assert widget.more_btn.isEnabled()
    widget._f_kind.setText("edited-after-search")
    widget.more_btn.click()
    request = _searches(client)[-1]
    assert (request["start_time"], request["end_time"], request["kind"]) == scope
    assert request["cursor"] == "c1"
    page2 = [_ev("p2-bad", math.inf), _ev("p2-ok", 20_000.0)]
    widget.on_search_result(_reply(request, page2))
    _consistent(widget)
    assert widget.table.rowCount() == 102
    assert [e["event_id"] for e in widget._rows] == [e["event_id"] for e in page1 + page2]
    assert widget.status_label.text() == _t("evidence.search.complete").format(rows=102)
    times = _times(widget)
    assert times[:3] == [INVALID, T_10001, "1970-01-01 02:46:42.000 +00:00"]
    assert [times[i] for i in (3, 6, 9, 12, 15)] == [
        MISSING, INVALID, INVALID, "1970-01-01 00:00:00.000 +00:00",
        "1969-12-31 23:59:59.750 +00:00"]
    assert times[100:] == [INVALID, "1970-01-01 05:33:20.000 +00:00"]


def test_qa1_the_search_budget_still_caps_rows_with_invalid_times(tab):
    widget, client = tab
    request = _search(widget, client)
    for page in range(5):
        widget.on_search_result(_reply(
            request, [_ev(f"{page}-{i}", 1e300 if i % 2 else 10_000.0) for i in range(100)],
            next_cursor=f"c{page}"))
        if page < 4:
            widget.search(more=True)
            request = client.sent[-1]
    _consistent(widget)
    assert widget.table.rowCount() == 500
    assert not widget.more_btn.isEnabled()
    assert "500/500" in widget.status_label.text()


# ---------------------------------------------------------------- live ---


@pytest.mark.parametrize("bad_ts", UNREPRESENTABLE + [pytest.param(None, id="null")])
def test_qa1_live_events_with_unusual_times_insert_and_later_events_follow(tab, bad_ts):
    widget, client = tab
    widget.live_btn.setChecked(True)
    widget.on_event(_ev("first", 10_000.0))
    widget.on_event(_ev("bad", bad_ts))
    widget.on_event(_ev("next", 10_001.0))
    _consistent(widget)
    assert _ids(widget) == ["next", "bad", "first"]                 # newest on top
    assert _times(widget)[1] == (MISSING if bad_ts is None else INVALID)
    assert widget.status_label.text() == _t("evidence.viewer_status").format(
        rows=3, cap=widget.MAX_ROWS, evicted=0)


def test_qa1_live_absent_time_is_unavailable(tab):
    widget, client = tab
    widget.live_btn.setChecked(True)
    widget.on_event(_ev("no-ts"))
    assert _times(widget) == [MISSING]
    assert "ts" not in widget._rows[0]


def test_qa1_live_bound_keeps_500_rows_without_duplicates_or_drops(tab):
    widget, client = tab
    widget.live_btn.setChecked(True)
    odd = [1e300, None, math.nan, -(10 ** 400), 0.0, -0.25, math.inf]
    for i in range(507):
        widget.on_event(_ev(f"live-{i}", odd[i % 7] if i % 5 == 0 else 1000.0 + i))
    _consistent(widget)
    assert widget.table.rowCount() == 500 and widget.evicted == 7
    assert _ids(widget) == [f"live-{i}" for i in range(506, 6, -1)]     # oldest 7 evicted
    assert len(set(_ids(widget))) == 500
    assert "500/500" in widget.status_label.text()


# -------------------------------------------- session and navigation ---


def test_qa1_superseded_and_late_replies_with_invalid_times_stay_ignored(tab):
    widget, client = tab
    first = _search(widget, client)
    second = _search(widget, client)
    widget.on_search_result(_reply(first, [_ev("stale-bad", 1e300)]))           # late
    assert widget.table.rowCount() == 0
    widget.on_search_result(_reply(second, [_ev("bad", 1e300), _ev("ok", 10_000.0)]))
    widget.on_search_result(_reply(second, [_ev("dup", 1e300)]))               # repeated
    widget.on_command_error({"cmd": "expert_search_events", "error": "late",
                             "request_id": first["request_id"]})
    _consistent(widget)
    assert _ids(widget) == ["bad", "ok"]
    assert widget.status_label.text() == _t("evidence.search.complete").format(rows=2)


def test_qa1_a_reply_after_switching_to_live_is_not_rendered(tab):
    widget, client = tab
    request = _search(widget, client)
    widget.live_btn.setChecked(True)
    widget.on_search_result(_reply(request, [_ev("bad", 1e300)]))
    assert widget.table.rowCount() == 0
    widget.on_event(_ev("live-bad", -1e300))
    widget.live_btn.setChecked(False)                     # paused keeps the live rows
    _consistent(widget)
    assert _ids(widget) == ["live-bad"] and _times(widget) == [INVALID]
    request = _search(widget, client)                    # back to history: table reset
    assert widget.table.rowCount() == 0
    widget.on_search_result(_reply(request, [_ev("ok", 10_000.0)]))
    assert _ids(widget) == ["ok"] and _times(widget) == [T_10000]


def test_qa1_error_on_the_next_page_keeps_rendered_rows_consistent(tab):
    widget, client = tab
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("bad", 1e300), _ev("ok", 10_000.0)],
                                   next_cursor="c1"))
    widget.search(more=True)
    request = client.sent[-1]
    widget.on_command_error({"cmd": "expert_search_events", "error": "timeout",
                             "request_id": request["request_id"]})
    _consistent(widget)
    assert _ids(widget) == ["bad", "ok"]
    assert "timeout" in widget.status_label.text()


def test_qa1_a_subsequent_valid_search_replaces_an_invalid_result(tab):
    widget, client = tab
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("bad", 1e300), _ev("x", None)]))
    widget.table.selectRow(0)
    stale = _details(client)[-1]
    request = _search(widget, client)
    widget.on_event_detail({"request_id": stale["request_id"], "event": _ev("bad", 1e300)})
    shown = [widget.detail.item(r, c).text() for r in range(widget.detail.rowCount())
             for c in range(widget.detail.columnCount()) if widget.detail.item(r, c)]
    assert "bad" not in shown                                        # stale detail ignored
    widget.on_search_result(_reply(request, [_ev("new", 10_001.0)]))
    _consistent(widget)
    assert _ids(widget) == ["new"] and _times(widget) == [T_10001]


def test_qa1_no_id_row_with_invalid_time_opens_the_local_inspector(tab):
    widget, client = tab
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("", 1e300)]))
    sent = len(client.sent)
    widget.table.selectRow(0)
    assert len(client.sent) == sent
    assert _times(widget) == [INVALID]
    assert _field(widget, "Observed at") == INVALID


def test_qa1_literal_text_is_kept_next_to_an_invalid_time(tab):
    widget, client = tab
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("m", 1e300, kind="<b>k</b>",
                                                 source="s\nx")]))
    assert [widget.table.item(0, c).text() for c in range(3)] == [INVALID, "<b>k</b>", "s\nx"]


# ---------------------------------------------------------- translations ---


def test_qa1_vietnamese_labels_and_language_switch_relabel_existing_rows(tab):
    from shield.ui import i18n

    widget, client = tab
    i18n.set_lang("vi")
    widget.retranslate()
    request = _search(widget, client)
    widget.on_search_result(_reply(request, [_ev("bad", 1e300), _ev("none", None),
                                             _ev("ok", 0.0)]))
    assert _times(widget) == ["thời điểm không hợp lệ (không hiển thị được)",
                              "không có thời điểm", "1970-01-01 00:00:00.000 +00:00"]
    i18n.set_lang("en")
    widget.retranslate()
    assert _times(widget) == [INVALID, MISSING, "1970-01-01 00:00:00.000 +00:00"]
    _consistent(widget)


# ------------------------------------------------- no half-inserted row ---


def test_qa1_an_unexpected_cell_error_propagates_without_a_half_inserted_row(tab, monkeypatch):
    """No broad catch: a programming error still raises — but the cells are
    computed before the row is added, so table and `_rows` stay in step."""
    import shield.ui.__main__ as main

    widget, client = tab
    widget.live_btn.setChecked(True)
    widget.on_event(_ev("before", 10_000.0))

    def boom(event):
        raise RuntimeError("summary bug")

    monkeypatch.setattr(main, "event_summary", boom)
    with pytest.raises(RuntimeError):
        widget.on_event(_ev("broken", 10_001.0))
    _consistent(widget)
    assert _ids(widget) == ["before"]
