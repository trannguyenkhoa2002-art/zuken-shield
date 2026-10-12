"""Sprint 3 remediation round 2 — S3-RR2 (and S3-RR1 in the UI) through the real
EvidenceTab, timeline panel and Event Inspector, offscreen.

A fake IPC client; no agent, socket or production database. Detail replies are
delivered exactly as the agent sends them: correlated by `request_id`.
"""

from __future__ import annotations

import math
import os
import time

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

INVALID = "invalid time value (cannot be displayed)"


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


INCIDENTS = {
    "INC-A": {"incident_id": "INC-A", "first_seen": 10_000.0, "last_seen": 10_600.0},
    "INC-ZERO": {"incident_id": "INC-ZERO", "first_seen": 0.0, "last_seen": 0.0},
    "INC-NEG": {"incident_id": "INC-NEG", "first_seen": -1.0, "last_seen": -1.0},
}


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
    widget.incident_lookup = INCIDENTS.get
    try:
        yield widget, client
    finally:
        i18n.set_lang(previous)
        monkeypatch.undo()
        time.tzset()


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _details(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def _ev(event_id, ts, row_id=1, **extra):
    return {"event_id": event_id, "ts": ts, "row_id": row_id, "kind": "ssh_login",
            "source": "journal", "ts_ingested": extra.pop("ts_ingested", 10_050.0),
            "raw_retained": extra.pop("raw_retained", True), "raw": extra.pop("raw", "line"),
            "data": {"pid": 7}, "origin": "local", "trust": "authenticated", **extra}


def _reply(request, events):
    return {"request_id": request["request_id"], "events": events, "next_cursor": ""}


def _detail(request, event):
    return {"request_id": request["request_id"],
            "event": {**event, "incident_ids": ["INC-A"], "alert_ids": [42]}}


def _cells(widget, column):
    table = widget.timeline.table
    return [table.item(r, column).text() for r in range(table.rowCount())]


def _field(widget, label):
    table = widget.detail
    for row in range(table.rowCount()):
        item = table.item(row, 0)
        if item is not None and item.text() == label:
            return table.item(row, 1).text()
    raise AssertionError(f"no Inspector row {label!r}")


def _open(widget, client, incident_id, events):
    assert widget.open_incident_timeline(incident_id)
    request = _searches(client)[-1]
    widget.on_search_result(_reply(request, events))
    return request


def _row_of(widget, event_id):
    return _cells(widget, 5).index(event_id)


# ---------------------------------------------------------------- S3-RR2 ---

CASES = [
    # (event ts, ts_ingested, expected "Observed at", expected "Ingested at")
    pytest.param(1e300, 10_050.0, INVALID, "1970-01-01 02:47:30.000 +00:00", id="ts=1e300"),
    pytest.param(10_100.0, 1e300, "1970-01-01 02:48:20.000 +00:00", INVALID,
                 id="ts_ingested=1e300"),
    pytest.param(1e300, 1e300, INVALID, INVALID, id="both=1e300"),
    pytest.param(10 ** 400, 10_050.0, INVALID, "1970-01-01 02:47:30.000 +00:00", id="ts=10**400"),
    pytest.param(-1e300, -(10 ** 400), INVALID, INVALID, id="negative-extremes"),
    pytest.param(math.nan, math.inf, INVALID, INVALID, id="nan-inf"),
    pytest.param(None, 0, "—", "—", id="missing"),
    pytest.param(0.0, 0.0, "1970-01-01 00:00:00.000 +00:00", "—", id="zero-ts-legacy-ingest"),
    pytest.param(-0.25, -1.0, "1969-12-31 23:59:59.750 +00:00",
                 "1969-12-31 23:59:59.000 +00:00", id="signed-valid"),
]


@pytest.mark.parametrize("ts,ingested,observed_text,ingested_text", CASES)
def test_rr2_codex_trace_invalid_time_detail_then_valid_detail(
        tab, ts, ingested, observed_text, ingested_text):
    widget, client = tab
    bad = _ev("bad", ts, 2, ts_ingested=ingested)
    _open(widget, client, "INC-A", [_ev("good", 10_100.0, 1), bad])
    # 3. the timeline table renders truthful labels for the row
    row = _row_of(widget, "bad")
    assert widget.timeline.table.rowCount() == 2
    # 4–5. selecting it sends the existing request with the ORIGINAL event ID
    widget.timeline.table.selectRow(row)
    request = _details(client)[-1]
    assert request == {"cmd": "expert_get_event", "event_id": "bad",
                       "request_id": request["request_id"]}
    # 6–7. the correlated reply renders without an exception
    widget.on_event_detail(_detail(request, bad))
    assert _field(widget, "Observed at") == observed_text
    assert _field(widget, "Ingested at") == ingested_text
    # 8. identity and metadata stay accessible, unchanged
    assert _field(widget, "Event ID") == "bad"
    assert _field(widget, "Collector") == "journal" and _field(widget, "pid") == "7"
    assert _field(widget, "Original log line (secrets redacted)") == "line"
    assert widget._detail_event["event_id"] == "bad"
    assert widget._detail_event["ts"] is ts                         # not rewritten
    assert widget.inspector_incident_combo.currentData() == "INC-A"
    assert widget.inspector_around_btn.isEnabled()
    # 9. a valid detail afterwards still renders
    widget.timeline.table.selectRow(_row_of(widget, "good"))
    good = _details(client)[-1]
    widget.on_event_detail(_detail(good, _ev("good", 10_100.0, 1)))
    assert _field(widget, "Observed at") == "1970-01-01 02:48:20.000 +00:00"
    assert _field(widget, "Event ID") == "good"


def test_rr2_late_invalid_reply_for_an_obsolete_selection_is_still_ignored(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("bad", 1e300, 1), _ev("good", 10_100.0, 2)])
    widget.timeline.table.selectRow(_row_of(widget, "bad"))
    old = _details(client)[-1]
    widget.timeline.table.selectRow(_row_of(widget, "good"))
    new = _details(client)[-1]
    widget.on_event_detail(_detail(old, _ev("bad", 1e300, 1)))     # stale: ignored
    widget.on_event_detail(_detail(new, _ev("good", 10_100.0, 2)))
    assert _field(widget, "Event ID") == "good"


def test_rr2_inspector_around_button_on_an_invalid_time_event_is_refused_visibly(tab):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("bad", 1e300, 1)])
    widget.timeline.table.selectRow(0)
    widget.on_event_detail(_detail(_details(client)[-1], _ev("bad", 1e300, 1)))
    searches = len(_searches(client))
    widget.inspector_around_btn.click()
    assert len(_searches(client)) == searches                       # nothing guessed
    assert "No valid timestamp" in widget.timeline.status_label.text()
    assert _field(widget, "Event ID") == "bad"                       # Inspector intact


@pytest.mark.parametrize("ts,ingested,observed_text,ingested_text", [
    pytest.param(1e300, 10 ** 400, INVALID, INVALID, id="invalid"),
    pytest.param(0.0, 0, "1970-01-01 00:00:00.000 +00:00", "—", id="zero"),
    pytest.param(None, None, "—", "—", id="missing")])
def test_rr2_no_id_local_detail_in_the_timeline(tab, ts, ingested, observed_text, ingested_text):
    widget, client = tab
    _open(widget, client, "INC-A", [_ev("", ts, 1, ts_ingested=ingested)])
    sent = len(client.sent)
    widget.timeline.table.selectRow(0)
    assert len(client.sent) == sent                                  # local view, no request
    assert _field(widget, "Observed at") == observed_text
    assert _field(widget, "Ingested at") == ingested_text


def test_rr2_no_id_local_detail_in_the_explorer_table(tab):
    widget, client = tab
    widget._rows = [_ev("", 1e300, 1, ts_ingested=-(10 ** 400))]
    widget.table.setRowCount(1)
    widget.table.selectRow(0)
    widget._open_selected()
    assert _field(widget, "Observed at") == INVALID
    assert _field(widget, "Ingested at") == INVALID


def test_rr2_vietnamese_invalid_label(tab):
    from shield.ui import i18n

    widget, client = tab
    i18n.set_lang("vi")
    widget.retranslate()
    _open(widget, client, "INC-A", [_ev("bad", 1e300, 1)])
    widget.timeline.table.selectRow(0)
    widget.on_event_detail(_detail(_details(client)[-1], _ev("bad", 1e300, 1)))
    assert _field(widget, "Thời điểm xảy ra") == "thời điểm không hợp lệ (không hiển thị được)"


# ------------------------------------------------- S3-RR1 in the real UI ---


@pytest.mark.parametrize("incident_id,instant", [("INC-ZERO", 0.0), ("INC-NEG", -1.0)])
def test_rr1_zero_and_negative_incident_open_a_timeline(tab, incident_id, instant):
    widget, client = tab
    request = _open(widget, client, incident_id,
                    [_ev("e0", instant, 1, ts_ingested=0), _ev("e1", instant - 0.25, 2)])
    assert request["incident_id"] == incident_id
    assert (request["start_time"], request["end_time"]) == (instant - 3600, instant + 3600)
    assert _cells(widget, 5) == ["e1", "e0"]                        # signed chronological
    times = _cells(widget, 0)
    assert times[1] == ("1970-01-01 00:00:00.000 +00:00" if instant == 0.0
                        else "1969-12-31 23:59:59.000 +00:00")
    assert _cells(widget, 1)[1] == "not recorded"                    # legacy ts_ingested = 0
    assert "No valid timestamp" not in widget.timeline.status_label.text()


def test_rr1_epoch_occurrence_is_distinct_from_missing_ingestion(tab):
    widget, client = tab
    _open(widget, client, "INC-ZERO", [_ev("e0", 0.0, 1, ts_ingested=0)])
    assert _cells(widget, 0) == ["1970-01-01 00:00:00.000 +00:00"]
    assert _cells(widget, 1) == ["not recorded"]
