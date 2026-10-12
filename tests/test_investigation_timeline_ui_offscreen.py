"""Sprint 3 — investigation timeline through the real EvidenceTab (offscreen).

A fake IPC client; no agent, socket or production database. The IncidentsTab
test uses a disposable `tmp_path` Store.
"""

from __future__ import annotations

import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

BOM = "﻿"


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


INCIDENTS = {"INC-1": {"incident_id": "INC-1", "first_seen": 10_000.0, "last_seen": 10_600.0}}


@pytest.fixture
def tab(app):
    from shield.ui import i18n
    from shield.ui.__main__ import EvidenceTab

    previous = i18n.get_lang() if hasattr(i18n, "get_lang") else i18n._lang
    i18n.set_lang("en")
    client = FakeClient()
    widget = EvidenceTab(client)
    widget.incident_lookup = INCIDENTS.get
    try:
        yield widget, client
    finally:
        i18n.set_lang(previous)


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _details(client):
    return [m for m in client.sent if m.get("cmd") == "expert_get_event"]


def _ev(event_id, ts, row_id=1, kind="ssh_login", source="journal", **extra):
    return {"event_id": event_id, "ts": ts, "row_id": row_id, "kind": kind, "source": source,
            "ts_ingested": extra.pop("ts_ingested", ts + 2), "raw_retained": False,
            "data": {}, **extra}


def _reply(request, events, **extra):
    return {"request_id": request["request_id"], "events": events,
            "next_cursor": extra.pop("next_cursor", ""), **extra}


def _cells(widget, column):
    table = widget.timeline.table
    return [table.item(r, column).text() for r in range(table.rowCount())]


def _open_incident(widget, client, events, **extra):
    assert widget.open_incident_timeline("INC-1")
    request = _searches(client)[-1]
    widget.on_search_result(_reply(request, events, **extra))
    return request


def _select(widget, row):
    widget.timeline.table.selectRow(row)


# --- opening and rendering ---


def test_incident_timeline_uses_the_existing_bounded_incident_search(tab):
    widget, client = tab
    request = _open_incident(widget, client, [])
    assert request["cmd"] == "expert_search_events" and request["incident_id"] == "INC-1"
    assert request["limit"] == 500 and request["cursor"] == ""
    assert (request["start_time"], request["end_time"]) == (10_000.0 - 3600, 10_600.0 + 3600)
    assert request["request_id"].startswith("evsearch-")
    status = widget.timeline.status_label.text()
    assert "No referenced events in this window." in status
    assert "outside this window are not shown" in status


def test_rows_are_chronological_with_both_times_and_link_marking(tab):
    from PySide6.QtCore import Qt

    widget, client = tab
    _open_incident(widget, client, [
        _ev("late", 10_500.0, 3), _ev("early", 10_100.0, 1),
        _ev("tie-b", 10_300.0, 5), _ev("tie-a", 10_300.0, 4, ts_ingested=0)])
    assert _cells(widget, 5) == ["early", "tie-a", "tie-b", "late"]
    times = _cells(widget, 0)
    assert "(= same time)" in times[2] and "(= same time)" not in times[1]
    assert _cells(widget, 1)[1] == "not recorded"                     # ingestion time missing
    assert _cells(widget, 1)[0] != times[0]                           # two distinct timestamps
    relation = widget.timeline.table.item(0, 2)
    assert relation.text() == "● Referenced by incident INC-1"
    assert relation.font().bold() and relation.data(Qt.ItemDataRole.UserRole) == "incident"
    status = widget.timeline.status_label.text()
    assert "4 events referenced by the incident." in status
    assert "same recorded time" in status and "does not mean" in status


def test_known_and_unknown_kinds_and_raw_status(tab):
    widget, client = tab
    _open_incident(widget, client, [
        _ev("a", 10_100.0, 1, kind="usb_added", raw_retained=True),
        _ev("b", 10_200.0, 2, kind="brand_new_kind", source="probe.file")])
    types = _cells(widget, 3)
    assert types[0] == "USB device added — usb_added"
    assert types[1] == "Unclassified type — brand_new_kind"
    assert _cells(widget, 6) == ["retained", "not retained"]
    assert _cells(widget, 4) == ["journal", "probe.file"]


def test_untrusted_text_is_rendered_literally(tab):
    from PySide6.QtCore import Qt

    widget, client = tab
    markup = "<b>x</b><a href='y'>z</a>"
    _open_incident(widget, client, [_ev(markup, 10_100.0, 1, kind=markup, source=markup)])
    assert _cells(widget, 5) == [markup]
    assert markup in _cells(widget, 3)[0] and _cells(widget, 4) == [markup]
    assert widget.timeline.status_label.textFormat() == Qt.TextFormat.PlainText


# --- selection opens the EXISTING inspector, and nothing else ---


def test_selecting_a_row_opens_the_existing_inspector_without_searching(tab):
    widget, client = tab
    _open_incident(widget, client, [_ev("e1", 10_100.0, 1), _ev("e2", 10_200.0, 2)])
    searches_before = len(_searches(client))
    _select(widget, 1)
    detail = client.sent[-1]
    assert detail == {"cmd": "expert_get_event", "event_id": "e2",
                      "request_id": detail["request_id"]}
    assert len(_searches(client)) == searches_before               # no automatic search
    widget.on_event_detail({"request_id": detail["request_id"], "event": {
        "event_id": "e2", "kind": "ssh_login", "source": "journal", "ts": 10_200.0,
        "data": {}, "raw_retained": False, "incident_ids": ["INC-1"], "alert_ids": [7]}})
    detail_text = "\n".join(widget.detail.item(r, 1).text() for r in range(widget.detail.rowCount())
                            if widget.detail.item(r, 1))
    assert "e2" in detail_text and "INC-1" in detail_text


def test_inspector_offers_incident_and_around_timelines_only_on_request(tab):
    widget, client = tab
    widget.open_event("e9")
    detail = client.sent[-1]
    assert not widget.inspector_incident_btn.isEnabled()
    assert not widget.inspector_around_btn.isEnabled()
    widget.on_event_detail({"request_id": detail["request_id"], "event": {
        "event_id": "e9", "row_id": 9, "kind": "x", "source": "s", "ts": 10_250.0, "data": {},
        "raw_retained": False, "incident_ids": ["INC-1"], "alert_ids": []}})
    assert widget.inspector_incident_btn.isEnabled() and widget.inspector_around_btn.isEnabled()
    assert widget.inspector_incident_combo.currentData() == "INC-1"
    assert _searches(client) == []                                   # still nothing searched
    widget.inspector_around_btn.click()
    around = _searches(client)[-1]
    assert around["incident_id"] == "" and around["kind"] == "" and around["source"] == ""
    assert (around["start_time"], around["end_time"]) == (10_250.0 - 300, 10_250.0 + 300)
    widget.on_search_result(_reply(around, [_ev("p", 10_240.0, 3)]))
    assert _cells(widget, 2) == ["○ Near in time only — no relationship shown", "◆ Starting event"]
    widget.inspector_incident_btn.click()
    assert _searches(client)[-1]["incident_id"] == "INC-1"


def test_missing_incident_times_are_refused_not_guessed(tab):
    widget, client = tab
    assert not widget.open_incident_timeline("NO-SUCH-INCIDENT")
    assert _searches(client) == []
    assert "No valid timestamp" in widget.timeline.status_label.text()


# --- nearby events, linkage truth, budget and paging ---


def test_nearby_events_not_returned_by_the_incident_search_stay_unchecked(tab):
    widget, client = tab
    _open_incident(widget, client, [_ev("a", 10_100.0, 1)])
    _select(widget, 0)
    widget.timeline.nearby_btn.click()
    nearby = _searches(client)[-1]
    assert nearby["incident_id"] == "" and nearby["limit"] == 100
    widget.on_search_result(_reply(nearby, [_ev("a", 10_100.0, 1), _ev("n", 10_110.0, 2)]))
    assert _cells(widget, 2) == ["● Referenced by incident INC-1",
                                 "○ Near in time — reference not checked"]   # S3-R1


def test_truncated_references_make_nearby_links_unknown_and_say_incomplete(tab):
    widget, client = tab
    _open_incident(widget, client, [_ev("a", 10_100.0, 1)], refs_truncated=True, refs_limit=500)
    status = widget.timeline.status_label.text()
    assert "INCOMPLETE: the incident has more than 500 references" in status
    _select(widget, 0)
    widget.timeline.nearby_btn.click()
    widget.on_search_result(_reply(_searches(client)[-1], [_ev("n", 10_110.0, 2)]))
    assert "○ Near in time — reference not checked" in _cells(widget, 2)


def test_the_500_row_budget_and_nearby_paging(tab):
    widget, client = tab
    linked = [_ev(f"e{i:03d}", 10_000.0 + i, i) for i in range(480)]
    _open_incident(widget, client, linked)
    _select(widget, 0)
    widget.timeline.nearby_btn.click()
    first = _searches(client)[-1]
    assert first["limit"] == 20
    widget.on_search_result(_reply(first, [_ev(f"n{i}", 9_990.0, 1000 + i) for i in range(10)],
                                   next_cursor="9990.0:1000"))
    assert widget.timeline.more_btn.isEnabled()
    assert "more may exist" in widget.timeline.status_label.text()
    widget.timeline.more_btn.click()
    second = _searches(client)[-1]
    assert second["cursor"] == "9990.0:1000" and second["limit"] == 10
    assert (second["start_time"], second["end_time"]) == (first["start_time"], first["end_time"])
    widget.on_search_result(_reply(second, [_ev(f"m{i}", 9_980.0, 2000 + i) for i in range(10)],
                                   next_cursor="9980.0:2000"))
    assert widget.timeline.table.rowCount() == 500
    assert not widget.timeline.more_btn.isEnabled()
    widget.timeline.nearby_btn.click()
    assert _searches(client)[-1] is second                            # refused, nothing sent
    assert "already holds 500 rows" in widget.timeline.status_label.text()


# --- stale replies, errors, routing ---


def test_superseded_timeline_replies_and_errors_are_ignored(tab):
    widget, client = tab
    widget.open_incident_timeline("INC-1")
    old = _searches(client)[-1]
    widget.open_incident_timeline("INC-1", 20_000.0, 20_100.0)
    new = _searches(client)[-1]
    assert widget.owns_error({"request_id": new["request_id"]})
    widget.on_command_error({"cmd": "expert_search_events", "request_id": old["request_id"],
                             "error": "stale-error", "code": "query_failed"})
    widget.on_search_result(_reply(old, [_ev("old", 10_100.0)]))
    assert widget.timeline.table.rowCount() == 0
    assert "stale-error" not in widget.timeline.status_label.text()
    widget.on_command_error({"cmd": "expert_search_events", "request_id": new["request_id"],
                             "error": "query_failed", "code": "query_failed"})
    assert "Could not load: query_failed" in widget.timeline.status_label.text()


def test_timeline_results_never_enter_the_explorer_table(tab):
    widget, client = tab
    widget._f_kind.setText("ssh_login")
    widget.search()                                            # explorer in history mode
    explorer = _searches(client)[-1]
    _open_incident(widget, client, [_ev("t1", 10_100.0)])
    assert widget.table.rowCount() == 0 and widget.timeline.table.rowCount() == 1
    widget.on_search_result(_reply(explorer, [_ev("x1", 5.0)]))
    assert widget.table.rowCount() == 1 and widget.timeline.table.rowCount() == 1


def test_catalog_exact_bindings_survive_timeline_use(tab):
    widget, client = tab
    widget.on_event({"ts": 1, "kind": BOM + "kind", "source": "   ", "event_id": "c", "data": {}})
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    for index, entry in enumerate(widget._kind_entries):
        if entry.kind == BOM + "kind" and entry.source == "   ":
            widget.kind_combo.setCurrentIndex(index)
    widget.catalog_btn.click()
    _open_incident(widget, client, [_ev("t1", 10_100.0)])
    _select(widget, 0)
    widget.timeline.nearby_btn.click()
    widget.search_btn.click()
    request = _searches(client)[-1]
    assert (request["kind"], request["source"]) == (BOM + "kind", "   ")


# --- language and clearing ---


def test_language_switch_retranslates_the_timeline(tab):
    from shield.ui import i18n

    widget, client = tab
    _open_incident(widget, client, [_ev("a", 10_100.0, 1)])
    i18n.set_lang("vi")
    widget.retranslate()
    assert widget.timeline.title.text() == "Dòng thời gian điều tra"
    assert _cells(widget, 2) == ["● Có tham chiếu: sự cố INC-1"]
    assert widget.timeline.table.horizontalHeaderItem(1).text() == "Shield nhận lúc"
    i18n.set_lang("en")
    widget.retranslate()
    assert _cells(widget, 2) == ["● Referenced by incident INC-1"]


def test_clearing_returns_to_the_idle_state(tab):
    widget, client = tab
    _open_incident(widget, client, [_ev("a", 10_100.0, 1)])
    widget.timeline.clear_btn.click()
    assert widget.timeline.table.rowCount() == 0
    assert "No timeline yet" in widget.timeline.status_label.text()


# --- entry from the Incidents tab ---


def test_incidents_tab_opens_the_timeline_with_stored_incident_times(app, tmp_path):
    from shield.agent.store import Store
    from shield.ui import i18n
    from shield.ui.__main__ import IncidentsTab

    i18n.set_lang("en")
    store = Store(tmp_path / "incidents.db", allow_migration=True)
    incident = store.open_or_update_incident(correlation_id="C", subject="198.51.100.7",
                                             title="t", severity="warning")
    record = store.incident(incident["incident_id"])
    widget = IncidentsTab(store, FakeClient())
    calls = []
    widget.open_incident_timeline = lambda *args: calls.append(args)   # top-level window()
    widget._render_incidents([record])
    widget.incident_table.selectRow(0)
    widget.incident_timeline_btn.click()
    assert calls == [(incident["incident_id"], record["first_seen"], record["last_seen"])]


def test_main_window_routes_incident_timelines_to_the_existing_evidence_tab(tab):
    from shield.ui.__main__ import MainWindow

    widget, client = tab
    shown = []

    class Window:
        evidence_tab = widget

        def _show_evidence_tab(self):
            shown.append(True)

    MainWindow.open_incident_timeline(Window(), "INC-1", 10_000.0, 10_600.0)
    assert shown == [True]
    assert _searches(client)[-1]["incident_id"] == "INC-1"
