"""Sprint 2 — Dynamic Event Catalog through the real EvidenceTab (offscreen).

Skipped where PySide6 is not installed. A fake IPC client; no agent, socket or
database is involved.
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
    from shield.ui import i18n
    from shield.ui.__main__ import EvidenceTab

    previous = i18n.get_lang() if hasattr(i18n, "get_lang") else i18n._lang
    i18n.set_lang("en")
    client = FakeClient()
    try:
        yield EvidenceTab(client), client
    finally:
        i18n.set_lang(previous)


def _select(widget, category, kind, source=""):
    widget.category_combo.setCurrentIndex(widget.category_combo.findData(category))
    for index, entry in enumerate(widget._kind_entries):
        if entry.kind == kind and entry.source == source:
            widget.kind_combo.setCurrentIndex(index)
            return entry
    raise AssertionError(f"{source}/{kind} not listed")


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _page(request, count, ts, kind="ssh_login", source="journal"):
    return {"request_id": request["request_id"], "next_cursor": f"{ts}:1",
            "events": [{"ts": ts, "kind": kind, "source": source, "event_id": f"{ts}-{i}",
                        "data": {}} for i in range(count)]}


def _table_text(table):
    return "\n".join(table.item(r, c).text() for r in range(table.rowCount())
                     for c in range(table.columnCount()) if table.item(r, c))


def test_categories_and_known_kinds_are_listed(tab):
    from shield.ui.event_catalog import CATEGORIES

    widget, client = tab
    assert [widget.category_combo.itemData(i) for i in range(widget.category_combo.count())] \
        == list(CATEGORIES)
    _select(widget, "authentication", "ssh_login")
    text = widget.kind_combo.currentText()
    assert "SSH login succeeded" in text and "ssh_login" in text and "any source" in text
    assert client.sent == []                       # browsing the catalog sends nothing


def test_show_events_runs_the_existing_exact_search(tab):
    widget, client = tab
    _select(widget, "devices", "usb_added")
    widget.catalog_btn.click()
    request = client.sent[-1]
    assert request["cmd"] == "expert_search_events"
    assert request["kind"] == "usb_added" and request["source"] == ""
    assert request["request_id"].startswith("evsearch-")
    assert widget._f_kind.text() == "usb_added"            # visible in the filter boxes
    assert not widget.live_btn.isChecked()


def test_observed_sources_are_separate_entries_and_search_by_source(tab):
    widget, client = tab
    widget.on_event({"ts": 1, "kind": "process_exec", "source": "auditd", "event_id": "a", "data": {}})
    widget.on_event({"ts": 2, "kind": "process_exec", "source": "kernel", "event_id": "b", "data": {}})
    _select(widget, "processes", "process_exec", "kernel")
    widget.catalog_btn.click()
    request = client.sent[-1]
    assert (request["kind"], request["source"]) == ("process_exec", "kernel")


def test_a_new_unknown_kind_becomes_discoverable_and_searchable(tab):
    widget, client = tab
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    assert not any(e.kind == "brand_new_kind" for e in widget._kind_entries)
    widget.on_event({"ts": 1, "kind": "brand_new_kind", "source": "probe.file",
                     "event_id": "new-1", "data": {}})
    assert any(e.kind == "brand_new_kind" for e in widget._kind_entries)   # live refresh
    _select(widget, "other", "brand_new_kind", "probe.file")
    assert "Unclassified type" in widget.kind_combo.currentText()
    widget.catalog_btn.click()
    assert client.sent[-1]["kind"] == "brand_new_kind"


def test_search_results_feed_the_catalog_and_keep_original_ids(tab):
    widget, client = tab
    _select(widget, "authentication", "ssh_login")
    widget.catalog_btn.click()
    request = client.sent[-1]
    widget.on_search_result({"request_id": request["request_id"], "next_cursor": "",
                             "events": [{"ts": 5, "kind": "ssh_login", "source": "probe.journal",
                                         "event_id": "orig-id-1", "data": {}}]})
    assert widget._rows[0]["event_id"] == "orig-id-1"
    assert ("probe.journal", "ssh_login") in widget.catalog.observed_pairs()
    widget.table.setCurrentCell(0, 0)
    detail = client.sent[-1]
    assert detail == {"cmd": "expert_get_event", "event_id": "orig-id-1",
                      "request_id": detail["request_id"]}


def test_repeated_catalog_searches_and_pages_keep_sprint1_correlation(tab):
    widget, client = tab
    _select(widget, "authentication", "ssh_login")
    widget.catalog_btn.click()
    first = client.sent[-1]
    widget.on_search_result(_page(first, 100, 900))
    widget.search(more=True)
    page_two = client.sent[-1]
    assert page_two["kind"] == "ssh_login" and page_two["cursor"]
    assert (page_two["start_time"], page_two["end_time"]) == (first["start_time"], first["end_time"])
    _select(widget, "authentication", "sudo_failed")             # supersede mid-pagination
    widget.catalog_btn.click()
    current = client.sent[-1]
    widget.on_search_result(_page(page_two, 100, 800))          # stale page: dropped
    assert widget.table.rowCount() == 0
    widget.on_search_result(_page(current, 3, 700, kind="sudo_failed"))
    assert widget.table.rowCount() == 3
    assert all(row["kind"] == "sudo_failed" for row in widget._rows)


def test_the_500_row_display_budget_holds_for_catalog_searches(tab):
    widget, client = tab
    _select(widget, "network", "tcp_syn")
    widget.catalog_btn.click()
    request = client.sent[-1]
    for page in range(6):
        widget.on_search_result(_page(request, 100, 1000 - page, kind="tcp_syn"))
        if widget.more_btn.isEnabled():
            widget.search(more=True)
            request = client.sent[-1]
    assert widget.table.rowCount() == len(widget._rows) == 500
    assert not widget.more_btn.isEnabled() and "500/500" in widget.status_label.text()


def test_untrusted_values_are_rendered_literally(tab):
    from PySide6.QtCore import Qt

    widget, client = tab
    markup = "<b>bold</b><a href='x'>l</a>"
    widget.on_event({"ts": 1, "kind": markup, "source": "s\nx", "event_id": "m", "data": {}})
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    texts = [widget.kind_combo.itemText(i) for i in range(widget.kind_combo.count())]
    assert any(markup in text and "s?x" in text for text in texts)        # literal, one line
    assert widget.catalog_label.textFormat() == Qt.TextFormat.PlainText
    widget.open_event("m")
    widget.on_event_detail({"request_id": client.sent[-1]["request_id"],
                            "event": {"event_id": "m", "kind": markup, "source": "s",
                                      "data": {"note": "<i>x</i> & y"}, "raw_retained": False}})
    detail = _table_text(widget.detail)
    assert markup in detail and "<i>x</i> & y" in detail and "Unclassified type" in detail


def test_language_switching_retranslates_and_keeps_the_selection(tab):
    from shield.ui import i18n

    widget, client = tab
    _select(widget, "devices", "usb_removed")
    assert widget.category_combo.currentText() == "Devices and USB"
    i18n.set_lang("vi")
    widget.retranslate()
    assert widget.category_combo.currentText() == "Thiết bị và USB"
    assert "Rút thiết bị USB" in widget.kind_combo.currentText()
    assert "usb_removed" in widget.kind_combo.currentText()
    assert widget._kind_entries[widget.kind_combo.currentIndex()].kind == "usb_removed"
    assert widget.catalog_btn.text() == "Xem event"
    assert client.sent == []                                   # retranslation sends nothing
    i18n.set_lang("en")
    widget.retranslate()
    assert widget.category_combo.currentText() == "Devices and USB"


def test_invalid_numeric_input_still_blocks_a_catalog_search(tab):
    widget, client = tab
    widget._f_pid.setText("9" * 5000)
    _select(widget, "authentication", "ssh_login")
    widget.catalog_btn.click()
    assert _searches(client) == []
    assert "pid" in widget.notice_label.text()


def test_cross_screen_event_navigation_still_works(tab):
    widget, client = tab
    widget.open_event("from-incident")
    request = client.sent[-1]
    assert request["cmd"] == "expert_get_event" and request["event_id"] == "from-incident"
    widget.on_event_detail({"request_id": request["request_id"],
                            "event": {"event_id": "from-incident", "kind": "ssh_login",
                                      "source": "journal", "data": {}, "raw_retained": False}})
    detail = _table_text(widget.detail)
    assert "from-incident" in detail and "SSH login succeeded" in detail \
        and "Authentication" in detail
