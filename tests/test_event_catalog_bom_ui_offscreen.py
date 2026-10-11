"""Sprint 2 remediation round 4 — S2-R1c: identifiers Qt alters on display.

QLineEdit silently drops a leading U+FEFF: `"\\ufeffkind"` shows as `kind`,
`"\\ufeff"` as an empty box. The catalog must still search the RAW value,
show the user what is really in use, and let them release it explicitly.
Real EvidenceTab, real buttons, QTest key events; a fake IPC client only.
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


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _sent_by(client, action):
    before = len(_searches(client))
    action()
    sent = _searches(client)
    assert len(sent) <= before + 1
    return sent[-1] if len(sent) == before + 1 else None


def _show(widget, client, kind, source):
    widget.on_event({"ts": 1, "kind": kind, "source": source or "observed", "event_id": "e",
                     "data": {}})
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    for index, entry in enumerate(widget._kind_entries):
        if entry.kind == kind and entry.source == source:
            widget.kind_combo.setCurrentIndex(index)
            break
    else:
        raise AssertionError(f"{source!r}/{kind!r} not listed")
    request = _sent_by(client, widget.catalog_btn.click)
    assert request is not None, "Show events sent nothing"
    return request


def _search(widget, client):
    return _sent_by(client, widget.search_btn.click)


def _pair(request):
    return request["kind"], request["source"]


def _type(box, text):
    from PySide6.QtTest import QTest

    box.end(False)
    QTest.keyClicks(box, text)


def _clear(box):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    box.selectAll()
    QTest.keyClick(box, Qt.Key.Key_Backspace)


def _page(request, count, ts, kind, source):
    return {"request_id": request["request_id"], "next_cursor": f"{ts}:1",
            "events": [{"ts": ts, "kind": kind, "source": source, "event_id": f"{ts}-{i}",
                        "data": {}} for i in range(count)]}


# --- Qt really does alter these values (the premise of S2-R1c) ---


def test_qlineedit_drops_a_leading_bom(app):
    from PySide6.QtWidgets import QLineEdit

    box = QLineEdit()
    for value, shown in ((BOM + "kind", "kind"), (BOM, ""), (BOM + " ", " ")):
        box.setText(value)
        assert box.text() == shown


# --- Show events and ordinary Search send the raw value ---


@pytest.mark.parametrize("kind, source", [
    (BOM + "kind", "s"),
    ("k", BOM + "source"),
    (BOM, "s"),
    ("k", BOM),
    (BOM, BOM),                              # BOM in both fields
    (BOM + "k", BOM + "s"),
    (BOM + " ", "s"),                        # shows as a single space
    ("   ", "   "),                          # whitespace-only (S2-R1a)
    (BOM + "k", ""),                         # Any source
])
def test_show_events_and_ordinary_search_send_the_raw_identifiers(tab, kind, source):
    widget, client = tab
    first = _show(widget, client, kind, source)
    assert _pair(first) == (kind, source)
    assert _pair(_search(widget, client)) == (kind, source)
    assert _pair(_search(widget, client)) == (kind, source)


# --- one field edited, the other (Qt-altered) field stays exact ---


@pytest.mark.parametrize("kind, source, edited", [
    ("k", BOM + "src", "kind"),
    ("k", BOM, "kind"),
    (BOM + "kind", "s", "source"),
    (BOM, "s", "source"),
    (BOM, BOM, "kind"),
    (BOM, BOM, "source"),
])
@pytest.mark.parametrize("action", ["type", "clear", "paste", "undo", "restore"])
def test_editing_one_field_keeps_the_other_raw_value(tab, kind, source, edited, action):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication

    widget, client = tab
    _show(widget, client, kind, source)
    box = getattr(widget, f"_f_{edited}")
    if action == "clear":
        _type(box, "x")                       # make sure clearing really changes text
        _clear(box)
    elif action == "paste":
        QApplication.clipboard().setText("p")
        box.end(False)
        box.paste()
    elif action == "undo":
        _type(box, "x")
        box.undo()
    elif action == "restore":
        _type(box, "z")
        box.end(False)
        QTest.keyClick(box, Qt.Key.Key_Backspace)
    else:
        _type(box, "x")
    manual = box.text().strip()                # the edited field follows manual trimming
    expected = (manual, source) if edited == "kind" else (kind, manual)
    assert _pair(_search(widget, client)) == expected


def test_restoring_the_shown_text_does_not_rebind(tab):
    widget, client = tab
    _show(widget, client, BOM + "kind", "s")
    _type(widget._f_kind, "x")
    widget._f_kind.setText("kind")                         # what Qt showed before
    assert _pair(_search(widget, client)) == ("kind", "s")


# --- an empty-looking box: clearing changes nothing, release is explicit ---


def test_clearing_an_already_empty_looking_box_keeps_the_binding_visible(tab):
    widget, client = tab
    _show(widget, client, BOM, "s")
    assert widget._f_kind.text() == ""
    _clear(widget._f_kind)                                 # no text change in Qt
    assert _pair(_search(widget, client)) == (BOM, "s")    # still exact, never a wildcard
    label = widget.catalog_label.text()
    assert "Exact Kind in use" in label and '\\ufeff' in label   # and the UI says so
    assert widget.catalog_release_btn.isVisibleTo(widget)


def test_stop_exact_match_releases_both_fields_explicitly(tab):
    widget, client = tab
    _show(widget, client, BOM, " s ")
    widget.catalog_release_btn.click()
    request = _search(widget, client)
    assert _pair(request) == ("", "s")                          # manual, as the boxes show
    assert "exact catalog values" not in widget.catalog_label.text()
    assert not widget.catalog_release_btn.isVisibleTo(widget)


def test_release_sends_no_request(tab):
    widget, client = tab
    _show(widget, client, BOM + "k", "s")
    assert _sent_by(client, widget.catalog_release_btn.click) is None


# --- visible representation ---


def test_the_notice_shows_the_hidden_value_escaped_in_both_languages(tab):
    from PySide6.QtCore import Qt

    from shield.ui import i18n

    widget, client = tab
    _show(widget, client, BOM + "kind", "<b>" + BOM + "</b>")
    label = widget.catalog_label.text()
    assert "Exact Kind in use" in label and "\\ufeffkind" in label
    assert "Exact Source in use" in label and "<b>\\ufeff</b>" in label     # literal
    assert widget.catalog_label.textFormat() == Qt.TextFormat.PlainText
    assert BOM not in label                                     # never an invisible char
    i18n.set_lang("vi")
    widget.retranslate()
    label = widget.catalog_label.text()
    assert "Giá trị Loại thật đang dùng" in label and "\\ufeffkind" in label
    assert widget.catalog_release_btn.text() == "Bỏ khớp chính xác"
    i18n.set_lang("en")
    widget.retranslate()
    assert widget.catalog_release_btn.text() == "Stop exact match"


def test_editing_a_field_removes_only_its_escaped_line(tab):
    widget, client = tab
    _show(widget, client, BOM + "k", BOM + "s")
    _type(widget._f_kind, "x")
    label = widget.catalog_label.text()
    assert "Exact Kind in use" not in label and "Exact Source in use" in label


def test_plain_values_get_no_escaped_line(tab):
    widget, client = tab
    _show(widget, client, "plain_kind", "kernel")
    assert "in use (hidden characters" not in widget.catalog_label.text()


# --- the Sprint 1 search machinery is unchanged ---


def test_invalid_numeric_input_then_corrected_retry_keeps_raw_values(tab):
    widget, client = tab
    _show(widget, client, BOM, BOM + "s")
    _type(widget._f_pid, "9" * 30)
    assert _search(widget, client) is None
    assert "pid" in widget.notice_label.text()
    _clear(widget._f_pid)
    _type(widget._f_pid, "7")
    request = _search(widget, client)
    assert _pair(request) == (BOM, BOM + "s") and request["filters"] == {"pid": 7}


def test_frozen_pages_keep_the_raw_values(tab):
    widget, client = tab
    _show(widget, client, BOM + "k", BOM)
    request = _search(widget, client)
    _type(widget._f_kind, "edited")                          # new searches only
    for page in range(3):
        widget.on_search_result(_page(request, request["limit"], 900 - page, BOM + "k", BOM))
        request = _sent_by(client, widget.more_btn.click)
        assert request["cursor"] and _pair(request) == (BOM + "k", BOM)
    assert _pair(_search(widget, client)) == ("kedited", BOM)


def test_superseding_search_rejects_stale_results_and_errors(tab):
    widget, client = tab
    first = _show(widget, client, BOM + "a", "s")
    second = _show(widget, client, BOM, "s")
    assert _pair(second) == (BOM, "s")
    widget.on_command_error({"cmd": "expert_search_events", "request_id": first["request_id"],
                             "error": "stale-error-text", "code": "query_failed"})
    widget.on_search_result(_page(first, 4, 900, BOM + "a", "s"))
    assert widget.table.rowCount() == 0
    assert "stale-error-text" not in widget.status_label.text()
    widget.on_search_result(_page(second, 2, 800, BOM, "s"))
    assert widget.table.rowCount() == 2


# --- the escape helper itself (display only) ---


@pytest.mark.parametrize("value, shown", [
    (BOM + "kind", "\\ufeffkind"),
    (BOM, "\\ufeff"),
    ("\\ufeff", "\\\\ufeff"),                 # a typed backslash-u is not a BOM
    ("   ", '"   "'),
    ("", '""'),
    (" a ", '" a "'),
    ("a b", "a\\u00a0b"),
    ("a\nb", "a\\u000ab"),
    ("plain_kind", "plain_kind"),
])
def test_escape_identifier(value, shown):
    from shield.ui.event_catalog import escape_identifier

    assert escape_identifier(value) == shown


def test_escape_identifier_is_bounded():
    from shield.ui.event_catalog import MAX_ESCAPED_CHARS, escape_identifier

    text = escape_identifier(BOM * 128)
    assert len(text) == MAX_ESCAPED_CHARS and text.endswith("…")
