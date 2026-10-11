"""Sprint 2 remediation round 2 — S2-R1a exact-filter binding (real EvidenceTab).

After *Show events*, ordinary Search on UNCHANGED kind/source boxes must send
the same exact catalog values; an edit returns only that field to
documented manual trimming, and retyping the old text does not re-bind.
User edits go through real key events (QTest), not setText.

Offscreen; a fake IPC client. No agent, socket or database is involved.
"""

from __future__ import annotations

import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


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


def _event(kind, source, event_id="e"):
    return {"ts": 1, "kind": kind, "source": source, "event_id": event_id, "data": {}}


def _select(widget, category, kind, source=""):
    widget.category_combo.setCurrentIndex(widget.category_combo.findData(category))
    for index, entry in enumerate(widget._kind_entries):
        if entry.kind == kind and entry.source == source:
            widget.kind_combo.setCurrentIndex(index)
            return entry
    raise AssertionError(f"{source!r}/{kind!r} not listed")


def _searches(client):
    return [m for m in client.sent if m.get("cmd") == "expert_search_events"]


def _sent_by(client, action):
    """Run `action`; return the single search request it sent, or None."""
    before = len(_searches(client))
    action()
    sent = _searches(client)
    assert len(sent) <= before + 1
    return sent[-1] if len(sent) == before + 1 else None


def _show(widget, client, category, kind, source=""):
    _select(widget, category, kind, source)
    request = _sent_by(client, widget.catalog_btn.click)
    assert request is not None, "Show events sent nothing"
    return request


def _search(widget, client):
    """Ordinary Search, through the real button."""
    return _sent_by(client, widget.search_btn.click)


def _type(box, text):
    from PySide6.QtTest import QTest

    box.end(False)
    QTest.keyClicks(box, text)


def _backspace(box, times=1):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    box.end(False)
    for _ in range(times):
        QTest.keyClick(box, Qt.Key.Key_Backspace)


def _clear(box):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    box.selectAll()
    QTest.keyClick(box, Qt.Key.Key_Backspace)
    assert box.text() == ""


def _pair(request):
    return request["kind"], request["source"]


def _page(request, count, ts, kind, source):
    return {"request_id": request["request_id"], "next_cursor": f"{ts}:1",
            "events": [{"ts": ts, "kind": kind, "source": source, "event_id": f"{ts}-{i}",
                        "data": {}} for i in range(count)]}


# --- A: unchanged catalog filters -> ordinary Search is exact ---


@pytest.mark.parametrize("category, kind, source", [
    ("other", " spaced_kind ", "s"),          # edge spaces in kind
    ("other", "unknown", " source "),         # edge spaces in source
    ("other", "   ", "s"),                    # whitespace-only kind
    ("other", "unknown", "   "),              # whitespace-only source
    ("other", "   ", "   "),                  # both whitespace-only
    ("other", "\tkind", "source\n"),          # other whitespace characters
    ("other", "   ", ""),                     # whitespace-only kind, any source
    ("authentication", "ssh_login", ""),      # known kind, any source
    ("processes", "process_exec", "kernel"),  # ordinary known pair
])
def test_ordinary_search_after_show_events_resends_the_exact_values(tab, category, kind, source):
    widget, client = tab
    widget.on_event(_event(kind, source or "observed"))
    first = _show(widget, client, category, kind, source)
    second = _search(widget, client)
    assert _pair(first) == (kind, source)
    assert _pair(second) == (kind, source)                   # same constraint, nothing removed
    assert second["request_id"] != first["request_id"]
    assert _pair(_search(widget, client)) == (kind, source)  # and again


def test_trim_collision_identifiers_keep_their_own_exact_value(tab):
    widget, client = tab
    widget.on_event(_event("dup", "s"))
    widget.on_event(_event(" dup ", "s"))
    _show(widget, client, "other", " dup ", "s")
    assert _pair(_search(widget, client)) == (" dup ", "s")
    _show(widget, client, "other", "dup", "s")
    assert _pair(_search(widget, client)) == ("dup", "s")
    _show(widget, client, "other", " dup ", "s")
    assert _pair(_search(widget, client)) == (" dup ", "s")


def test_any_source_stays_the_wildcard_after_ordinary_search(tab):
    widget, client = tab
    widget.on_event(_event("k_any", "   "))
    widget._f_source.setText("stale")
    _show(widget, client, "other", "k_any", "")
    assert _pair(_search(widget, client)) == ("k_any", "")
    _show(widget, client, "other", "k_any", "   ")
    assert _pair(_search(widget, client)) == ("k_any", "   ")


# --- B: a manual edit of either box invalidates the binding ---


def _bound(widget, client, kind=" spaced_kind ", source=" src "):
    widget.on_event(_event(kind, source))
    _show(widget, client, "other", kind, source)


def test_typing_in_kind_returns_to_manual_trimming(tab):
    widget, client = tab
    _bound(widget, client)
    _type(widget._f_kind, "x")
    assert widget._f_kind.text() == " spaced_kind x"
    assert _pair(_search(widget, client)) == ("spaced_kind x", " src ")


def test_typing_in_source_returns_to_manual_trimming(tab):
    widget, client = tab
    _bound(widget, client)
    _type(widget._f_source, "y")
    assert _pair(_search(widget, client)) == (" spaced_kind ", "src y")


@pytest.mark.parametrize("box", ["_f_kind", "_f_source"])
def test_clearing_either_box_returns_to_manual_semantics(tab, box):
    widget, client = tab
    _bound(widget, client)
    _clear(getattr(widget, box))
    expected = {"_f_kind": ("", " src "), "_f_source": (" spaced_kind ", "")}[box]
    assert _pair(_search(widget, client)) == expected


@pytest.mark.parametrize("kind, source, expected", [
    (" spaced_kind ", " src ", ("spaced_kind", " src ")),
    ("   ", "s", ("", "s")),
])
def test_edit_then_restore_does_not_reinstate_the_binding(tab, kind, source, expected):
    widget, client = tab
    _bound(widget, client, kind, source)
    _type(widget._f_kind, "z")
    _backspace(widget._f_kind)
    assert widget._f_kind.text() == kind                       # same text as before...
    assert _pair(_search(widget, client)) == expected          # ...but manual semantics now


def test_selecting_another_entry_without_show_events_keeps_the_visible_binding(tab):
    widget, client = tab
    widget.on_event(_event(" first ", "s"))
    widget.on_event(_event("   ", "s"))
    _show(widget, client, "other", " first ", "s")
    _select(widget, "other", "   ", "s")                         # highlighted, not shown
    assert widget._f_kind.text() == " first "
    assert _pair(_search(widget, client)) == (" first ", "s")    # what the boxes show
    widget.catalog_btn.click()                                    # new Show events: new binding
    assert _pair(_searches(client)[-1]) == ("   ", "s")
    assert _pair(_search(widget, client)) == ("   ", "s")


def test_binding_is_rechecked_when_the_request_is_built(tab):
    """Even a change that emits no signal cannot keep an obsolete binding."""
    widget, client = tab
    _bound(widget, client)
    widget._f_kind.blockSignals(True)
    widget._f_kind.setText("  other_kind  ")
    widget._f_kind.blockSignals(False)
    assert _pair(_search(widget, client)) == ("other_kind", " src ")
    widget._f_kind.blockSignals(True)
    widget._f_kind.setText(" spaced_kind ")                      # put back silently
    widget._f_kind.blockSignals(False)
    assert _pair(_search(widget, client)) == ("spaced_kind", " src ")   # still not re-bound


def test_programmatic_box_change_invalidates(tab):
    widget, client = tab
    _bound(widget, client)
    widget._f_source.setText("  journal ")
    assert _pair(_search(widget, client)) == (" spaced_kind ", "journal")


# --- C: unrelated filters ---


def test_unrelated_filter_edits_keep_the_binding_and_apply(tab):
    widget, client = tab
    _bound(widget, client, " k ", "   ")
    _type(widget._f_pid, "42")
    _type(widget._f_ip, "192.0.2.7")
    widget.window_combo.setCurrentIndex(2)
    request = _search(widget, client)
    assert _pair(request) == (" k ", "   ")
    assert request["filters"] == {"pid": 42, "ip": "192.0.2.7"}


def test_invalid_numeric_input_refuses_then_the_exact_retry_succeeds(tab):
    widget, client = tab
    _bound(widget, client, "   ", "s")
    _type(widget._f_pid, "9" * 30)
    assert _search(widget, client) is None                     # nothing sent, not unfiltered
    assert "pid" in widget.notice_label.text()
    _clear(widget._f_pid)
    _type(widget._f_pid, "7")
    request = _search(widget, client)
    assert _pair(request) == ("   ", "s") and request["filters"] == {"pid": 7}


# --- D: pagination and asynchronous responses ---


def test_pages_of_an_ordinary_search_keep_the_exact_frozen_values(tab):
    widget, client = tab
    _bound(widget, client, "   ", " s ")
    request = _search(widget, client)
    _type(widget._f_kind, "edited")                            # invalidates for NEW searches only
    for page in range(3):
        widget.on_search_result(_page(request, 100, 900 - page, "   ", " s "))
        request = _sent_by(client, widget.more_btn.click)
        assert request["cursor"] and _pair(request) == ("   ", " s ")
    assert _pair(_search(widget, client)) == ("edited", " s ")


def test_superseded_request_results_and_errors_are_rejected(tab):
    widget, client = tab
    _bound(widget, client, " k ", "s")
    first = _searches(client)[-1]                              # the Show events request
    second = _search(widget, client)
    assert second["request_id"] != first["request_id"] and _pair(second) == (" k ", "s")
    widget.on_command_error({"cmd": "expert_search_events", "request_id": first["request_id"],
                             "error": "stale-error-text", "code": "query_failed"})
    widget.on_search_result(_page(first, 4, 900, " k ", "s"))     # stale: dropped
    assert widget.table.rowCount() == 0
    assert "stale-error-text" not in widget.status_label.text()
    widget.on_search_result(_page(second, 2, 800, " k ", "s"))
    assert widget.table.rowCount() == 2


# --- E: other UI transitions ---


def test_language_switch_and_selector_refresh_keep_the_binding(tab):
    from shield.ui import i18n

    widget, client = tab
    _bound(widget, client)
    i18n.set_lang("vi")
    widget.retranslate()
    widget.on_event(_event("another_new_kind", "s2"))          # selector refresh in "other"
    i18n.set_lang("en")
    widget.retranslate()
    assert widget._f_kind.text() == " spaced_kind "
    assert _pair(_search(widget, client)) == (" spaced_kind ", " src ")


def test_live_history_transitions_and_later_manual_search(tab):
    widget, client = tab
    _bound(widget, client)
    widget.live_btn.setChecked(True)                           # back to live
    widget.live_btn.setChecked(False)
    assert _pair(_search(widget, client)) == (" spaced_kind ", " src ")   # boxes unchanged
    widget.live_btn.setChecked(True)
    _clear(widget._f_kind)                                     # a later, unrelated search
    _type(widget._f_kind, "ssh_login")
    assert _pair(_search(widget, client)) == ("ssh_login", " src ")


def test_manual_search_without_any_binding_still_trims(tab):
    widget, client = tab
    _type(widget._f_kind, "  ssh_login  ")
    _type(widget._f_source, " journal ")
    assert _pair(_search(widget, client)) == ("ssh_login", "journal")


def test_cross_screen_navigation_and_catalog_flow_still_work(tab):
    widget, client = tab
    _bound(widget, client)
    widget.open_event("from-incident")
    detail = client.sent[-1]
    assert detail["cmd"] == "expert_get_event" and detail["event_id"] == "from-incident"
    assert _pair(_search(widget, client)) == (" spaced_kind ", " src ")


def test_the_ui_says_when_exact_catalog_values_are_in_use(tab):
    from shield.ui import i18n

    widget, client = tab
    assert "exact catalog values" not in widget.catalog_label.text()
    _bound(widget, client)
    assert "exact catalog values" in widget.catalog_label.text()
    i18n.set_lang("vi")
    widget.retranslate()
    assert "Giá trị danh mục chính xác" in widget.catalog_label.text()
    i18n.set_lang("en")
    widget.retranslate()
    _type(widget._f_kind, "x")
    assert "exact catalog values" in widget.catalog_label.text()


@pytest.mark.parametrize("kind, source, edited, expected", [
    ("   ", "s", "source", ("   ", "sx")),
    ("k", "   ", "kind", ("kx", "   ")),
    (" spaced_kind ", " source ", "kind", ("spaced_kind x", " source ")),
    (" spaced_kind ", " source ", "source", (" spaced_kind ", "source x")),
])
@pytest.mark.parametrize("action", ["type", "clear", "paste", "undo"])
def test_edit_preserves_the_other_exact_constraint(tab, kind, source, edited, expected, action):
    from PySide6.QtWidgets import QApplication

    widget, client = tab
    _bound(widget, client, kind, source)
    box = getattr(widget, f"_f_{edited}")
    if action == "clear":
        _clear(box)
    elif action == "paste":
        QApplication.clipboard().setText("x")
        box.end(False)
        box.paste()
    else:
        _type(box, "x")
        if action == "undo":
            box.undo()
    expected = list(expected)
    expected[0 if edited == "kind" else 1] = box.text().strip()
    assert _pair(_search(widget, client)) == tuple(expected)


def test_editing_both_fields_then_reapplying_binds_both(tab):
    widget, client = tab
    _bound(widget, client, " k ", " s ")
    _type(widget._f_kind, "x")
    _type(widget._f_source, "y")
    assert _pair(_search(widget, client)) == ("k x", "s y")
    widget.on_event(_event(" next ", " other "))
    _show(widget, client, "other", " next ", " other ")
    assert _pair(_search(widget, client)) == (" next ", " other ")
