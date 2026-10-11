"""Sprint 2 remediation round 1 — S2-R1 and S2-R2 through the real EvidenceTab.

S2-R1: a catalog entry is searched with its EXACT original `kind`/`source`;
the filter boxes' trimming must never change it or drop the constraint.
S2-R2: when the catalog is full, the omitted-observation warning updates at
once, counts observations (not distinct pairs) and does not rebuild the
selector or start a search.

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
def make_tab(app, monkeypatch):
    """Build a real EvidenceTab; `capacity` replaces only the catalog's limit."""
    from shield.ui import __main__ as main_module
    from shield.ui import i18n
    from shield.ui.event_catalog import EventCatalog

    previous = i18n.get_lang() if hasattr(i18n, "get_lang") else i18n._lang
    i18n.set_lang("en")

    def build(capacity=None):
        if capacity is not None:
            monkeypatch.setattr(main_module, "EventCatalog",
                                lambda: EventCatalog(max_observed=capacity))
        client = FakeClient()
        return main_module.EvidenceTab(client), client

    try:
        yield build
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


def _show(widget, client, category, kind, source=""):
    """Select an entry, press Show events, return the request it sent."""
    _select(widget, category, kind, source)
    before = len(_searches(client))
    widget.catalog_btn.click()
    sent = _searches(client)
    assert len(sent) == before + 1, "Show events did not submit exactly one search"
    return sent[-1]


def _page(request, count, ts, kind, source):
    return {"request_id": request["request_id"], "next_cursor": f"{ts}:1",
            "events": [{"ts": ts, "kind": kind, "source": source, "event_id": f"{ts}-{i}",
                        "data": {}} for i in range(count)]}


# --- S2-R1: exact identifiers ---


@pytest.mark.parametrize("kind, source", [
    (" spaced_kind ", "source"),          # leading/trailing whitespace in kind
    ("unknown", " source "),              # leading/trailing whitespace in source
    ("   ", "source"),                    # whitespace-only kind
    ("unknown", "   "),                   # whitespace-only source
    ("\tkind", "source\n"),               # other edge whitespace
])
def test_show_events_sends_the_exact_original_identifiers(make_tab, kind, source):
    widget, client = make_tab()
    widget.on_event(_event(kind, source))
    request = _show(widget, client, "other", kind, source)
    assert request["kind"] == kind                # not trimmed, never emptied
    assert request["source"] == source
    assert request["kind"] != ""                  # the kind constraint is never removed


def test_whitespace_only_kind_with_any_source_keeps_its_constraint(make_tab):
    widget, client = make_tab()
    widget.on_event(_event("   ", "source"))
    request = _show(widget, client, "other", "   ", "")
    assert (request["kind"], request["source"]) == ("   ", "")


def test_identifiers_that_trim_to_the_same_text_stay_distinct(make_tab):
    widget, client = make_tab()
    widget.on_event(_event("dup_kind", "s"))
    widget.on_event(_event(" dup_kind ", "s"))
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    labels = [widget.kind_combo.itemText(i) for i in range(widget.kind_combo.count())]
    assert len(labels) == len(set(labels))                     # visibly different entries
    assert any('" dup_kind "' in text for text in labels)
    first = _show(widget, client, "other", "dup_kind", "s")
    second = _show(widget, client, "other", " dup_kind ", "s")
    assert (first["kind"], second["kind"]) == ("dup_kind", " dup_kind ")


def test_unknown_kind_with_unusual_source_is_exact(make_tab):
    widget, client = make_tab()
    source = " probe\tfile <b>x</b> "
    widget.on_event(_event("brand_new_kind", source))
    request = _show(widget, client, "other", "brand_new_kind", source)
    assert (request["kind"], request["source"]) == ("brand_new_kind", source)


def test_normal_known_kind_and_source_searches_are_unchanged(make_tab):
    widget, client = make_tab()
    widget.on_event(_event("process_exec", "kernel"))
    assert _show(widget, client, "processes", "process_exec", "kernel")["source"] == "kernel"
    request = _show(widget, client, "authentication", "ssh_login")
    assert (request["kind"], request["source"]) == ("ssh_login", "")


def test_any_source_is_distinct_from_a_whitespace_source(make_tab):
    widget, client = make_tab()
    widget.on_event(_event("k_any", "   "))
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    texts = {entry.source: widget.kind_combo.itemText(i)
             for i, entry in enumerate(widget._kind_entries) if entry.kind == "k_any"}
    assert set(texts) == {"", "   "}
    assert "any source" in texts[""] and "any source" not in texts["   "]
    assert '"   "' in texts["   "]
    widget._f_source.setText("stale_source")
    any_request = _show(widget, client, "other", "k_any", "")
    assert any_request["source"] == "" and widget._f_source.text() == ""
    literal = _show(widget, client, "other", "k_any", "   ")
    assert literal["source"] == "   "


def test_manual_search_still_trims_the_boxes(make_tab):
    widget, client = make_tab()
    widget._f_kind.setText("  ssh_login  ")
    widget._f_source.setText(" journal ")
    widget.search()
    request = _searches(client)[-1]
    assert (request["kind"], request["source"]) == ("ssh_login", "journal")


def test_invalid_catalog_selection_then_a_valid_search(make_tab):
    widget, client = make_tab()
    # No entry: an empty category cannot submit anything.
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    assert widget._kind_entries == [] and not widget.catalog_btn.isEnabled()
    widget.search_catalog_entry()
    assert _searches(client) == []
    # Blocked by invalid numeric input: no request, visible notice.
    widget.on_event(_event(" odd ", "s"))
    widget._f_pid.setText("9" * 5000)
    _select(widget, "other", " odd ", "s")
    widget.catalog_btn.click()
    assert _searches(client) == [] and "pid" in widget.notice_label.text()
    # Corrected input: the same entry now submits its exact identifiers.
    widget._f_pid.setText("42")
    request = _show(widget, client, "other", " odd ", "s")
    assert (request["kind"], request["source"], request["filters"]) == (" odd ", "s", {"pid": 42})


def test_pagination_keeps_the_exact_selected_filters(make_tab):
    widget, client = make_tab()
    kind, source = " spaced_kind ", "   "
    widget.on_event(_event(kind, source))
    request = _show(widget, client, "other", kind, source)
    widget._f_kind.setText("edited")                       # boxes edited mid-pagination
    widget._f_source.setText("edited")
    for page in range(3):
        widget.on_search_result(_page(request, 100, 900 - page, kind, source))
        widget.search(more=True)
        request = _searches(client)[-1]
        assert request["cursor"]
        assert (request["kind"], request["source"]) == (kind, source)


def test_a_newer_catalog_search_replaces_the_current_one(make_tab):
    widget, client = make_tab()
    widget.on_event(_event(" first ", "s"))
    widget.on_event(_event("   ", "s"))
    first = _show(widget, client, "other", " first ", "s")
    second = _show(widget, client, "other", "   ", "s")
    assert second["request_id"] != first["request_id"]
    assert (second["kind"], second["source"]) == ("   ", "s")
    widget.on_search_result(_page(first, 5, 900, " first ", "s"))      # stale: dropped
    assert widget.table.rowCount() == 0
    widget.on_search_result(_page(second, 3, 800, "   ", "s"))
    assert widget.table.rowCount() == 3
    assert all(row["kind"] == "   " for row in widget._rows)


def test_the_ui_says_other_filters_stay_applied(make_tab):
    widget, _client = make_tab()
    assert "other filters" in widget.catalog_label.text()


# --- S2-R2: bounded overflow warning ---


def test_full_catalog_warns_immediately_and_counts_observations(make_tab):
    from shield.ui import i18n

    widget, client = make_tab(capacity=2)
    widget.on_event(_event("pair_a", "s", "a"))
    widget.on_event(_event("pair_b", "s", "b"))
    selected = _select(widget, "other", "pair_a", "s")
    assert {("s", "pair_a"), ("s", "pair_b")} == set(widget.catalog.observed_pairs())
    items_before = [widget.kind_combo.itemText(i) for i in range(widget.kind_combo.count())]
    assert "Catalog is full" not in widget.catalog_label.text()

    rebuilds = []
    original = widget._refresh_catalog_kinds
    widget._refresh_catalog_kinds = lambda: (rebuilds.append(1), original())[1]
    widget.on_event(_event("pair_c", "s", "c"))                       # omitted
    label = widget.catalog_label.text()
    assert "Catalog is full (2 source/type pairs)" in label          # immediate, no rebuild
    assert "not added: 1 " in label
    widget.on_event(_event("pair_c", "s", "c2"))                      # same omitted pair again
    label = widget.catalog_label.text()
    assert "not added: 2 " in label and "a repeated pair counts each time" in label
    assert rebuilds == []                                             # selector not rebuilt

    items = [widget.kind_combo.itemText(i) for i in range(widget.kind_combo.count())]
    assert items == items_before and len(items) == len(set(items))   # no duplicates, no c
    assert widget._kind_entries[widget.kind_combo.currentIndex()] == selected
    assert _searches(client) == []                                    # warning starts nothing

    i18n.set_lang("vi")
    widget.retranslate()
    assert "Danh mục đã đầy (2 cặp nguồn/loại)" in widget.catalog_label.text()
    assert "Số lần quan sát" in widget.catalog_label.text() and ": 2 " in widget.catalog_label.text()
    assert widget._kind_entries[widget.kind_combo.currentIndex()] == selected
    i18n.set_lang("en")
    widget.retranslate()
    assert "not added: 2 " in widget.catalog_label.text()
    assert _searches(client) == []


def test_omitted_search_rows_also_update_the_warning(make_tab):
    widget, client = make_tab(capacity=1)
    widget.on_event(_event("pair_a", "s"))
    request = _show(widget, client, "other", "pair_a", "s")
    widget.on_search_result(_page(request, 3, 900, "pair_z", "t"))   # 3 omitted rows
    assert widget.table.rowCount() == 3                               # rows still shown
    assert "not added: 3 " in widget.catalog_label.text()


def test_configured_maximum_keeps_the_selector_bounded(make_tab):
    from shield.ui.event_catalog import MAX_OBSERVED

    widget, client = make_tab()
    _select(widget, "authentication", "ssh_login")
    for i in range(MAX_OBSERVED):
        widget.on_event(_event(f"bulk_{i:04d}", "s", f"b{i}"))
    assert len(widget.catalog.observed_pairs()) == MAX_OBSERVED
    assert "Catalog is full" not in widget.catalog_label.text()
    widget.category_combo.setCurrentIndex(widget.category_combo.findData("other"))
    count = widget.kind_combo.count()
    assert count == 2 * MAX_OBSERVED                       # one any-source + one sourced per kind
    for i in range(50):
        widget.on_event(_event(f"extra_{i}", "s", f"x{i}"))
    assert widget.kind_combo.count() == count              # no growth beyond the bound
    assert f"Catalog is full ({MAX_OBSERVED} source/type pairs)" in widget.catalog_label.text()
    assert "not added: 50 " in widget.catalog_label.text()
    assert _searches(client) == []
