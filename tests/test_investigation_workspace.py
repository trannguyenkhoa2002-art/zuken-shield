"""Sprint 4 — investigation overview rows (Qt-free).

`overview_rows` must say only what the stored incident record and the bounded
timeline actually hold: loaded counts are never presented as incident totals,
severity is the recorded value, and missing data is reported as missing.
"""

from __future__ import annotations

import itertools
import math
import re
import time

import pytest

from shield.ui import i18n
from shield.ui.i18n import STRINGS, t
from shield.ui.investigation_view import (
    TONE_CRITICAL,
    TONE_NONE,
    TONE_PENDING,
    TONE_WARNING,
    InvestigationContext,
    loaded_counts,
    overview_rows,
    severity_text,
    state_text,
)
from shield.ui.timeline_view import TimelineModel, format_time, time_state


def _time_text(value, missing_key):
    state = time_state(value)
    if state == "ok":
        return format_time(value)
    return t(missing_key) if state == "missing" else t("timeline.time.invalid")


@pytest.fixture(autouse=True)
def english_utc(monkeypatch):
    previous = i18n.current_lang()
    i18n.set_lang("en")
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    i18n.set_lang(previous)
    monkeypatch.undo()
    time.tzset()


def _ids():
    counter = itertools.count(1)
    return lambda: f"r{next(counter)}"


RECORD = {"incident_id": "INC-A", "title": "SSH brute force", "subject": "198.51.100.7",
          "state": "investigating", "severity": "critical", "risk_score": 87,
          "alert_count": 4, "first_seen": 10_000.0, "last_seen": 10_600.0}


def _ev(event_id, ts, row_id=1):
    return {"event_id": event_id, "ts": ts, "row_id": row_id, "kind": "ssh_login",
            "source": "journal", "ts_ingested": 5.0, "raw_retained": False}


def _reply(request, events, **extra):
    return {"request_id": request["request_id"], "events": events,
            "next_cursor": extra.pop("next_cursor", ""), **extra}


def _rows(context, model, selected=None):
    return overview_rows(context, model, selected, translate=t, time_text=_time_text)


def _as_dict(rows):
    return {key: (value, tone) for key, value, tone in rows}


def _opened(record=RECORD, events=(), **reply):
    model = TimelineModel(id_factory=_ids())
    request = model.open_incident(record["incident_id"], 6_400.0, 14_200.0)
    if events is not None:
        model.accept_result(_reply(request, list(events), **reply))
    return InvestigationContext(record["incident_id"], record), model


def test_no_investigation_is_a_single_honest_row():
    rows = _rows(None, TimelineModel())
    assert rows == [("investigation.field.context", t("investigation.context.none"), TONE_NONE)]


def test_incident_overview_shows_only_recorded_fields_and_bounded_counts():
    context, model = _opened(events=[_ev("a", 10_100.0, 1), _ev("b", 10_200.0, 2)])
    rows = _as_dict(_rows(context, model))
    assert rows["investigation.field.incident"] == ("INC-A", TONE_NONE)
    assert rows["investigation.field.title"][0] == "SSH brute force"
    assert rows["investigation.field.state"][0] == "Investigating"
    assert rows["investigation.field.severity"] == (
        "Critical · risk score 87/100 (recorded by the correlation engine, not recalculated)",
        TONE_CRITICAL)
    assert rows["investigation.field.first_seen"][0] == "1970-01-01 02:46:40.000 +00:00"
    assert rows["investigation.field.alerts"][0] == "4 alerts recorded on the incident"
    assert rows["investigation.field.window"][0] == (
        "1970-01-01 01:46:40.000 +00:00 → 1970-01-01 03:56:40.000 +00:00")
    loaded = rows["investigation.field.loaded"][0]
    assert loaded.startswith("2 events in this view (at most 500): 2 referenced by the incident, "
                             "0 only near in time")
    assert "not the total number of events in the incident" in loaded
    assert rows["investigation.field.completeness"] == (t("investigation.complete"), TONE_NONE)
    assert rows["investigation.field.selected"][0] == t("investigation.selected.none")


def test_loaded_counts_separate_referenced_from_unchecked_nearby():
    context, model = _opened(events=[_ev("a", 10_100.0, 1)])
    nearby = model.add_nearby(_ev("a", 10_100.0, 1), 60)
    model.accept_result(_reply(nearby, [_ev("a", 10_100.0, 1), _ev("n", 10_110.0, 9)]))
    assert loaded_counts(model) == {"rows": 2, "referenced": 1, "unchecked": 1, "time_only": 0}
    rows = _as_dict(_rows(context, model, selected=(_ev("n", 10_110.0, 9), "unknown")))
    assert "1 referenced by the incident, 1 only near in time" in rows["investigation.field.loaded"][0]
    assert rows["investigation.field.selected"][0] == "n — ○ Near in time — reference not checked"
    assert "investigation.field.nearby_window" in rows


def test_pending_error_truncated_and_budget_states_are_never_called_complete():
    context, model = _opened(events=None)
    assert _as_dict(_rows(context, model))["investigation.field.completeness"] == (
        t("timeline.status.loading"), TONE_PENDING)

    model2 = TimelineModel(id_factory=_ids())
    request = model2.open_incident("INC-A", 0.0, 100.0)
    model2.accept_error({"request_id": request["request_id"], "error": "timeout"})
    text, tone = _as_dict(_rows(context, model2))["investigation.field.completeness"]
    assert text == "Could not load: timeout" and tone == TONE_WARNING

    context, model3 = _opened(events=[_ev(f"e{i}", 10_000.0 + i, i) for i in range(500)],
                              next_cursor="c", refs_truncated=True, refs_limit=500)
    text, tone = _as_dict(_rows(context, model3))["investigation.field.completeness"]
    assert tone == TONE_WARNING
    assert "INCOMPLETE: the incident has more than 500 references" in text
    assert "INCOMPLETE: reached the 500-row limit" in text
    assert t("investigation.complete") not in text


def test_capped_window_is_stated_in_the_window_row():
    model = TimelineModel(id_factory=_ids())
    model.open_incident("INC-A", 0.0, 7 * 86400.0, capped=True)
    rows = _as_dict(_rows(InvestigationContext("INC-A", RECORD), model))
    assert t("timeline.incomplete.window") in rows["investigation.field.window"][0]


def test_missing_record_and_refused_opening_are_reported_not_guessed():
    model = TimelineModel()
    rows = _as_dict(_rows(InvestigationContext("INC-X", None, refused=True), model))
    assert rows["investigation.field.incident"][0] == "INC-X"
    assert rows["investigation.field.record"] == (t("investigation.record.unavailable"),
                                                  TONE_WARNING)
    assert rows["investigation.field.window"][0] == t("investigation.window.none")
    assert rows["investigation.field.completeness"] == (t("timeline.refused.no_time"), TONE_WARNING)
    assert "investigation.field.loaded" not in rows          # nothing loaded, nothing counted
    assert "investigation.field.severity" not in rows


@pytest.mark.parametrize("record_patch,field,expected", [
    ({"first_seen": 0.0}, "investigation.field.first_seen", "1970-01-01 00:00:00.000 +00:00"),
    ({"first_seen": -1.0}, "investigation.field.first_seen", "1969-12-31 23:59:59.000 +00:00"),
    ({"last_seen": 1e300}, "investigation.field.last_seen", "invalid time value (cannot be displayed)"),
    ({"last_seen": math.nan}, "investigation.field.last_seen", "invalid time value (cannot be displayed)"),
    ({"first_seen": None}, "investigation.field.first_seen", "time unavailable"),
    ({"severity": "", "risk_score": None}, "investigation.field.severity",
     "— · risk score —/100 (recorded by the correlation engine, not recalculated)"),
    ({"alert_count": "x"}, "investigation.field.alerts", "— alerts recorded on the incident"),
    ({"state": "weird\nstate"}, "investigation.field.state", "weird?state"),
    ({"title": "<b>t</b>\x00"}, "investigation.field.title", "<b>t</b>?"),
])
def test_unusual_record_values_stay_truthful(record_patch, field, expected):
    record = {**RECORD, **record_patch}
    rows = _as_dict(_rows(InvestigationContext("INC-A", record), TimelineModel()))
    assert rows[field][0] == expected


def test_severity_and_state_labels():
    assert severity_text("critical", t) == ("Critical", TONE_CRITICAL)
    assert severity_text("warning", t) == ("Warning", TONE_WARNING)
    assert severity_text("info", t) == ("Info", TONE_NONE)
    assert severity_text(" custom ", t) == ('" custom "', TONE_NONE)       # literal, no colour
    assert state_text("false_positive", t) == "False positive"
    assert state_text("unknown_state", t) == "unknown_state"


def test_event_timeline_has_no_incident_rows():
    model = TimelineModel(id_factory=_ids())
    request = model.open_event(_ev("anchor", 10_000.0), 60)
    model.accept_result(_reply(request, [_ev("x", 10_010.0, 2)]))
    rows = _as_dict(_rows(None, model))
    assert rows["investigation.field.context"][0] == "Around event anchor — no incident is being checked."
    assert "investigation.field.incident" not in rows and "investigation.field.severity" not in rows
    assert rows["investigation.field.loaded"][0].startswith("2 events in this view (at most 500); no incident")
    assert rows["investigation.field.completeness"][0] == t("investigation.complete_event")


def test_overview_ignores_a_timeline_of_another_incident():
    _context, model = _opened(events=[_ev("a", 10_100.0, 1)])
    rows = _as_dict(_rows(InvestigationContext("INC-B", {**RECORD, "incident_id": "INC-B"}), model))
    assert "investigation.field.loaded" not in rows                     # A's rows never shown for B
    assert rows["investigation.field.window"][0] == t("investigation.window.none")


def test_every_sprint4_key_is_translated_with_matching_placeholders():
    keys = [k for k in STRINGS if k.startswith("investigation.")] + ["incidents.col_severity"]
    assert len(keys) > 30
    for key in keys:
        vi, en = STRINGS[key]
        assert vi.strip() and en.strip(), key
        assert set(re.findall(r"\{(\w+)\}", vi)) == set(re.findall(r"\{(\w+)\}", en)), key


def test_vietnamese_rows():
    i18n.set_lang("vi")
    context, model = _opened(events=[_ev("a", 10_100.0, 1)])
    rows = _as_dict(_rows(context, model))
    assert rows["investigation.field.severity"][0].startswith("Nguy cấp · điểm rủi ro 87/100")
    assert rows["investigation.field.state"][0] == "Đang điều tra"
    assert "không phải tổng số event của sự cố" in rows["investigation.field.loaded"][0]
