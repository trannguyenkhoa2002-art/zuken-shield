"""Tóm tắt cuộc điều tra đang mở — THUẦN, không chạm Qt (Sprint 4, docs/LOG_ARCHITECTURE_V2.md §11).

Một khung gọn phía trên dòng thời gian, trong tab Bằng chứng ĐÃ CÓ, trả lời:
đang xem sự cố nào, bản ghi đã lưu của nó nói gì, và dòng thời gian bên dưới
đã tải ĐƯỢC BAO NHIÊU, đầy đủ đến đâu.

Mọi giá trị đến từ hai nguồn đã có, không có đường dữ liệu thứ ba:

- bản ghi incident đã lưu (`Store.incident`, qua `EvidenceTab.incident_lookup`),
  đọc MỘT lần lúc mở dòng thời gian — một ảnh chụp, không theo dõi trực tiếp;
- `TimelineModel` của dòng thời gian — các dòng ĐÃ TẢI trong khung có giới hạn.

Số event đã tải KHÔNG phải tổng số event của sự cố: không có COUNT, không có
tìm kiếm thêm nào. Mức độ / điểm rủi ro là của bộ tương quan (cột `severity`,
`risk_score` của incident), không tính lại ở đây. Thiếu dữ liệu thì nói thiếu.
"""

from __future__ import annotations

from dataclasses import dataclass

from shield.ui.event_catalog import display_value
from shield.ui.evidence_view import with_error_text
from shield.ui.i18n import STRINGS
from shield.ui.timeline_view import (
    LINK_INCIDENT,
    LINK_TIME_ONLY,
    LINK_UNKNOWN,
    TARGET_EVENT,
    TARGET_INCIDENT,
    TIMELINE_BUDGET,
    TimelineModel,
    format_time,
)

# Mức độ mà incident thật sự mang (cột `severity`). Chỉ hai mức này được tô
# nổi; giá trị lạ hiện nguyên văn, không tô.
SEVERITIES = ("info", "warning", "critical")
EMPHASIZED = ("warning", "critical")

TONE_NONE = ""
TONE_WARNING = "warning"
TONE_CRITICAL = "critical"
TONE_PENDING = "pending"

# Dòng trạng thái của dòng thời gian được nhắc lại trong phần "Mức đầy đủ".
_COMPLETENESS_PREFIXES = ("timeline.status.loading", "timeline.status.error",
                          "timeline.incomplete.", "timeline.refused.")


class IncidentRecordUnavailable(Exception):
    """Bản ghi incident đã lưu không đọc được LÚC NÀY (database khoá, bận, lỗi
    I/O, tệp hỏng). Lớp giao diện chỉ bắt đúng lỗi này; nó không biết gì về
    SQLite — việc phân loại nằm ở chỗ sở hữu Store (S4-R2)."""


@dataclass(frozen=True)
class InvestigationContext:
    """Sự cố mà người dùng đã yêu cầu mở. `record` là ảnh chụp bản ghi đã lưu
    (None = không đọc được / không có). `refused` = dòng thời gian không mở
    được vì bản ghi không có mốc thời gian dùng được."""

    incident_id: str
    record: dict | None
    refused: bool = False
    # Lỗi đọc bản ghi (database khoá / không dùng được), nguyên văn. Rỗng =
    # đọc được, hoặc đọc xong mà không có bản ghi.
    lookup_error: str = ""


def _number(value) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def severity_text(value, translate) -> tuple[str, str]:
    """(nhãn hiển thị, tông). Mức lạ: nguyên văn, không tô màu."""
    severity = str(value or "")
    if severity in SEVERITIES:
        return translate(f"severity.{severity}"), (severity if severity in EMPHASIZED else TONE_NONE)
    return (display_value(severity) if severity else "—"), TONE_NONE


def state_text(value, translate) -> str:
    state = str(value or "")
    key = f"incidents.state.{state}"
    if state and key in STRINGS:
        return translate(key)
    return display_value(state) if state else "—"


def loaded_counts(model: TimelineModel) -> dict[str, int]:
    counts = {"rows": 0, "referenced": 0, "unchecked": 0, "time_only": 0}
    for _event, link, _tie in model.entries():
        counts["rows"] += 1
        if link == LINK_INCIDENT:
            counts["referenced"] += 1
        elif link == LINK_UNKNOWN:
            counts["unchecked"] += 1
        elif link == LINK_TIME_ONLY:
            counts["time_only"] += 1
    return counts


def _window_text(window, capped: bool, translate) -> str:
    start, end = window
    text = translate("investigation.window_value").format(
        start=format_time(start) or "?", end=format_time(end) or "?")
    if capped:
        text += "\n" + translate("timeline.incomplete.window")
    return text


def _completeness(model: TimelineModel, translate, done_key: str) -> tuple[str, str]:
    lines = []
    tone = TONE_NONE
    for key, params in model.status_lines():
        if not key.startswith(_COMPLETENESS_PREFIXES):
            continue
        lines.append(translate(key).format(**with_error_text(params, translate)))
        if key.startswith("timeline.status.loading"):
            tone = tone or TONE_PENDING
        else:
            tone = TONE_WARNING
    if not lines:
        lines.append(translate(done_key))
    return "\n".join(lines), tone


def overview_rows(context: InvestigationContext | None, model: TimelineModel,
                  selected: tuple[dict, str] | None, *, translate,
                  time_text) -> list[tuple[str, str, str]]:
    """(khoá nhãn, giá trị đã dịch, tông). `time_text(value, missing_key)` là
    bộ định dạng an toàn đã có (`fmt_event_time`)."""
    on_incident = (model.target == TARGET_INCIDENT and context is not None
                   and model.incident_id == context.incident_id)
    if context is None and model.target != TARGET_EVENT:
        return [("investigation.field.context", translate("investigation.context.none"),
                 TONE_NONE)]

    rows: list[tuple[str, str, str]] = []
    if context is not None:
        rows.append(("investigation.field.incident", display_value(context.incident_id),
                     TONE_NONE))
        record = context.record
        if record is None:
            text = (translate("investigation.record.lookup_failed").format(
                error=display_value(context.lookup_error)) if context.lookup_error
                else translate("investigation.record.unavailable"))
            rows.append(("investigation.field.record", text, TONE_WARNING))
        else:
            rows.append(("investigation.field.title",
                         display_value(record.get("title") or "") or "—", TONE_NONE))
            rows.append(("investigation.field.subject",
                         display_value(record.get("subject") or "") or "—", TONE_NONE))
            rows.append(("investigation.field.state", state_text(record.get("state"), translate),
                         TONE_NONE))
            label, tone = severity_text(record.get("severity"), translate)
            score = _number(record.get("risk_score"))
            rows.append(("investigation.field.severity", translate(
                "investigation.severity_value").format(
                    severity=label, score="—" if score is None else score), tone))
            rows.append(("investigation.field.first_seen",
                         time_text(record.get("first_seen"), "timeline.time.missing"), TONE_NONE))
            rows.append(("investigation.field.last_seen",
                         time_text(record.get("last_seen"), "timeline.time.missing"), TONE_NONE))
            alerts = _number(record.get("alert_count"))
            rows.append(("investigation.field.alerts",
                         translate("investigation.alerts_value").format(
                             count="—" if alerts is None else alerts), TONE_NONE))
    else:
        anchor = model.anchor or {}
        rows.append(("investigation.field.context", translate("investigation.context.event")
                     .format(event=display_value(anchor.get("event_id") or "?")), TONE_NONE))

    if on_incident and model.window is not None:
        rows.append(("investigation.field.window",
                     _window_text(model.window, model.window_capped, translate), TONE_NONE))
    elif context is not None:
        rows.append(("investigation.field.window", translate("investigation.window.none"),
                     TONE_NONE))
    if model.nearby_window is not None and (on_incident or context is None):
        rows.append(("investigation.field.nearby_window",
                     _window_text(model.nearby_window, False, translate), TONE_NONE))

    if on_incident or context is None:
        counts = loaded_counts(model)
        key = "investigation.loaded_value" if on_incident else "investigation.loaded_value_event"
        rows.append(("investigation.field.loaded", translate(key).format(
            budget=TIMELINE_BUDGET, **counts) + "\n" + translate("investigation.loaded_note"),
            TONE_NONE))
        text, tone = _completeness(model, translate, "investigation.complete" if on_incident
                                   else "investigation.complete_event")
        rows.append(("investigation.field.completeness", text, tone))
    elif context.refused:
        rows.append(("investigation.field.completeness", translate("timeline.refused.no_time"),
                     TONE_WARNING))

    if selected is not None and (on_incident or context is None):
        event, link = selected
        relation = translate(f"timeline.link.{link}").format(incident=model.incident_id)
        rows.append(("investigation.field.selected", translate("investigation.selected_value")
                     .format(event=display_value(event.get("event_id") or "—"),
                             relation=relation), TONE_NONE))
    elif on_incident or context is None:
        rows.append(("investigation.field.selected", translate("investigation.selected.none"),
                     TONE_NONE))
    return rows
