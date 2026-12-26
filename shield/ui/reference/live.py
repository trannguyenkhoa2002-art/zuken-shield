"""Stage B1 presentation adapter: existing Shield IPC → approved reference widgets.

Nothing here is a new backend. Every request and every rule is the one the
existing Expert Evidence tab already uses:

- commands `expert_search_events` / `expert_get_event` (built by
  `EvidenceSearchSession` / `EvidenceDetailRequest`, which own request ids,
  frozen scope, row caps, stale-reply rejection and connection-loss handling);
- replies `expert_search_events_result`, `expert_get_event_result` and
  `command_error` (correlated by `request_id`, never by "the one pending");
- the live push `evidence_event`, already redacted by the agent;
- connection state from `SocketClient.connection_status`.

Agent-side, each query still goes through the Sprint 5 query service (bounded
worker, mandatory audit before data, timeout/busy codes). The adapter only
translates payloads into rows/labels and never invents a field, a metric or a
location. Qt is used only for signals and the selection debounce timer.
"""

from __future__ import annotations

import ipaddress
import time
import weakref
from dataclasses import dataclass, field
from typing import Any

from PySide6.QtCore import QEvent, QMetaObject, QObject, Qt, QTimer, Signal, Slot

from shield.ui.event_catalog import (
    CAT_AUTH,
    CAT_DEVICES,
    CAT_FILES,
    CAT_NETWORK,
    CAT_OTHER,
    CAT_PROCESSES,
    CAT_SHIELD,
    CAT_SYSTEM,
    KIND_CATEGORY,
    CatalogEntry,
    category_key,
    category_of,
    display_value,
    kind_name_key,
)
from shield.ui.evidence_view import (
    DETAIL_FAILED,
    DETAIL_IDLE,
    DETAIL_NOT_FOUND,
    DETAIL_NOT_SENT,
    DETAIL_PENDING,
    DETAIL_SHOWN,
    DISPLAY_BUDGET,
    SEARCH_BUDGET,
    SEARCH_COMPLETE,
    SEARCH_ERROR,
    SEARCH_IDLE,
    SEARCH_MORE,
    SEARCH_PENDING,
    SEARCH_RESULT_BUDGET,
    EvidenceDetailRequest,
    EvidenceSearchSession,
    error_text,
    event_summary,
)
from shield.ui.i18n import STRINGS, t
from shield.ui.reference import tokens as tk
from shield.ui.timeline_view import (
    TARGET_EVENT,
    TARGET_INCIDENT,
    TIME_MISSING,
    TIME_OK,
    format_time,
    time_state,
)

# --- agent connection states -----------------------------------------------------
AGENT_UNKNOWN = "unknown"            # nothing checked yet
AGENT_CONNECTING = "connecting"      # client started, no status reported yet
AGENT_CONNECTED = "connected"
AGENT_DISCONNECTED = "disconnected"  # socket refused/closed; the client retries
AGENT_ERROR = "error"                # the client could not even be set up
AGENT_STATES = (AGENT_UNKNOWN, AGENT_CONNECTING, AGENT_CONNECTED, AGENT_DISCONNECTED, AGENT_ERROR)

# --- Recent Events table modes (same rules as the Expert Evidence tab) ----------
MODE_HISTORY = "history"   # newest page(s) of a bounded, frozen-scope search
MODE_LIVE = "live"         # events pushed by the agent, newest first
MODE_PAUSED = "paused"     # live rows kept, new pushes counted, not shown

# "Recent" = the existing Explorer's 24 h window choice (`EvidenceTab.WINDOWS`).
RECENT_WINDOW_S = 86400
DETAIL_DEBOUNCE_MS = 120

# Category → (colour key, glyph) of the approved table. Presentation identity
# only — a colour is NOT a severity: the event store has no severity for events.
CATEGORY_STYLE = {
    CAT_AUTH: ("orange", "lock"),
    CAT_NETWORK: ("red", "network"),
    CAT_DEVICES: ("blue", "usb"),
    CAT_PROCESSES: ("purple", "process"),
    CAT_FILES: ("cyan", "file"),
    CAT_SYSTEM: ("slate", "gear_solid"),
    CAT_SHIELD: ("green", "incidents"),
    CAT_OTHER: ("slate", "events"),
}

# Error codes the adapter labels itself (the shared `error_text` already covers
# query_timeout / query_busy / query_cancelled / connection_lost).
_OWN_ERRORS = ("audit_failed", "query_failed", "not_connected")


def error_label(code) -> str:
    """Readable label for an error code; unknown codes are shown verbatim."""
    text = str(code or "")
    if text in _OWN_ERRORS:
        return t(f"ref.error.{text}")
    return error_text(text, t) or "error"


def time_cell(ts) -> str:
    """HH:MM:SS of the occurrence time, or an explicit missing/invalid label.

    A missing or unusable time is never rendered as 1970 (S3-R2-QA1 rule)."""
    state = time_state(ts)
    if state == TIME_OK:
        full = format_time(ts)
        if full:
            return full[11:19]
    return t("ref.time.missing") if state == TIME_MISSING else t("ref.time.invalid")


def full_time(ts, *, zero_is_missing: bool = False) -> str:
    """Full local timestamp with milliseconds and UTC offset, or a label."""
    if zero_is_missing and not ts:
        return t("ref.time.not_recorded")
    state = time_state(ts)
    if state == TIME_OK:
        return format_time(ts) or t("ref.time.invalid")
    return t("ref.time.missing") if state == TIME_MISSING else t("ref.time.invalid")


def kind_title(kind) -> str:
    """Catalog display name of a kind, else the raw kind string itself."""
    key = kind_name_key(kind)
    if key and key in STRINGS:
        return t(key)
    return str(kind or "—")


@dataclass(frozen=True)
class EventRow:
    """One Recent Events row. Attribute names follow the approved table model;
    `raw` keeps the agent's event dict untouched (provenance)."""

    time: str
    event_id: str
    type: str
    source: str
    description: str
    color: str
    icon: str
    tooltips: tuple[str, ...]
    raw: dict = field(compare=False, hash=False, repr=False)


def row_for_event(event: dict) -> EventRow:
    """Agent event dict → row. Kind and source are the stored strings, verbatim;
    the description is the shared data-only `event_summary`."""
    kind = str(event.get("kind", "") or "")
    source = str(event.get("source", "") or "")
    event_id = str(event.get("event_id", "") or "")
    colour, icon = CATEGORY_STYLE.get(category_of(kind), CATEGORY_STYLE[CAT_OTHER])
    description = event_summary(event)
    time_tip = t("ref.recent.time_tip").format(
        occurred=full_time(event.get("ts")),
        ingested=full_time(event.get("ts_ingested"), zero_is_missing=True))
    return EventRow(time=time_cell(event.get("ts")), event_id=event_id, type=kind, source=source,
                    description=description, color=colour, icon=icon,
                    tooltips=(time_tip, event_id, f"{kind} · {kind_title(kind)}", source, description),
                    raw=dict(event))


_HEX = {"orange": tk.ORANGE, "cyan": tk.CYAN, "blue": tk.BLUE, "red": tk.RED,
        "purple": tk.PURPLE, "green": tk.GREEN, "slate": "#7c86c4"}
_VALUE = "#eef4f9"
_DIM = tk.TEXT_DIM
STATE_ICON = ("#7c86c4", "events")


def inspector_content(state: str, event: dict | None, error: str = "") -> dict:
    """What the approved Inspector shows for a detail state. Values come from
    the agent payload verbatim (already redacted by `EvidenceQueries`); nothing
    is inferred — no severity, no verdict, no reconstructed raw payload."""
    if state != DETAIL_SHOWN or not event:
        titles = {DETAIL_IDLE: ("ref.inspector.idle", "ref.inspector.idle_detail", "neutral"),
                  DETAIL_PENDING: ("ref.inspector.pending", "", "pending"),
                  DETAIL_NOT_FOUND: ("ref.inspector.not_found", "ref.inspector.not_found_detail", "warning"),
                  DETAIL_FAILED: ("ref.inspector.failed", "ref.inspector.failed_detail", "critical"),
                  DETAIL_NOT_SENT: ("ref.inspector.failed", "ref.inspector.failed_detail", "critical"),
                  "no_id": ("ref.inspector.no_id", "", "warning")}
        title_key, detail_key, tone = titles.get(state, titles[DETAIL_IDLE])
        details = t(detail_key).format(error=error or "error") if detail_key else ""
        return {"icon": STATE_ICON, "title": t(title_key), "fields": [], "details": details,
                "details_tone": tone, "related": [], "copy_value": ""}

    kind = str(event.get("kind", "") or "")
    colour, glyph = CATEGORY_STYLE.get(category_of(kind), CATEGORY_STYLE[CAT_OTHER])
    event_id = str(event.get("event_id", "") or "")
    retained = bool(event.get("raw_retained"))
    fields = [
        (t("ref.inspector.field.event_id"), event_id or "—", _VALUE),
        (t("ref.inspector.field.occurred"), full_time(event.get("ts")), _VALUE),
        (t("ref.inspector.field.ingested"), full_time(event.get("ts_ingested"), zero_is_missing=True), _VALUE),
        (t("ref.inspector.field.kind"), kind or "—", _VALUE),
        (t("ref.inspector.field.source"), str(event.get("source", "") or "—"), _VALUE),
        (t("ref.inspector.field.origin"), str(event.get("origin", "") or "—"), _VALUE),
        (t("ref.inspector.field.raw"),
         t("ref.inspector.raw_retained") if retained else t("ref.inspector.raw_not_retained"),
         _VALUE if retained else _DIM),
    ]
    raw = str(event.get("raw") or "") if retained else ""
    details = raw if raw else t("ref.inspector.details_not_retained")
    alerts = list(event.get("alert_ids") or [])
    incidents = [str(i) for i in (event.get("incident_ids") or []) if str(i)]
    none = t("ref.inspector.none_linked")
    related = [
        (t("ref.inspector.alerts"), str(len(alerts)) if alerts else none, "", ", ".join(map(str, alerts))),
        (t("ref.inspector.incidents"), str(len(incidents)) if incidents else none, "", ", ".join(incidents)),
        (t("ref.inspector.signature"), str(event.get("signature_status", "") or "—"), "",
         str(event.get("content_hash", "") or "")),
        (t("ref.inspector.explorer"), t("ref.inspector.open") + "  →",
         "explorer" if event_id else "", t("ref.inspector.explorer_tip")),
    ]
    if incidents:
        related.append((t("ref.inspector.investigation"), t("ref.inspector.open") + "  →",
                        "incident", t("ref.inspector.investigation_tip").format(incident=incidents[0])))
    else:
        related.append((t("ref.inspector.investigation"), none, "", ""))
    compact = (t("ref.inspector.field.occurred"), t("ref.inspector.field.ingested"))
    return {"icon": (_HEX[colour], glyph), "title": kind_title(kind), "fields": fields,
            "compact_fields": compact,
            "details": details, "details_tone": "neutral" if raw else "warning",
            "related": related, "copy_value": event_id,
            # B1-R1: navigation targets are data, never part of link markup.
            "link_targets": {"explorer": event_id, "incident": incidents[0] if incidents else ""}}


def _event_shown(state: str, event: dict | None) -> bool:
    return state == DETAIL_SHOWN and isinstance(event, dict) and bool(event)


def timeline_content(state: str, event: dict | None, error: str = "") -> dict:
    """Stage B2: what the approved Event Timeline panel says in live mode.

    The Command Center holds only the bounded Recent Events list, which is NOT
    an investigation timeline, so no activity strip is drawn from it. The panel
    shows the selected event's two times (occurrence and received, never
    merged) and offers the EXISTING Shield investigation timeline around it.
    `anchor` is the verified detail record, or None when nothing may be opened.
    """
    scope = t("ref.timeline.scope")
    if not _event_shown(state, event):
        if state == DETAIL_PENDING:
            lines = [t("ref.timeline.pending")]
        elif state == DETAIL_IDLE:
            lines = [t("ref.timeline.idle")]
        else:
            reasons = {DETAIL_NOT_FOUND: "ref.timeline.reason.not_found",
                       "no_id": "ref.timeline.reason.no_id"}
            reason = error or t(reasons.get(state, "ref.timeline.reason.failed"))
            lines = [t("ref.timeline.unavailable_for").format(reason=reason)]
        return {"text": "\n".join([*lines, scope]), "enabled": False,
                "tip": t("ref.timeline.button_disabled"), "anchor": None}
    assert event is not None
    event_id = str(event.get("event_id", "") or "")
    usable = time_state(event.get("ts")) == TIME_OK and bool(event_id)
    lines = [
        t("ref.timeline.selected").format(event=display_value(event_id) if event_id else "—"),
        t("ref.timeline.occurred").format(time=full_time(event.get("ts"))),
        t("ref.timeline.received").format(
            time=full_time(event.get("ts_ingested"), zero_is_missing=True)),
        t("ref.timeline.open_hint") if usable else t("ref.timeline.no_time"),
        scope,
    ]
    return {"text": "\n".join(lines), "enabled": usable,
            "tip": t("ref.timeline.button") if usable else t("ref.timeline.button_disabled"),
            "anchor": dict(event) if usable else None}


def catalog_content(state: str, event: dict | None) -> dict:
    """Stage B2: the approved Top Event Types panel in live mode.

    No counts are shown — Shield has no type-count query, and the 100/500-row
    Recent Events sample must not be presented as one. The panel names the
    selected event's catalog category and raw `kind` and hands that type to the
    EXISTING Event Catalog of the full Shield window. `target` is
    `(kind, source)` verbatim, or None when there is nothing to open.
    """
    head = t("ref.types.counts_unavailable")
    kind = str((event or {}).get("kind", "") or "") if _event_shown(state, event) else ""
    if not kind:
        return {"text": "\n".join([head, t("ref.types.select_hint")]), "enabled": False,
                "tip": t("ref.types.tip_disabled"), "target": None}
    assert event is not None
    source = str(event.get("source", "") or "")
    category = t(category_key(category_of(kind)))
    known = kind in KIND_CATEGORY
    lines = [head, t("ref.types.selected").format(category=category, kind=display_value(kind)),
             t("ref.types.open_hint") if known else t("ref.types.unclassified_hint")]
    return {"text": "\n".join(lines), "enabled": True, "tip": t("ref.types.tip"),
            "target": (kind, source)}


class LiveBinding(QObject):
    """Owns Recent Events + Event Inspector state for one window.

    `client` needs `send_command(dict) -> bool`; messages and connection changes
    are fed in through `on_message` / `on_connection` (see `attach`).
    """

    agent_changed = Signal(str, str)          # state, detail text
    rows_changed = Signal(list)               # list[EventRow], newest first
    status_changed = Signal(str, str, str)    # status text, tone, empty-table text
    detail_changed = Signal(str, object, str)  # state, event dict | None, error label

    def __init__(self, client, *, clock=time.time, debounce_ms: int = DETAIL_DEBOUNCE_MS,
                 id_factory=None, parent=None) -> None:
        super().__init__(parent)
        self.client = client
        self._clock = clock
        self.session = EvidenceSearchSession(budget=SEARCH_RESULT_BUDGET, id_factory=id_factory)
        self.detail = EvidenceDetailRequest(id_factory=id_factory)
        self.mode = MODE_HISTORY
        self.agent = AGENT_UNKNOWN
        self.agent_detail = ""
        self.rows: list[EventRow] = []
        self.evicted = 0
        self.hidden = 0
        self.stale = False
        self.detail_event: dict | None = None
        self._pending_selection: EventRow | None = None
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(max(0, int(debounce_ms)))
        self._debounce.timeout.connect(self._request_selected_detail)
        # B1-R4: selection ownership is the immutable event ID, never a row index.
        self.selected_id = ""
        # B1-R3: once retired (dashboard closed) nothing is sent or accepted.
        self.closed = False
        self._attached = None

    # --- wiring -------------------------------------------------------------

    def attach(self, client) -> None:
        """Connect an existing `SocketClient`-like object's signals."""
        client.message_received.connect(self.on_message)
        client.connection_status.connect(self.on_connection)
        self._attached = client

    def retire(self) -> None:
        """B1-R3: the dashboard is closing. Idempotent. Stops the debounce,
        invalidates the pending selection, detail and search on the UI side,
        detaches only the subscriptions this binding made, and from now on
        rejects every message, callback and send. Server-side work the agent
        already accepted (including its mandatory query audit) is untouched:
        the UI only stops waiting for, and acting on, the replies."""
        if self.closed:
            return
        self.closed = True
        self._debounce.stop()
        self._pending_selection = None
        self.selected_id = ""
        self.detail.invalidate()
        self.detail_event = None
        self.session.cancel()
        client, self._attached = self._attached, None
        if client is not None:
            for signal, slot in ((client.message_received, self.on_message),
                                 (client.connection_status, self.on_connection)):
                try:
                    signal.disconnect(slot)
                except (RuntimeError, TypeError):
                    pass

    def set_agent_state(self, state: str, detail: str = "") -> None:
        if self.closed:
            return
        if state not in AGENT_STATES:
            state = AGENT_UNKNOWN
        self.agent, self.agent_detail = state, detail
        self.agent_changed.emit(state, detail)
        self._emit_status()

    # --- connection -----------------------------------------------------------

    def on_connection(self, connected: bool) -> None:
        if self.closed:
            return
        was = self.agent
        self.set_agent_state(AGENT_CONNECTED if connected else AGENT_DISCONNECTED)
        if connected:
            self.stale = False
            if self.mode == MODE_HISTORY and (was != AGENT_CONNECTED or self.session.state == SEARCH_IDLE):
                self.refresh()
            else:
                self._emit_status()
            return
        # Lost: every request that was SENT and still pending ends with a named
        # error (Sprint 5); late replies are then dropped by request_id.
        self.stale = bool(self.rows)
        self.session.connection_lost()
        if self.detail.connection_lost():
            self._emit_detail()
        self._emit_status()

    # --- Recent Events ------------------------------------------------------------

    def refresh(self) -> None:
        """New bounded search: last 24 h, newest first, first page only."""
        if self.closed:
            return
        self.mode = MODE_HISTORY
        self.hidden = 0
        self.evicted = 0
        self._reset_rows()
        request = self.session.start(window_s=RECENT_WINDOW_S, now=self._clock())
        if not self._send(request):
            self.session.send_failed()
        self._emit_status()

    def load_more(self) -> bool:
        """Next page of the SAME frozen scope; False when not allowed."""
        if self.closed or self.mode != MODE_HISTORY:
            return False
        request = self.session.next_page()
        if request is None:
            return False
        if not self._send(request):
            self.session.send_failed()
        self._emit_status()
        return True

    def set_live(self, on: bool) -> None:
        if self.closed:
            return
        if on:
            # HISTORY → LIVE: cancel the search (late pages are dropped) and
            # clear the table; history and live rows are never mixed.
            self.session.cancel()
            self.mode = MODE_LIVE
            self.hidden = 0
            self.evicted = 0
            self._reset_rows()
            self._emit_status()
        else:
            self.refresh()

    def toggle_pause(self) -> None:
        if self.closed:
            return
        if self.mode == MODE_LIVE:
            self.mode = MODE_PAUSED
            self.hidden = 0
        elif self.mode == MODE_PAUSED:
            self.mode = MODE_LIVE
        self._emit_status()

    def _rows_updated(self) -> None:
        """B1-R4: publish the new rows (the table restores its selection by
        event ID), then reconcile ownership: if the selected event is no longer
        listed (evicted, replaced), its detail work is invalidated and the
        Inspector is reset — stale evidence is never left on screen."""
        self.rows_changed.emit(list(self.rows))
        if self.selected_id and not any(row.event_id == self.selected_id for row in self.rows):
            self.select(None)

    def _reset_rows(self) -> None:
        self.rows = []
        self.stale = False
        self.select(None)
        self.rows_changed.emit(list(self.rows))

    # --- messages -------------------------------------------------------------

    def on_message(self, msg: dict) -> None:
        if self.closed or not isinstance(msg, dict):
            return
        kind = msg.get("type")
        data = msg.get("data")
        if kind == "expert_search_events_result":
            accepted = self.session.accept_result(data or {})
            if accepted is None:
                return                      # superseded search / page: dropped
            self.rows.extend(row_for_event(e) for e in accepted)
            self._rows_updated()
            self._emit_status()
        elif kind == "expert_get_event_result":
            if self.detail.accept(data or {}):
                self.detail_event = (data or {}).get("event") or None
                self._emit_detail()
        elif kind == "command_error":
            payload = data if isinstance(data, dict) else {}
            if self.session.accept_error(payload):
                self._emit_status()
            elif self.detail.accept_error(payload):
                self.detail_event = None
                self._emit_detail()
            # anything else belongs to another request (or another screen)
        elif kind == "evidence_event" and isinstance(data, dict):
            self._on_live_event(data)

    def _on_live_event(self, event: dict) -> None:
        if self.mode == MODE_LIVE:
            self.rows.insert(0, row_for_event(event))
            while len(self.rows) > DISPLAY_BUDGET:
                self.rows.pop()
                self.evicted += 1
            self._rows_updated()
        else:
            self.hidden += 1          # PAUSED / HISTORY: counted, never inserted
        self._emit_status()

    # --- selection → Inspector ----------------------------------------------------

    def select(self, row: EventRow | None) -> None:
        """Selection changed. The previous request becomes stale immediately;
        the new one is sent after a short debounce (fast clicking)."""
        if self.closed:
            return
        self.detail.invalidate()
        self.detail_event = None
        self._pending_selection = row
        self.selected_id = row.event_id if row is not None else ""
        if row is None:
            self._debounce.stop()
            self.detail_changed.emit(DETAIL_IDLE, None, "")
            return
        if not row.event_id:
            self._debounce.stop()
            self.detail_changed.emit("no_id", None, "")
            return
        self.detail_changed.emit(DETAIL_PENDING, None, "")
        self._debounce.start()

    def _request_selected_detail(self) -> None:
        row = self._pending_selection
        if self.closed or row is None or not row.event_id or row.event_id != self.selected_id:
            return
        request = self.detail.request(row.event_id)
        if not self._send(request):
            self.detail.send_failed()
        self._emit_detail()

    def _emit_detail(self) -> None:
        state = self.detail.state
        error = error_label(self.detail.error) if state in (DETAIL_FAILED, DETAIL_NOT_SENT) else ""
        event = self.detail_event if state == DETAIL_SHOWN else None
        self.detail_changed.emit(state, event, error)

    # --- status -----------------------------------------------------------------

    def status(self) -> tuple[str, str, str]:
        """(status text, tone, empty-table text). Missing data is never zero."""
        rows = len(self.rows)
        if self.mode in (MODE_LIVE, MODE_PAUSED):
            if self.mode == MODE_PAUSED:
                text, tone = t("ref.recent.status.paused").format(hidden=self.hidden), "warning"
            elif self.evicted:
                text, tone = t("ref.recent.status.live_evicted").format(rows=rows, evicted=self.evicted), "neutral"
            else:
                text, tone = t("ref.recent.status.live").format(rows=rows), "neutral"
            empty = t("ref.recent.empty.live")
            if self.agent != AGENT_CONNECTED:
                text, tone = (t("ref.recent.status.stale") if rows else t("ref.recent.status.waiting")), "warning"
                empty = t("ref.recent.empty.waiting")
            return text, tone, empty
        state = self.session.state
        if state == SEARCH_ERROR:
            return (t("ref.recent.status.error").format(error=error_label(self.session.error)),
                    "critical", t("ref.recent.empty.error"))
        if state == SEARCH_PENDING:
            return t("ref.recent.status.loading"), "pending", t("ref.recent.empty.loading")
        if self.agent != AGENT_CONNECTED and state == SEARCH_IDLE:
            return t("ref.recent.status.waiting"), "warning", t("ref.recent.empty.waiting")
        if self.stale:
            return t("ref.recent.status.stale"), "warning", t("ref.recent.empty.waiting")
        if state == SEARCH_MORE:
            return t("ref.recent.status.more").format(rows=rows), "warning", t("ref.recent.empty.none")
        if state == SEARCH_BUDGET:
            return t("ref.recent.status.budget").format(rows=rows), "warning", t("ref.recent.empty.none")
        if state == SEARCH_COMPLETE:
            if self.session.refs_truncated:
                return (t("ref.recent.status.refs_limited").format(rows=rows, refs_limit=self.session.refs_limit),
                        "warning", t("ref.recent.empty.none"))
            return t("ref.recent.status.complete").format(rows=rows), "neutral", t("ref.recent.empty.none")
        return t("ref.recent.status.waiting"), "warning", t("ref.recent.empty.waiting")

    def _emit_status(self) -> None:
        self.status_changed.emit(*self.status())

    def _send(self, request: dict) -> bool:
        if self.closed:                 # B1-R3: retired UI work never sends
            return False
        try:
            return bool(self.client.send_command(request))
        except Exception:  # noqa: BLE001 — any client failure = "not sent", never a crash
            return False


# --- navigation to EXISTING Shield destinations ------------------------------------

# Stage A rail entry → attribute of the existing `MainWindow`. Entries absent
# here have no real destination and stay "not available".
NAV_DESTINATIONS = {
    "Events": "evidence_tab",
    "Explorer": "evidence_tab",
    "Timeline": "evidence_tab",      # the Investigation Timeline lives in Expert Evidence
    "Incidents": "incidents_tab",
    "Reports": "reports_tab",
    "Settings": "settings_tab",
    "About": "help_tab",
    "Search": "evidence_tab",        # its filter boxes are the search
    "Filters": "evidence_tab",
    "Forensics": "advanced_tab",     # forensic record search and cases (Security Center)
    "Alerts": "alerts_tab",          # top-bar bell (no rail entry)
}
CONNECT_WAIT_MS = 5000
# Every filter box of the evidence search; those not searched for are cleared.
SEARCH_FIELDS = ("kind", "source", "origin", "pid", "ip", "port", "incident_id", "alert_id", "event_id")


def search_field(text: str) -> tuple[str, str]:
    """(evidence filter, value) for the top-bar search text."""
    text = text.strip()
    name, separator, rest = text.partition(":")
    if separator and name.strip().lower() in SEARCH_FIELDS and rest.strip():
        return name.strip().lower(), rest.strip()
    try:
        return "ip", str(ipaddress.ip_address(text))
    except ValueError:
        return "kind", text


def _default_main_window_factory():
    """The existing Shield GUI window, unchanged. Imported lazily: the reference
    window must start (and show truthful states) even if this cannot be built."""
    from shield.ui.__main__ import MainWindow
    from shield.ui.theme import QSS

    window = MainWindow()
    # Scoped to that window: the approved reference window keeps its own look.
    window.setStyleSheet(QSS)
    return window


def embedded_pages(host):
    """The same existing pages, placed inside the Command Center (one window)."""
    from shield.ui.__main__ import MainWindow
    from shield.ui.theme import COMMAND_CENTER_STYLES

    pages = MainWindow()
    pages.embed(host, COMMAND_CENTER_STYLES)
    return pages


def _investigation_open(tab, target: str, key: str) -> bool:
    """True when the existing timeline already shows (or is loading) exactly
    this incident / this around-event view: a repeated click only reveals it.
    An idle, refused or failed one may be opened again (retry)."""
    model = getattr(getattr(tab, "timeline", None), "model", None)
    if model is None or not key or model.target != target:
        return False
    if target == TARGET_INCIDENT:
        same, session = model.incident_id == key, model.linked
    else:
        same, session = str((model.anchor or {}).get("event_id", "") or "") == key, model.nearby
    return bool(same) and session.state not in (SEARCH_IDLE, SEARCH_ERROR)


def _open_detail(tab, event_id: str) -> None:
    """The selected event in the existing Inspector, unless it is already the
    one shown or being fetched there (no duplicate detail request)."""
    detail = getattr(tab, "_detail", None)
    if not event_id or (detail is not None and detail.event_id == event_id
                        and detail.state in (DETAIL_PENDING, DETAIL_SHOWN)):
        return
    tab.open_event(event_id)


def _incident_outcome(tab, incident_id: str) -> str:
    """Notice after an incident handoff, from the existing investigation
    context (read-only). Query failures of the bounded search arrive later and
    are shown by the existing timeline status in that window."""
    name = display_value(incident_id)
    context = getattr(tab, "_context", None)
    if context is not None and getattr(context, "incident_id", None) == incident_id:
        if context.lookup_error:
            return t("ref.nav.incident_unreadable").format(incident=name, error=context.lookup_error)
        if context.refused:
            key = "ref.nav.incident_missing" if context.record is None else "ref.nav.incident_no_time"
            return t(key).format(incident=name)
    return t("ref.nav.opened_incident").format(incident=name)


class _ConnectionGate(QObject):
    """B1-R2: the ONLY receiver of one launched window's connection signal.

    One gate per window lifetime, created by the navigator (its parent) in the
    GUI thread, so Qt delivers every `connection_status` emission — including
    one emitted from another thread, which Qt queues — to this object in the
    GUI thread. The gate carries the identity the notification is checked
    against when it EXECUTES: the window generation it was made for and a weak
    reference to the exact client it subscribed to. It never derives the source
    from `sender()` or from the navigator's mutable current client, and it keeps
    no window, Store or client alive. Retiring the window retires the gate:
    a notification still sitting in Qt's queue then reaches a retired gate (or
    none, once `deleteLater` has run) and is dropped.
    """

    def __init__(self, navigator: "ShieldNavigator", client: Any, generation: int) -> None:
        super().__init__(navigator)
        self.generation = generation
        self.client = weakref.ref(client)
        self.retired = False
        self._navigator = weakref.ref(navigator)

    @Slot(bool)
    def on_status(self, connected: bool) -> None:
        navigator = self._navigator()
        if navigator is not None and not self.retired:
            navigator._on_gate_status(self, bool(connected))

    @Slot()
    def recheck(self) -> None:
        """Stage B2 (B1 race): the window's client may have reported "connected"
        while the window was still being built — before this gate subscribed —
        so that notification reached only the window itself. Posted to the GUI
        thread AFTER the subscription, this runs after any such earlier queued
        notification has updated the window's own state, and lets the navigator
        re-validate exactly like a notification of this lifetime would."""
        navigator = self._navigator()
        if navigator is not None and not self.retired:
            navigator._on_gate_recheck(self)


class ShieldNavigator(QObject):
    """Opens existing Shield screens on user request. Nothing is pre-built.

    Lifecycle (B1-R2 / B1-R3): the launched `MainWindow` owns its own client and
    Store and releases both in its `closeEvent`. Once it has closed (or been
    destroyed) it is RETIRED: its connection callback is disconnected, any
    queued navigation intent is dropped, and it is never shown again — the next
    request builds a fresh window with fresh resources. Closing the navigator
    itself is idempotent and refuses all later requests.
    """

    message = Signal(str)       # user-visible notice (failure / waiting)
    page_shown = Signal(str)    # attribute of the page now visible (every kind of navigation)

    def __init__(self, factory: Any = None, parent=None) -> None:
        super().__init__(parent)
        self._factory = factory or _default_main_window_factory
        self.window: Any = None
        self.closed = False
        self.retired_count = 0          # windows retired after closing (diagnostics/tests)
        self._token = 0                 # identifies the current window's lifetime
        self._client: Any = None        # the current window's client we subscribed to
        self._gate: _ConnectionGate | None = None   # that client's connection receiver
        self._close_seen = False
        self._queued: list = []
        # B2-R1: identity of the LATEST accepted navigation request. Each queued
        # action carries the intent it belongs to and runs only while that is
        # still the latest one.
        self._intent = 0
        self._wait = QTimer(self)
        self._wait.setSingleShot(True)
        self._wait.setInterval(CONNECT_WAIT_MS)
        self._wait.timeout.connect(self._give_up)

    def available(self, name: str) -> bool:
        return name in NAV_DESTINATIONS

    # --- window lifetime ---------------------------------------------------------

    def _main(self):
        if self.closed:
            return None
        self._retire_if_closed()
        if self.window is not None:
            return self.window
        try:
            window = self._factory()
        except (Exception, SystemExit) as exc:  # noqa: BLE001 — shown, never raised
            self.message.emit(t("ref.nav.failed").format(reason=str(exc) or type(exc).__name__))
            return None
        self._token += 1
        token = self._token
        self.window = window
        self._close_seen = False
        client = getattr(window, "client", None)
        if client is not None and hasattr(client, "connection_status"):
            gate = _ConnectionGate(self, client, token)
            client.connection_status.connect(gate.on_status)
            self._client, self._gate = client, gate
        window.installEventFilter(self)
        if hasattr(window, "destroyed"):
            window.destroyed.connect(lambda *_a, tok=token: self._on_destroyed(tok))
        return window

    def eventFilter(self, watched, event) -> bool:  # noqa: N802 — Qt name
        if watched is not self.window:
            return False
        kind = event.type()
        if kind == QEvent.Type.Close:
            # The window's own close handler runs AFTER this filter and may still
            # refuse the close: only note it here.
            self._close_seen = True
            QTimer.singleShot(0, self._retire_if_closed)       # fallback check
        elif kind == QEvent.Type.Hide and self._close_seen and not event.spontaneous():
            # B1-R2: Qt hides a widget only once its close has been ACCEPTED,
            # synchronously inside close(), right after the close handler (which
            # for MainWindow has already stopped its client and closed its
            # Store). Retire now — before close() returns and before any
            # connection callback can run a queued action. A refused close
            # sends no such Hide, so a refusing window keeps its state.
            self._retire_window()
        return False

    def _retire_if_closed(self) -> None:
        """Resolve an observed Close: retire unless the window is still open
        (a refused close). Safe to call at any time, any number of times."""
        window = self.window
        if window is None or not self._close_seen:
            return
        try:
            still_open = window.isVisible()
        except RuntimeError:                 # C++ object already deleted
            still_open = False
        if still_open:
            self._close_seen = False         # the close was refused
            return
        self._retire_window()

    def _on_destroyed(self, token: int) -> None:
        if token == self._token and self.window is not None:
            self._retire_window(deleted=True)

    def _retire_window(self, *, deleted: bool = False) -> None:
        window, self.window = self.window, None
        self._close_seen = False
        self._wait.stop()
        self._queued = []                    # intent belonged to that window
        client, self._client = self._client, None
        gate, self._gate = self._gate, None
        if gate is not None:
            gate.retired = True              # queued deliveries already posted are now inert
            if client is not None:
                try:
                    client.connection_status.disconnect(gate.on_status)
                except (RuntimeError, TypeError):
                    pass
            gate.deleteLater()               # also discards events still queued for it
        if window is not None and not deleted:
            try:
                window.removeEventFilter(self)
            except RuntimeError:
                pass
        self.retired_count += 1

    # --- navigation ------------------------------------------------------------------

    def _show_page(self, window, attr: str) -> bool:
        from shield.ui.__main__ import _locate_widget

        target = getattr(window, attr, None)
        location = _locate_widget(window.tabs, target) if target is not None else None
        if location is None:
            return False
        outer, inner = location
        window.tabs.setCurrentIndex(outer)
        section = window.tabs.widget(outer)
        if hasattr(section, "setCurrentIndex"):
            section.setCurrentIndex(inner)
        window.show()
        window.raise_()
        window.activateWindow()
        self.page_shown.emit(attr)
        return True

    def open_page(self, name: str) -> bool:
        attr = NAV_DESTINATIONS.get(name)
        if attr is None:
            return False
        window = self._main()
        if window is None or not self._show_page(window, attr):
            return False
        self._supersede()                    # B2-R1: newer navigation; nothing older may run later
        return True

    def open_event(self, event_id: str) -> bool:
        """Expert Evidence + its own Event Inspector request for this event."""
        event_id = str(event_id or "").strip()
        window = self._main() if event_id else None
        if window is None or not self._show_page(window, "evidence_tab"):
            return False
        self._when_connected(window, lambda: window.evidence_tab.open_event(event_id))
        return True

    def open_search(self, text: str) -> bool:
        """Top-bar search: the EXISTING evidence search, on what the text is.

        An IP address filters by address, `kind:x` / `source:x` / `pid:n` /
        `port:n` by that field, anything else by event kind. The evidence
        search has no free-text mode, and this does not pretend otherwise."""
        field, value = search_field(text)
        window = self._main() if value else None
        if window is None or not self._show_page(window, "evidence_tab"):
            return False
        self._when_connected(window, lambda: self._run_search(window, field, value))
        return True

    def _run_search(self, window, field: str, value: str) -> None:
        tab = window.evidence_tab
        for name in SEARCH_FIELDS:
            getattr(tab, f"_f_{name}").setText(value if name == field else "")
        tab.window_combo.setCurrentIndex(max(0, tab.window_combo.findData(86400)))
        tab.search()
        self.message.emit(t("ref.search.ran").format(field=field, value=display_value(value)))

    def open_incident(self, incident_id: str, event_id: str = "") -> bool:
        """Existing investigation path: incident timeline in Expert Evidence.

        Stage B2: the event the user started from (`event_id`) is opened in the
        same window's Event Inspector, a repeated request for the investigation
        already open there is not relaunched, and the outcome of the stored
        record read (not found / unreadable / no usable time) is reported."""
        incident_id = str(incident_id or "").strip()
        event_id = str(event_id or "").strip()
        window = self._main() if incident_id else None
        if window is None or not self._show_page(window, "evidence_tab"):
            return False
        self._when_connected(window, lambda: self._run_incident(window, incident_id, event_id))
        return True

    def open_around(self, event: dict) -> bool:
        """Stage B2: the EXISTING investigation timeline around one event (the
        verified detail record), plus that event in the same Inspector. An
        event without a usable occurrence time is refused here: no window is
        guessed and nothing is sent (the timeline itself refuses it too)."""
        anchor = dict(event) if isinstance(event, dict) else {}
        event_id = str(anchor.get("event_id", "") or "")
        if not event_id or time_state(anchor.get("ts")) != TIME_OK:
            self.message.emit(t("ref.nav.around_refused"))
            return False
        window = self._main()
        if window is None or not self._show_page(window, "evidence_tab"):
            return False
        self._when_connected(window, lambda: self._run_around(window, anchor, event_id))
        return True

    def open_catalog(self, kind: str, source: str = "") -> bool:
        """Stage B2: the EXISTING Dynamic Event Catalog, on this event type.

        The category is selected at once (UI only); the catalog's own "Show
        events" search runs once the window is connected. Values are passed
        verbatim — the catalog sends them without trimming (§9.3)."""
        kind = kind if isinstance(kind, str) else ""
        source = source if isinstance(source, str) else ""
        window = self._main() if kind else None
        if window is None or not self._show_page(window, "evidence_tab"):
            return False
        if self._select_catalog(window, kind, source) is None:
            self._supersede()               # B2-R1: still the newest navigation
            self.message.emit(t("ref.nav.catalog_not_listed").format(kind=display_value(kind)))
            return True                     # category shown; nothing to search
        self._when_connected(window, lambda: self._run_catalog(window, kind, source))
        return True

    # --- Stage B2 handoff steps (run on the CURRENT window only, see _on_gate_status) --

    @staticmethod
    def _select_catalog(window, kind: str, source: str) -> Any:
        """Select the catalog entry in the existing widgets; the entry or None.

        Exact `(kind, source)` when that window's catalog lists it, otherwise
        the `(kind, any source)` entry; None when the type is not listed (an
        unknown kind that window has not observed) — only its category is shown."""
        tab = window.evidence_tab
        tab.category_combo.setCurrentIndex(max(0, tab.category_combo.findData(category_of(kind))))
        entries = list(tab._kind_entries)
        candidates = ([CatalogEntry(kind, source)] if source else []) + [CatalogEntry(kind)]
        for entry in candidates:
            if entry in entries:
                tab.kind_combo.setCurrentIndex(entries.index(entry))
                return entry
        return None

    def _run_catalog(self, window, kind: str, source: str) -> None:
        entry = self._select_catalog(window, kind, source)
        if entry is None:
            self.message.emit(t("ref.nav.catalog_not_listed").format(kind=display_value(kind)))
            return
        window.evidence_tab.search_catalog_entry()
        if entry.source:
            text = t("ref.nav.catalog_exact").format(kind=display_value(kind), source=display_value(source))
        elif source:
            text = t("ref.nav.catalog_any_source").format(kind=display_value(kind), source=display_value(source))
        else:
            text = t("ref.nav.catalog_kind").format(kind=display_value(kind))
        self.message.emit(text)

    def _run_around(self, window, anchor: dict, event_id: str) -> None:
        tab = window.evidence_tab
        if _investigation_open(tab, TARGET_EVENT, event_id):
            tab.reveal_investigation()
            self.message.emit(t("ref.nav.already_open"))
            return
        opened = tab.timeline.open_around(anchor)
        _open_detail(tab, event_id)
        tab.reveal_investigation()
        self.message.emit(t("ref.nav.opened_around").format(event=display_value(event_id)) if opened
                          else t("ref.nav.around_refused"))

    def _run_incident(self, window, incident_id: str, event_id: str) -> None:
        tab = getattr(window, "evidence_tab", None)
        if _investigation_open(tab, TARGET_INCIDENT, incident_id):
            if tab is not None:
                _open_detail(tab, event_id)
                tab.reveal_investigation()
            self.message.emit(t("ref.nav.already_open"))
            return
        window.open_incident_timeline(incident_id)
        if tab is not None and event_id:
            _open_detail(tab, event_id)
        self.message.emit(_incident_outcome(tab, incident_id))

    def _supersede(self) -> int:
        """B2-R1: a newer navigation request was accepted. Any older pending
        intent is dropped and its wait stopped BEFORE the new one acts, so no
        queued notification, gate recheck or timeout can run, cancel or report
        it later. Work that already ran is not undone."""
        self._intent += 1
        self._queued = []
        self._wait.stop()
        return self._intent

    def _when_connected(self, window, action) -> None:
        # The existing window owns its own client; a request sent before it is
        # connected would fail as "not sent". Run once connected, or give up.
        intent = self._supersede()
        if getattr(window, "_connected", False):
            action()
            return
        # Stage B2: ONE pending intent — the latest request replaces an older
        # queued one, so an earlier click can never run after a newer one.
        self._queued = [(self._token, intent, action)]
        self.message.emit(t("ref.nav.waiting"))
        self._wait.start()
        if self._gate is not None:
            QMetaObject.invokeMethod(self._gate, "recheck", Qt.ConnectionType.QueuedConnection)

    def _gate_is_current(self, gate: _ConnectionGate) -> bool:
        """Every condition is checked when the notification EXECUTES."""
        return (not self.closed and not gate.retired and gate is self._gate
                and gate.generation == self._token and self.window is not None
                and self._client is not None and gate.client() is self._client)

    def _on_gate_recheck(self, gate: _ConnectionGate) -> None:
        # Only the CURRENT window's own connection state counts, and only for
        # the current gate: `_on_gate_status` re-checks gate identity,
        # generation, client, closure and the pending intent's owner.
        if self._gate_is_current(gate) and getattr(self.window, "_connected", False):
            self._on_gate_status(gate, True)

    def _on_gate_status(self, gate: _ConnectionGate, connected: bool) -> None:
        # B1-R2: the notification is identified by the gate that received it —
        # never by sender() (None after queued delivery) nor by the mutable
        # current client. Resolve an observed close first, then re-check.
        if not self._gate_is_current(gate):
            return                           # another lifetime: never touches this one
        self._retire_if_closed()
        if not self._gate_is_current(gate) or not connected or not self._queued:
            return
        if not getattr(self.window, "_connected", connected):
            return                           # the window itself is not connected
        self._wait.stop()
        queued, self._queued = self._queued, []
        for token, intent, action in queued:
            # Checked at execution: this lifetime's gate AND the latest intent.
            if token == gate.generation and intent == self._intent and self._gate_is_current(gate):
                action()

    def _give_up(self) -> None:
        if self._queued:
            self._queued = []
            self.message.emit(t("ref.nav.timeout"))

    def close(self) -> None:
        """Idempotent. Drops queued intent, detaches the callback this navigator
        owns, and closes the window it launched (which releases its own client
        and Store) unless that window already closed itself."""
        if self.closed:
            return
        self.closed = True
        self._wait.stop()
        self._queued = []
        self._retire_if_closed()             # an accepted close retires; a refused one stays open
        window = self.window
        if window is not None:               # still open: close the window we launched
            self._retire_window()
            try:
                window.close()
            except RuntimeError:              # already deleted
                pass
