"""Reference-locked main window (Stage A visual prototype).

Composition and proportions follow the reference at 1536 × 1024 exactly (see
`tokens.GEOMETRY`). At other sizes the left rail and the right column keep their
reference widths, the centre column takes the extra width, and the globe takes
the extra height: the panels never move relative to each other.

Stage B1: `mode="live"` binds the approved widgets to the existing Shield IPC
through `live.LiveBinding` (Recent Events, Event Inspector, agent status) and
`live.ShieldNavigator` (existing Shield screens). Everything without an
authoritative source shows a truthful "not available" state instead of the
synthetic sample. `mode="synthetic"` (default) is the unchanged Stage A preview.
"""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QKeySequence, QPainter, QShortcut
from PySide6.QtWidgets import QLabel, QScrollArea, QWidget

from shield.ui.reference import synthetic
from shield.ui.reference import tokens as tk
from shield.ui.reference.globe import GlobeView
from shield.ui.reference.panels import (
    HealthPanel,
    InspectorPanel,
    NavRail,
    RecentEventsPanel,
    StatCard,
    TimelinePanel,
    TopBar,
    TopTypesPanel,
    font,
)


MODE_SYNTHETIC = "synthetic"
MODE_LIVE = "live"
# Page attribute → rail entry marked while it is shown. Several entries lead to the
# evidence page; the one that was clicked stays marked.
PAGE_RAIL = {"evidence_tab": "Explorer", "incidents_tab": "Incidents", "reports_tab": "Reports",
             "settings_tab": "Settings", "help_tab": "About", "advanced_tab": "Forensics"}


class ReferenceWindow(QWidget):
    def __init__(self, *, animate: bool = True, mode: str = MODE_SYNTHETIC, client=None,
                 navigator=None, agent_error: str = "") -> None:
        super().__init__()
        if mode not in (MODE_SYNTHETIC, MODE_LIVE):
            raise ValueError(f"unknown mode {mode!r}")
        self.mode = mode
        self.client = client
        self.binding: Any = None        # live.LiveBinding in live mode
        self.summary: Any = None        # summary.DashboardSummary in live mode
        self.navigator = navigator
        self.setWindowTitle("Zuken Shield — visual prototype (synthetic data)")
        self.setWindowFlag(Qt.WindowType.FramelessWindowHint, True)
        self.setMinimumSize(1280, 800)
        self.topbar = TopBar(self)
        self.rail = NavRail(self)
        self.cards = [StatCard(stat, self) for stat in synthetic.STATS]
        self.globe = GlobeView(self, animate=animate)
        self.recent = RecentEventsPanel(self)
        self.timeline = TimelinePanel(self)
        self.health = HealthPanel(self)
        self.inspector = InspectorPanel(self)
        self.top_types = TopTypesPanel(self)
        self.toast = QLabel(self)
        self.toast.setFont(font(13, 500))
        self.toast.setStyleSheet(f"color: {tk.TEXT}; background: #0b2533; border: 1px solid {tk.SKY};"
                                 " border-radius: 6px; padding: 8px 14px;")
        self.toast.hide()
        self._toast_timer = QTimer(self)
        self._toast_timer.setSingleShot(True)
        self._toast_timer.timeout.connect(self.toast.hide)
        self.pages: Any = None          # the Shield pages, built on first use (live mode)
        self.rail.unavailable.connect(self._unavailable)
        self.rail.home.connect(self._show_dashboard)
        for callout in self.globe.callouts:
            callout.activated.connect(lambda name: self._unavailable(f"{name} live details"))
        self.topbar.minimize_requested.connect(self.showMinimized)
        self.topbar.maximize_requested.connect(
            lambda: self.showNormal() if self.isMaximized() else self.showMaximized())
        self.topbar.close_requested.connect(self.close)
        self._search_shortcut = QShortcut(QKeySequence("Ctrl+K"), self)
        self._search_shortcut.activated.connect(self.topbar.search.setFocus)
        self.setTabOrder(self.topbar.search, self.rail.items["Overview"])
        # No caret blinking in the search box on start: focus begins on the rail.
        self.rail.items["Overview"].setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        QTimer.singleShot(0, self.setFocus)
        if mode == MODE_LIVE:
            self._bind_live(agent_error)

    # --- Stage B1 real-data mode ------------------------------------------------

    def _bind_live(self, agent_error: str) -> None:
        from shield.ui.i18n import t
        from shield.ui.reference.live import (
            AGENT_CONNECTING,
            AGENT_ERROR,
            AGENT_UNKNOWN,
            LiveBinding,
            ShieldNavigator,
            inspector_content,
        )

        self.setWindowTitle(t("ref.window.title_live"))
        self.toast.setTextFormat(Qt.TextFormat.PlainText)   # B1-R1: notices may carry error text
        self.topbar.set_marker_enabled(False)
        # The globe stays decorative. The approved callout cards remain as EMPTY,
        # non-interactive glass (Task 054, option B): their sample titles,
        # addresses and counts would imply real, geolocated events.
        self.globe.set_callouts_decorative()
        self.globe.setToolTip(t("ref.globe.decorative"))
        self.globe.setAccessibleName(t("ref.globe.decorative"))
        unavailable_tip = t("ref.metric.unavailable_tip")
        self._summary: dict | None = None
        self._paused: list | None = None      # paused scopes; None = the agent has not said
        self._agent_state = "unknown"
        self._show_summary(None)
        self.timeline.set_unavailable(t("ref.timeline.unavailable"), unavailable_tip)
        self.top_types.set_unavailable(t("ref.types.unavailable"), unavailable_tip)
        self.recent.set_live_mode(tab_tip=t("ref.recent.tab_unavailable"),
                                  toggle_tip=t("ref.recent.toggle_tip"),
                                  pause_tip=t("ref.recent.pause_unavailable"))
        self.inspector.set_live_mode(details_label=t("ref.inspector.details"),
                                     related_title=t("ref.inspector.related"),
                                     disabled_tip=t("ref.nav.unavailable").format(name="—"))
        self.inspector.show_content(inspector_content("idle", None))
        if self.navigator is None:
            self.navigator = ShieldNavigator(factory=self._build_pages, parent=self)
            self.navigator.page_shown.connect(self._on_page_shown)
        self.navigator.message.connect(self._notice)
        for name in self.rail.items:
            if name != "Overview":
                self.rail.set_item_tooltip(
                    name, t("ref.nav.full_app").format(name=name) if self.navigator.available(name)
                    else t("ref.nav.unavailable").format(name=name))
        self.topbar.gear.setToolTip(t("ref.nav.full_app").format(name="Settings"))
        self.topbar.bell.setToolTip(t("ref.nav.full_app").format(name=t("nav.alerts")))
        self.topbar.search.setToolTip(t("ref.search.tip"))
        self.topbar.search.setPlaceholderText(t("ref.search.placeholder"))
        self.topbar.search.setAccessibleName(t("ref.search.accessible"))
        self.topbar.search.returnPressed.connect(self._search)
        self.topbar.gear.clicked.connect(lambda: self._navigate("Settings"))
        self.topbar.bell.clicked.connect(lambda: self._navigate("Alerts"))

        binding = self.binding = LiveBinding(self.client if self.client is not None else _NoClient(), parent=self)
        binding.agent_changed.connect(self._on_agent)
        binding.rows_changed.connect(self.recent.set_rows)
        binding.status_changed.connect(self.recent.set_status)
        binding.detail_changed.connect(
            lambda state, event, error: self.inspector.show_content(inspector_content(state, event, error)))
        # Stage B2: the Timeline and Top Event Types panels follow the SAME
        # detail state (selection by event ID, stale replies already rejected).
        binding.detail_changed.connect(self._on_detail_b2)
        self.timeline.expand_btn.clicked.connect(self._open_around)
        self.top_types.activated.connect(self._open_catalog)
        self._on_detail_b2("idle", None, "")
        self.recent.row_selected.connect(binding.select)
        self.recent.more_requested.connect(binding.load_more)
        self.recent.toggle.toggled.connect(self._live_toggled)
        self.recent.pause_btn.clicked.connect(binding.toggle_pause)
        self.inspector.explorer_requested.connect(self._open_explorer)
        self.inspector.incident_requested.connect(self._open_incident)
        if agent_error or self.client is None:
            binding.set_agent_state(AGENT_ERROR, agent_error)
        else:
            binding.attach(self.client)
            binding.set_agent_state(AGENT_CONNECTING)
        if binding.agent == AGENT_UNKNOWN:
            binding.set_agent_state(AGENT_UNKNOWN)

    def _live_toggled(self, on: bool) -> None:
        from shield.ui.i18n import t

        self.binding.set_live(on)
        self.recent.pause_btn.setEnabled(on)
        self.recent.pause_btn.setToolTip(t("ref.recent.pause_tip") if on else t("ref.recent.pause_unavailable"))

    def _on_agent(self, state: str, detail: str) -> None:
        from shield.ui.i18n import t

        sub = detail if (state == "error" and detail) else t(f"ref.agent.{state}_sub") if state != "error" else ""
        if state == "connected" and self._paused is None and self.summary is not None:
            self.topbar.set_agent_state("unknown", t("ref.agent.connected"), t("ref.agent.monitoring_unknown"),
                                        t("ref.agent.tooltip"))
        elif state == "connected" and self._paused:
            # Connected but not watching must never look like normal operation.
            shown = "paused" if "passive" in self._paused else "paused_part"
            self.topbar.set_agent_state(shown, t(f"ref.agent.{shown}"), t("ref.agent.connected"), t("ref.agent.tooltip"))
        else:
            self.topbar.set_agent_state(state, t(f"ref.agent.{state}"), sub, t("ref.agent.tooltip"))
        self._agent_state = state
        self._show_health()

    def attach_summary(self, source) -> None:
        """Live counts for the cards (`summary.DashboardSummary`); retired with this window."""
        self.summary = source
        source.changed.connect(self._show_summary)
        source.monitoring.connect(self._on_monitoring)

    def _on_monitoring(self, paused) -> None:
        self._paused = paused
        self._on_agent(self.binding.agent, self.binding.agent_detail)

    def _show_summary(self, data) -> None:
        """Cards from the agent's counts; an item without a number stays unavailable."""
        from shield.ui.i18n import t

        self._summary = data if isinstance(data, dict) else None
        counts = self._summary or {}
        opened = counts.get("incidents_open")
        captions = (("events", t("ref.metric.today")), ("alerts", t("ref.metric.today")),
                    ("incidents_total", t("ref.metric.open").format(count=opened)))
        for card, (key, caption) in zip(self.cards, captions, strict=True):
            value = counts.get(key)
            if isinstance(value, int) and (key != "incidents_total" or isinstance(opened, int)):
                card.set_measured(f"{value:,}", caption, t(f"ref.metric.{key}_tip"))
            else:
                card.set_unavailable(t("ref.metric.unavailable"), t("ref.metric.unavailable_tip"))
        self._show_health()

    def _show_health(self) -> None:
        from shield.ui.i18n import t

        state = self._agent_state
        database = (self._summary or {}).get("database")
        database = database if database in ("healthy", "failed") else "unknown"
        colours = {"connected": "#2fe3c6", "disconnected": "#f4615f", "error": "#f4615f"}
        agent_tip = {"connected": t("ref.health.agent.connected")}.get(
            state, t("ref.health.agent.down") if state in ("disconnected", "error") else t("ref.health.agent.unknown"))
        self.health.set_live(
            [colours.get(state, ""), {"healthy": "#2fe3c6", "unknown": ""}.get(database, "#f4615f"), "", "#2fe3c6"],
            [agent_tip, t(f"ref.health.database.{database}"),
             t("ref.health.unknown_item").format(name="Audit"), t("ref.health.ui_running")],
            t("ref.health.unmeasured"))

    def _navigate(self, name: str) -> None:
        from shield.ui.i18n import t

        if self.navigator is not None and self.navigator.available(name):
            if self.navigator.open_page(name) and self.pages is not None:
                if name in self.rail.items:
                    self.rail.set_current(name)
                if name == "Timeline":
                    self.pages.evidence_tab.reveal_investigation()
        else:
            self._notice(t("ref.nav.unavailable").format(name=name))

    # --- the Shield pages inside this window ------------------------------------------

    def _build_pages(self):
        """All existing Shield pages, placed where the dashboard is. One window."""
        from shield.ui.reference.live import embedded_pages

        self.pages = pages = embedded_pages(self)
        self._place_pages()
        pages.tabs.currentChanged.connect(self._sync_rail)
        for section in pages._section_tabs:
            section.currentChanged.connect(self._sync_rail)
        return pages

    def _dashboard(self) -> list[QWidget]:
        return [*self.cards, self.globe, self.recent, self.timeline, self.health, self.inspector, self.top_types]

    def _on_page_shown(self, _attr: str) -> None:
        for widget in self._dashboard():     # hidden, so the globe stops drawing too
            widget.hide()
        area = self.pages.current_page()     # from its top, not where an earlier visit scrolled to
        while area is not None and not isinstance(area, QScrollArea):
            area = area.parentWidget()
        if area is not None:
            area.verticalScrollBar().setValue(0)
        self._sync_rail()
        self.toast.raise_()

    def _show_dashboard(self) -> None:
        if self.pages is None or not self.pages.isVisible():
            return
        self.pages.hide()
        for widget in self._dashboard():
            widget.show()
        self.globe.lower()
        self.rail.set_current("Overview")

    def _sync_rail(self, _index: int = 0) -> None:
        if self.pages is None or self.pages.isHidden():
            return
        page = self.pages.current_page()
        attr = next((a for a in PAGE_RAIL if getattr(self.pages, a) is page), "")
        if attr == "evidence_tab" and self.rail.current in ("Events", "Timeline", "Search", "Filters"):
            return
        self.rail.set_current(PAGE_RAIL.get(attr, ""))

    def _place_pages(self) -> None:
        if self.pages is not None:
            self.pages.setGeometry(228, 90, self.width() - 228 - 17, self.height() - 90 - 17)

    def _search(self) -> None:
        text = self.topbar.search.text().strip()
        if text and self.navigator is not None:
            self.navigator.open_search(text)

    def _open_explorer(self, event_id: str) -> None:
        if self.navigator is not None:
            self.navigator.open_event(event_id)

    def _open_incident(self, incident_id: str) -> None:
        if self.navigator is not None:
            # The event the link was shown for (same content dict as the link).
            event_id = getattr(self.inspector, "_link_targets", {}).get("explorer", "")
            self.navigator.open_incident(incident_id, event_id)

    # --- Stage B2: investigation handoffs -----------------------------------------

    def _on_detail_b2(self, state: str, event, error: str) -> None:
        from shield.ui.reference.live import catalog_content, timeline_content

        timeline = timeline_content(state, event, error)
        self._around_anchor = timeline["anchor"]
        self.timeline.set_live_state(timeline["text"], timeline["enabled"], timeline["tip"])
        catalog = catalog_content(state, event)
        self._catalog_target = catalog["target"]
        self.top_types.set_live_state(catalog["text"], catalog["enabled"], catalog["tip"])

    def _open_around(self) -> None:
        anchor = getattr(self, "_around_anchor", None)
        if self.navigator is not None and anchor is not None:
            self.navigator.open_around(anchor)

    def _open_catalog(self) -> None:
        target = getattr(self, "_catalog_target", None)
        if self.navigator is not None and target is not None:
            self.navigator.open_catalog(*target)

    def closeEvent(self, event) -> None:  # noqa: N802
        """B1-R3: retire dashboard work BEFORE stopping owned clients, once.
        Order: binding (timers, pending selection/detail/search, owned signal
        subscriptions, later sends) → navigator (queued intent, launched
        window) → this window's client. Repeated close is harmless."""
        if not getattr(self, "_retired", False):
            self._retired = True
            if self.binding is not None:
                self.binding.retire()
            if self.summary is not None:
                self.summary.retire()
            if self.navigator is not None and hasattr(self.navigator, "close"):
                self.navigator.close()
            if self.client is not None and hasattr(self.client, "stop"):
                self.client.stop()
        super().closeEvent(event)

    def _unavailable(self, name: str) -> None:
        """Destinations that the prototype does not have say so — nothing is faked."""
        if self.mode == MODE_LIVE:
            self._navigate(name)
            return
        self._notice(f"{name} is not available in the Stage A visual prototype.")

    def _notice(self, text: str) -> None:
        self.toast.setText(text)
        self.toast.adjustSize()
        self.toast.move((self.width() - self.toast.width()) // 2, 86)
        self.toast.show()
        self.toast.raise_()
        self._toast_timer.start(2600)

    def resizeEvent(self, _event) -> None:  # noqa: N802
        w, h = self.width(), self.height()
        g = tk.GEOMETRY
        self.topbar.setGeometry(0, 0, w, 77)
        right_x = w - (tk.REF_W - g["health"][0])
        right_w = g["health"][2]
        self.rail.setGeometry(12, 90, 203, h - 90 - 17)
        cx0, cx1 = 228, right_x - 15                 # centre column (1156 at 1536)
        cw = cx1 - cx0
        # cards: reference widths 286/303/304 with 12/13 gaps, scaled to the centre width
        card_x = [238, 536, 852]
        card_w = [286, 303, 304]
        scale = (cw - 10) / (1156 - 238)
        for card, x, cwidth in zip(self.cards, card_x, card_w, strict=True):
            card.setGeometry(int(238 + (x - 238) * scale), 90, int(cwidth * scale), 107)
        timeline_h, recent_h = 202, 235
        timeline_y = h - 27 - timeline_h
        recent_y = timeline_y - 10 - recent_h
        self.timeline.setGeometry(cx0, timeline_y, cw, timeline_h)
        self.recent.setGeometry(cx0, recent_y, cw, recent_h)
        self.globe.setGeometry(cx0, 197, cw, recent_y - 197)
        self.globe.lower()
        self.health.setGeometry(right_x, 90, right_w, 147)
        types_h = 184
        types_y = h - 21 - types_h
        self.top_types.setGeometry(right_x, types_y, right_w, types_h)
        self.inspector.setGeometry(right_x, 249, right_w, types_y - 9 - 249)
        self._place_pages()

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(tk.BG))
        p.end()


class _NoClient:
    """Stand-in when no IPC client could be created: every send is "not sent"."""

    def send_command(self, _msg: dict) -> bool:
        return False
