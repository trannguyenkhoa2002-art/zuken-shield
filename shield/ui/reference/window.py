"""Reference-locked main window (Stage A visual prototype).

Composition and proportions follow the reference at 1536 × 1024 exactly (see
`tokens.GEOMETRY`). At other sizes the left rail and the right column keep their
reference widths, the centre column takes the extra width, and the globe takes
the extra height: the panels never move relative to each other.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor, QKeySequence, QPainter, QShortcut
from PySide6.QtWidgets import QLabel, QWidget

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


class ReferenceWindow(QWidget):
    def __init__(self, *, animate: bool = True) -> None:
        super().__init__()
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
        self.rail.unavailable.connect(self._unavailable)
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

    def _unavailable(self, name: str) -> None:
        """Destinations that the prototype does not have say so — nothing is faked."""
        self.toast.setText(f"{name} is not available in the Stage A visual prototype.")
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

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.fillRect(self.rect(), QColor(tk.BG))
        p.end()
