"""Panels of the reference-locked layout: real Qt widgets, custom painted where
the reference needs precise decoration (sparklines, ring, donut, timeline).

Data comes only from `synthetic` in Stage A. No module here imports the agent,
the Store, the IPC client or anything that touches the network or disk (apart
from the bundled decorative image).
"""

from __future__ import annotations

import random
from pathlib import Path

from PySide6.QtCore import (
    QAbstractTableModel,
    QModelIndex,
    QPointF,
    QRectF,
    QSize,
    Qt,
    Signal,
)
from PySide6.QtGui import Qt as GQt  # noqa: N814 — Qt namespace of QtGui (mightBeRichText)
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QFontMetrics,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QToolButton,
    QWidget,
)

from shield.ui.reference import synthetic
from shield.ui.reference import tokens as tk
from shield.ui.reference.icons import icon_pixmap, paint_icon, qicon

ASSETS = Path(__file__).resolve().parent / "assets"
COLOR = {"orange": tk.ORANGE, "cyan": tk.CYAN, "blue": tk.BLUE, "red": tk.RED,
         "purple": tk.PURPLE, "green": tk.GREEN, "slate": "#7c86c4"}


# Text colour of a truthful state line (Stage B1). Colour is never the only
# signal: every state also has its own wording.
TONE_COLOR = {"neutral": tk.TEXT_DIM, "pending": tk.SKY, "warning": tk.AMBER,
              "critical": tk.RED, "ok": tk.CYAN_BRIGHT}
AGENT_COLOR = {"connected": tk.CYAN_BRIGHT, "connecting": tk.AMBER, "disconnected": tk.RED,
               "error": tk.RED, "unknown": tk.TEXT_DIM, "paused": tk.AMBER, "paused_part": tk.AMBER}


def plain(widget: QLabel) -> QLabel:
    """B1-R1: render a label's text LITERALLY. Qt's default AutoText would
    interpret evidence such as `<b>RAW</b>` as markup and hide the tags."""
    widget.setTextFormat(Qt.TextFormat.PlainText)
    return widget


def plain_tip(text: str) -> str:
    """B1-R1: tooltip text shown literally. Qt renders a tooltip as rich text
    when it *looks* like HTML, so such text is converted (escaped) first; text
    that cannot be mistaken for markup is returned unchanged."""
    text = str(text or "")
    if GQt.mightBeRichText(text):
        return GQt.convertFromPlainText(text, Qt.WhiteSpaceMode.WhiteSpacePre)
    return text


def _escape(text: str) -> str:
    """Plain text for a rich-text label (link labels only)."""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def font(size: float, weight: int = 400, family: str = tk.FONT, spacing: float = 0.0) -> QFont:
    f = QFont(family)
    f.setPixelSize(round(size))
    f.setWeight(QFont.Weight(weight))
    if spacing:
        f.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, spacing)
    f.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    return f


def label(text: str, size: float, color: str, weight: int = 400, spacing: float = 0.0,
          parent: QWidget | None = None) -> QLabel:
    lab = QLabel(text, parent)
    lab.setFont(font(size, weight, spacing=spacing))
    lab.setStyleSheet(f"color: {color}; background: transparent;")
    return lab


class Panel(QFrame):
    """Rounded dark panel with the reference's hairline border and faint top sheen."""

    def __init__(self, parent: QWidget | None = None, radius: float = 8.0,
                 tint: str | None = None) -> None:
        super().__init__(parent)
        self.radius = radius
        self.tint = tint
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        grad = QLinearGradient(0, 0, 0, self.height())
        grad.setColorAt(0, QColor("#051522"))
        grad.setColorAt(1, QColor("#020d18"))
        p.setBrush(grad)
        p.setPen(QPen(QColor(tk.PANEL_BORDER), 1))
        p.drawRoundedRect(rect, self.radius, self.radius)
        if self.tint:
            glow = QRadialGradient(QPointF(self.width() * 0.25, 0), self.width() * 0.8)
            glow.setColorAt(0, tk.qc(self.tint, 26))
            glow.setColorAt(1, tk.qc(self.tint, 0))
            p.setBrush(glow)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(rect, self.radius, self.radius)
        self.paint_content(p)
        p.end()

    def paint_content(self, p: QPainter) -> None:
        """Subclasses draw decoration here (below child widgets)."""


def panel_title(text: str, parent: QWidget) -> QLabel:
    return label(text, 14.5, tk.TITLE, 600, 0.6, parent)


def icon_button(name: str, parent: QWidget, size: int = 18, color: str = tk.TEXT_DIM,
                tip: str = "") -> QToolButton:
    btn = QToolButton(parent)
    btn.setIcon(qicon(name, color, size))
    btn.setIconSize(QSize(size, size))
    btn.setAutoRaise(True)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    btn.setStyleSheet("QToolButton { border: none; background: transparent; padding: 2px; }"
                      "QToolButton:hover { background: rgba(80,160,200,30); border-radius: 4px; }"
                      f"QToolButton:focus {{ border: 1px solid {tk.SKY}; border-radius: 4px; }}")
    if tip:
        btn.setToolTip(tip)
        btn.setAccessibleName(tip)
    return btn


# --- top bar -----------------------------------------------------------------


class Logo(QWidget):
    """Shield mark: faceted cyan shield with an inner stylised Z."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(48, 52)
        self._mark = QPixmap(str(ASSETS / "brand_shield.png"))

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if not self._mark.isNull():
            p.drawPixmap(QRectF(3, 2, 44, 50), self._mark, QRectF(self._mark.rect()))
            p.end()
            return
        w, h = self.width(), self.height()
        shield = QPainterPath()
        shield.moveTo(w * 0.5, 2)
        shield.lineTo(w - 3, h * 0.17)
        shield.cubicTo(w - 3, h * 0.62, w * 0.78, h * 0.86, w * 0.5, h - 2)
        shield.cubicTo(w * 0.22, h * 0.86, 3, h * 0.62, 3, h * 0.17)
        shield.closeSubpath()
        glow = QRadialGradient(QPointF(w / 2, h / 2), w * 0.7)
        glow.setColorAt(0, tk.qc("#25e0d0", 60))
        glow.setColorAt(1, tk.qc("#25e0d0", 0))
        p.fillRect(self.rect(), glow)
        p.setPen(QPen(QColor("#38e6d6"), 2.4))
        p.setBrush(QColor("#062a33"))
        p.drawPath(shield)
        inner = QPainterPath()
        inner.moveTo(w * 0.5, 8)
        inner.lineTo(w - 9, h * 0.22)
        inner.cubicTo(w - 9, h * 0.6, w * 0.72, h * 0.8, w * 0.5, h - 9)
        inner.cubicTo(w * 0.28, h * 0.8, 9, h * 0.6, 9, h * 0.22)
        inner.closeSubpath()
        grad = QLinearGradient(0, 0, w, h)
        grad.setColorAt(0, QColor("#58f5e4"))
        grad.setColorAt(1, QColor("#0b9fa5"))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(grad)
        p.drawPath(inner)
        mark = QPainterPath()   # stylised Z / bird facet
        mark.moveTo(w * 0.30, h * 0.30)
        mark.lineTo(w * 0.72, h * 0.30)
        mark.lineTo(w * 0.42, h * 0.58)
        mark.lineTo(w * 0.70, h * 0.58)
        mark.lineTo(w * 0.52, h * 0.74)
        mark.lineTo(w * 0.30, h * 0.66)
        mark.lineTo(w * 0.52, h * 0.44)
        mark.lineTo(w * 0.34, h * 0.44)
        mark.closeSubpath()
        p.setBrush(QColor("#03222a"))
        p.drawPath(mark)
        p.end()


class SearchField(QLineEdit):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setPlaceholderText("Search events, process, path, IP, user ...")
        self.setFont(font(14.5))
        self.setTextMargins(31, 0, 84, 0)
        self.setAccessibleName("Search (prototype: not connected to data)")
        self.setStyleSheet(
            f"QLineEdit {{ background: {tk.FIELD}; color: {tk.TEXT}; border: 1px solid #1c4655;"
            f" border-radius: 20px; padding: 0 14px; selection-background-color: #12506a; }}"
            f"QLineEdit:focus {{ border-color: {tk.CYAN}; }}")

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        h = self.height()
        paint_icon(p, "search", "#b7c8d6", QRectF(15, h / 2 - 11, 22, 22), 1.9)
        chip = QRectF(self.width() - 78, h / 2 - 13, 64, 26)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#0c2230"))
        p.drawRoundedRect(chip, 6, 6)
        p.setPen(QColor(tk.TEXT_DIM))
        p.setFont(font(12.5))
        p.drawText(chip, Qt.AlignmentFlag.AlignCenter, "Ctrl + K")
        p.end()


class TopBar(QWidget):
    minimize_requested = Signal()
    maximize_requested = Signal()
    close_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedHeight(77)
        self._drag = None
        self.logo = Logo(self)
        self.brand = label("ZUKEN SHIELD", 26, "#f2f7fb", 600, 1.9, self)
        self.subtitle = label("FORENSIC INSIGHT • TRUSTED EVIDENCE", 11, "#93a9bb", 500, 0.85, self)
        self.search = SearchField(self)
        self.marker = label("SYNTHETIC\nPREVIEW DATA", 10, tk.AMBER, 700, 0.8, self)
        self.marker.setToolTip("Stage A visual prototype: every value on this screen is synthetic.")
        self.agent_dot = QWidget(self)
        self.agent_dot.setFixedSize(12, 12)
        self.agent_dot.setStyleSheet(f"background: {tk.CYAN_BRIGHT}; border-radius: 6px;")
        self.agent_title = label("Agent Connected", 12.5, tk.CYAN_BRIGHT, 500, 0, self)
        self.agent_sub = label("localhost:3030", 12, tk.TEXT_DIM, 400, 0, self)
        self.bell = icon_button("bell", self, 22, "#c4d3df", "Notifications (prototype)")
        self.gear = icon_button("settings", self, 22, "#c4d3df", "Settings (prototype)")
        self.min_btn = icon_button("minimize", self, 20, "#c4d3df", "Minimize")
        self.max_btn = icon_button("maximize", self, 18, "#c4d3df", "Maximize")
        self.close_btn = icon_button("close", self, 20, "#c4d3df", "Close")
        self.min_btn.clicked.connect(self.minimize_requested)
        self.max_btn.clicked.connect(self.maximize_requested)
        self.close_btn.clicked.connect(self.close_requested)
        self._marker_enabled = True

    def set_marker_enabled(self, enabled: bool) -> None:
        """The SYNTHETIC marker belongs to synthetic mode only (Stage B1)."""
        self._marker_enabled = enabled
        if not enabled:
            self.marker.hide()

    def set_agent_state(self, state: str, title: str, sub: str, tooltip: str = "") -> None:
        """Truthful agent connectivity (Stage B1) — never a security verdict."""
        colour = AGENT_COLOR.get(state, tk.TEXT_DIM)
        self.agent_dot.setStyleSheet(f"background: {colour}; border-radius: 6px;")
        plain(self.agent_title)
        plain(self.agent_sub)        # may carry an error reason
        # 11 px: the scope text ("Dashboard queries only") must fit before the bell.
        self.agent_sub.setFont(font(11))
        self.agent_title.setText(title)
        self.agent_title.setStyleSheet(f"color: {colour}; background: transparent;")
        self.agent_sub.setText(sub)
        for widget in (self.agent_dot, self.agent_title, self.agent_sub):
            widget.setToolTip(plain_tip(tooltip))
        self.agent_title.setAccessibleName(f"{title}. {sub}")

    def resizeEvent(self, _event) -> None:  # noqa: N802
        w = self.width()
        sx = w / tk.REF_W
        self.logo.move(23, 13)
        self.brand.setGeometry(94, 16, 300, 36)
        self.subtitle.setGeometry(95, 51, 320, 16)
        # search keeps its reference width and centre proportionally
        sw = int(569 * max(1.0, sx * 0.95))
        sx0 = int(415 * sx) if sx > 1 else 415
        right = w - tk.REF_W
        # Narrower than the reference: the search box ends before the agent status.
        self.search.setGeometry(sx0, 19, min(sw, 1127 + right - 16 - sx0), 42)
        self.marker.adjustSize()
        self.marker.move(sx0 + sw + 20, 40 - self.marker.height() // 2)
        self.agent_dot.move(1127 + right, 32)
        self.agent_title.setGeometry(1151 + right, 22, 140, 18)
        self.agent_sub.setGeometry(1151 + right, 40, 140, 17)
        self.bell.setGeometry(1282 + right, 24, 28, 28)
        self.gear.setGeometry(1329 + right, 24, 28, 28)
        self.min_btn.setGeometry(1398 + right, 24, 28, 28)
        self.max_btn.setGeometry(1441 + right, 24, 28, 28)
        self.close_btn.setGeometry(1484 + right, 24, 28, 28)
        hidden = self.marker.geometry().right() > 1120 + right
        self.marker.setVisible(self._marker_enabled and not hidden)

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        grad = QLinearGradient(0, 0, 0, self.height())
        grad.setColorAt(0, QColor("#020c18"))
        grad.setColorAt(1, QColor("#010a14"))
        p.fillRect(self.rect(), grad)
        p.setPen(QPen(QColor("#0b2232"), 1))
        p.drawLine(0, self.height() - 1, self.width(), self.height() - 1)
        x = 1380 + self.width() - tk.REF_W
        p.setPen(QPen(QColor("#1b3445"), 1))
        p.drawLine(x, 20, x, 58)
        p.end()

    # frameless window drag
    def mousePressEvent(self, event) -> None:  # noqa: N802
        if event.button() == Qt.MouseButton.LeftButton:
            # The window system moves the window: Wayland ignores move() from the client.
            handle = self.window().windowHandle()
            if handle is not None and not self.window().isMaximized() and handle.startSystemMove():
                return
            self._drag = event.globalPosition().toPoint() - self.window().frameGeometry().topLeft()

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        if self._drag is not None and not self.window().isMaximized():
            self.window().move(event.globalPosition().toPoint() - self._drag)

    def mouseReleaseEvent(self, _event) -> None:  # noqa: N802
        self._drag = None

    def mouseDoubleClickEvent(self, _event) -> None:  # noqa: N802
        self.maximize_requested.emit()


# --- navigation rail -----------------------------------------------------------

NAV = (
    ("Overview", "home", None), ("Events", "events", None), ("Incidents", "incidents", None),
    ("Timeline", "timeline", None), ("Forensics", "forensics", None),
    ("Explorer", "explorer", None), ("Reports", "reports", None),
    ("ANALYSIS", None, "section"), ("Search", "search", None), ("Filters", "filters", None),
    ("Indicators", "indicators", None),
    ("CONFIGURATION", None, "section"), ("Settings", "settings", None), ("About", "about", None),
)
NAV_Y = {"Overview": 126, "Events": 169, "Incidents": 209, "Timeline": 249, "Forensics": 290,
         "Explorer": 330, "Reports": 371, "ANALYSIS": 416, "Search": 457, "Filters": 497,
         "Indicators": 537, "CONFIGURATION": 581, "Settings": 619, "About": 660}


class NavItem(QPushButton):
    def __init__(self, text: str, icon: str, parent: QWidget) -> None:
        super().__init__(parent)
        self.text_ = text
        self.icon_ = icon
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAccessibleName(text)
        self.setFixedHeight(42)

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect())
        active = self.isChecked()
        if active:
            grad = QLinearGradient(0, 0, r.width(), 0)
            grad.setColorAt(0, QColor("#0b3240"))
            grad.setColorAt(1, QColor("#081d2a"))
            p.setBrush(grad)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(r.adjusted(0, 0, -1, 0), 6, 6)
            p.setBrush(QColor(tk.CYAN_BRIGHT))
            p.drawRoundedRect(QRectF(0, 2, 3, r.height() - 4), 1.5, 1.5)
        elif self.underMouse():
            p.setBrush(tk.qc("#0b2533", 160))
            p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(r.adjusted(0, 0, -1, 0), 6, 6)
        if self.hasFocus():
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(QColor(tk.SKY), 1))
            p.drawRoundedRect(r.adjusted(0.5, 0.5, -1.5, -0.5), 6, 6)
        colour = "#ffffff" if active else "#c6d4df"
        icon_colour = tk.CYAN_BRIGHT if active else "#d3dee8"
        paint_icon(p, self.icon_, icon_colour, QRectF(19, r.height() / 2 - 11, 22, 22), 1.9)
        p.setPen(QColor(colour))
        p.setFont(font(15, 500 if active else 400))
        p.drawText(QRectF(65, 0, r.width() - 65, r.height()),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, self.text_)
        p.end()


class NavRail(Panel):
    """Tall left rail. Only Overview exists in the Stage A prototype; every other
    destination says so instead of pretending to open something."""

    unavailable = Signal(str)
    home = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=10)
        self.current = "Overview"
        self.items: dict[str, NavItem] = {}
        self.sections: list[QLabel] = []
        for text, icon, kind in NAV:
            if kind == "section":
                lab = label(text, 11.5, "#7b90a3", 500, 0.9, self)
                lab.setObjectName(text)
                self.sections.append(lab)
                continue
            item = NavItem(text, icon or "home", self)
            item.clicked.connect(lambda _c=False, t=text: self._clicked(t))
            if text != "Overview":
                item.setToolTip(f"{text}: not available in the Stage A visual prototype")
            self.items[text] = item
        self.items["Overview"].setChecked(True)
        self._art = QPixmap(str(ASSETS / "rail_mountains.png"))
        self.motto = [label(word, 15.5, "#8fa6b8", 400, 3.2, self)
                      for word in ("TRACE", "INVESTIGATE", "VERIFY")]

    def set_item_tooltip(self, name: str, tooltip: str) -> None:
        if name in self.items:
            self.items[name].setToolTip(tooltip)

    def _clicked(self, text: str) -> None:
        self.set_current(self.current)       # a click alone changes nothing: the page does
        if text != "Overview":
            self.unavailable.emit(text)
        else:
            self.home.emit()

    def set_current(self, name: str) -> None:
        """Mark the page shown now; "" when it has no entry of its own."""
        self.current = name
        for key, item in self.items.items():
            item.setChecked(key == name)

    def resizeEvent(self, _event) -> None:  # noqa: N802
        top = tk.GEOMETRY["rail"][1]
        for text, item in self.items.items():
            cy = NAV_Y[text] - top
            item.setGeometry(1, cy - 21, self.width() - 9, 42)
        for lab in self.sections:
            lab.setGeometry(18, NAV_Y[lab.objectName()] - top - 9, 180, 18)
        bottom = self.height()
        for i, lab in enumerate(self.motto):
            lab.setGeometry(29, bottom - 88 + i * 22, 180, 22)

    def paint_content(self, p: QPainter) -> None:
        if not self._art.isNull():
            h = self.height()
            target = QRectF(1, h - 321, self.width() - 2, 230)
            p.drawPixmap(target, self._art, QRectF(self._art.rect()))
            fade = QLinearGradient(0, target.top(), 0, target.top() + 60)
            fade.setColorAt(0, QColor("#030f1b"))
            fade.setColorAt(1, tk.qc("#030f1b", 0))
            p.fillRect(QRectF(target.left(), target.top(), target.width(), 60), fade)
            low = QLinearGradient(0, target.bottom() - 40, 0, h)
            low.setColorAt(0, tk.qc("#020d18", 0))
            low.setColorAt(1, QColor("#020b15"))
            p.fillRect(QRectF(1, target.bottom() - 40, self.width() - 2, h - target.bottom() + 39), low)
        p.setPen(QPen(QColor("#2a4252"), 1.2))
        p.drawLine(QPointF(17, self.height() - 86), QPointF(17, self.height() - 22))


# --- statistic cards --------------------------------------------------------------


class StatCard(Panel):
    def __init__(self, stat: synthetic.Stat, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=7, tint=COLOR[stat.accent])
        self.stat = stat
        self.setAccessibleName(f"{stat.title}: {stat.value} (synthetic)")
        self._unavailable: str | None = None
        self._measured = "—"

    def set_measured(self, value: str, caption: str, tooltip: str) -> None:
        """A number counted by the agent. No trend and no bars: neither is measured."""
        self.set_unavailable(caption, tooltip)
        self._measured = value
        self.setAccessibleName(f"{self.stat.title}: {value}, {caption}")

    def set_unavailable(self, caption: str, tooltip: str) -> None:
        """Stage B1: no authoritative source yet → "—" and a caption, never a
        sample number and never a zero."""
        self._unavailable = caption
        self._measured = "—"
        self.setToolTip(tooltip)
        self.setAccessibleName(f"{self.stat.title}: {caption}")
        self.update()

    def paint_content(self, p: QPainter) -> None:
        if self._unavailable is not None:
            self._paint_unavailable(p)
            return
        st, col = self.stat, COLOR[self.stat.accent]
        h = self.height()
        # icon tile
        tile = QRectF(20, 23, 36, 36)
        p.setPen(Qt.PenStyle.NoPen)
        if st.accent == "red":
            p.setBrush(tk.qc("#5a2017"))
            p.drawEllipse(tile)
        else:
            p.setBrush(tk.qc(col, 45))
            p.drawEllipse(tile)
        paint_icon(p, st.icon, "#ff6b5a" if st.accent == "red" else col, tile.adjusted(7, 7, -7, -7), 2.0)
        p.setPen(QColor(tk.TEXT_SOFT))
        p.setFont(font(14.5, 400))
        p.drawText(QRectF(75, 14, 200, 22), Qt.AlignmentFlag.AlignVCenter, st.title)
        value_col = "#ff8a6a" if st.accent == "red" else "#f2f7fb"
        p.setPen(QColor(value_col))
        p.setFont(font(28, 600))
        fm = QFontMetrics(p.font())
        p.drawText(QRectF(75, 35, 220, 40), Qt.AlignmentFlag.AlignVCenter, st.value)
        vx = 75 + fm.horizontalAdvance(st.value)
        delta_col = {"cyan": tk.CYAN_BRIGHT, "red": "#ff7a63", "blue": "#7fb4ff"}[st.accent]
        dx = vx + (62 if st.accent == "cyan" else 22)
        paint_icon(p, "arrow_up", delta_col, QRectF(dx, 49, 14, 14), 2.2)
        p.setPen(QColor(delta_col))
        p.setFont(font(13.5, 500))
        p.drawText(QRectF(dx + 16, 44, 100, 24), Qt.AlignmentFlag.AlignVCenter, st.delta)
        # sparkline bars
        bars = st.bars
        right = self.width() - 16
        compact = st.accent == "cyan"      # events card: low, fine bars under the delta
        bw, gap = (1.4, 1.8) if compact else (1.8, 1.5)
        x0 = right - len(bars) * (bw + gap)
        base = h - (9 if compact else 17)
        top_h = 26 if compact else 70
        p.setPen(Qt.PenStyle.NoPen)
        for i, v in enumerate(bars):
            bh = max(3.0, v * top_h)
            x = x0 + i * (bw + gap)
            grad = QLinearGradient(0, base - bh, 0, base)
            grad.setColorAt(0, tk.qc(col, 255))
            grad.setColorAt(1, tk.qc(col, 70))
            p.setBrush(grad)
            p.drawRect(QRectF(x, base - bh, bw, bh))
        glow = QLinearGradient(0, base - 30, 0, base)
        glow.setColorAt(0, tk.qc(col, 0))
        glow.setColorAt(1, tk.qc(col, 12))
        p.fillRect(QRectF(x0 - 30, base - 30, right - x0 + 30, 30), glow)


    def _value_size(self) -> int:
        """28 px, smaller only when a long number would be cut off: a clipped number is a wrong one."""
        size = 28
        while size > 12 and QFontMetrics(font(size, 600)).horizontalAdvance(self._measured) > self.width() - 83:
            size -= 1
        return size

    def _paint_unavailable(self, p: QPainter) -> None:
        st, col = self.stat, COLOR[self.stat.accent]
        tile = QRectF(20, 23, 36, 36)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(tk.qc("#5a2017") if st.accent == "red" else tk.qc(col, 45))
        p.drawEllipse(tile)
        paint_icon(p, st.icon, "#ff6b5a" if st.accent == "red" else col, tile.adjusted(7, 7, -7, -7), 2.0)
        p.setPen(QColor(tk.TEXT_SOFT))
        p.setFont(font(14.5, 400))
        p.drawText(QRectF(75, 14, 200, 22), Qt.AlignmentFlag.AlignVCenter, st.title)
        measured = self._measured != "—"
        value_colour = "#ff8a6a" if st.accent == "red" else "#f2f7fb"
        p.setPen(QColor(value_colour if measured else tk.TEXT_FAINT))
        size = self._value_size() if measured else 28
        p.setFont(font(size, 600))
        width = QFontMetrics(p.font()).horizontalAdvance(self._measured) if measured else 28
        p.drawText(QRectF(75, 35, width + 32, 40), Qt.AlignmentFlag.AlignVCenter, self._measured)
        p.setPen(QColor(tk.TEXT_DIM))
        p.setFont(font(12.5, 500))
        p.drawText(QRectF(90 + width, 44, self.width() - 106 - width, 24), Qt.AlignmentFlag.AlignVCenter,
                   self._unavailable or "")


# --- system health -----------------------------------------------------------------


class HealthPanel(Panel):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=8)
        self.title = label("System Health", 14.5, tk.TEXT_SOFT, 400, 0, self)
        self.items = [label(name, 14, tk.TEXT_SOFT, 400, 0, self) for name in synthetic.HEALTH_ITEMS]
        self.close_btn = icon_button("close", self, 14, "#4d6476", "Dismiss (prototype)")
        self.setAccessibleName(f"System health {synthetic.HEALTH_PERCENT}% (synthetic, not measured)")
        self.setToolTip("Synthetic value for the visual prototype — not a measured health score.")
        # Stage B1: per-item status colours (None = synthetic Stage A rendering)
        self._live: list[str] | None = None

    def set_live(self, item_colours: list[str], item_tips: list[str], tooltip: str) -> None:
        """Only what is actually known: the agent connection and this UI. No
        score is computed; the ring shows "—" instead of a fabricated 100%."""
        self._live = list(item_colours)
        self.setToolTip(tooltip)
        self.setAccessibleName(tooltip + " " + "; ".join(item_tips))
        for lab, tip in zip(self.items, item_tips, strict=False):
            lab.setToolTip(tip)
        self.update()

    def resizeEvent(self, _event) -> None:  # noqa: N802
        self.title.setGeometry(152, 14, 160, 20)
        self.close_btn.setGeometry(self.width() - 38, 14, 20, 20)
        for i, lab in enumerate(self.items):
            lab.setGeometry(171, 40 + i * 23, 120, 20)

    def paint_content(self, p: QPainter) -> None:
        if self._live is not None:
            self._paint_live(p)
            return
        c = QPointF(72, 73)
        radius = 42
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor("#0b2a33"), 11))
        p.drawEllipse(c, radius, radius)
        glow = QPen(tk.qc(tk.CYAN_GLOW, 40), 17)
        p.setPen(glow)
        p.drawArc(QRectF(c.x() - radius, c.y() - radius, 2 * radius, 2 * radius), 90 * 16,
                  -int(348 * 16 * synthetic.HEALTH_PERCENT / 100))
        grad = QLinearGradient(c.x() - radius, c.y() - radius, c.x() + radius, c.y() + radius)
        grad.setColorAt(0, QColor("#34ead2"))
        grad.setColorAt(1, QColor("#0ca394"))
        p.setPen(QPen(QBrush(grad), 8, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
        p.drawArc(QRectF(c.x() - radius, c.y() - radius, 2 * radius, 2 * radius), 90 * 16,
                  -int(348 * 16 * synthetic.HEALTH_PERCENT / 100))
        p.setPen(QColor("#f2f7fb"))
        p.setFont(font(22, 500))
        p.drawText(QRectF(c.x() - 40, c.y() - 16, 80, 32), Qt.AlignmentFlag.AlignCenter,
                   f"{synthetic.HEALTH_PERCENT}%")
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(len(synthetic.HEALTH_ITEMS)):
            y = 50 + i * 23
            for x in (156, 281):
                p.setBrush(QColor(tk.CYAN_BRIGHT))
                p.drawEllipse(QPointF(x, y), 4.2, 4.2)


    def _paint_live(self, p: QPainter) -> None:
        c = QPointF(72, 73)
        radius = 42
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.setPen(QPen(QColor("#0b2a33"), 11))
        p.drawEllipse(c, radius, radius)
        p.setPen(QColor(tk.TEXT_FAINT))
        p.setFont(font(22, 500))
        p.drawText(QRectF(c.x() - 40, c.y() - 16, 80, 32), Qt.AlignmentFlag.AlignCenter, "—")
        p.setPen(Qt.PenStyle.NoPen)
        for i, colour in enumerate(self._live or []):
            y = 50 + i * 23
            # Bullet only: a status colour here would read as "healthy".
            p.setBrush(QColor(tk.TEXT_FAINT))
            p.drawEllipse(QPointF(156, y), 3.0, 3.0)
            if colour:
                p.setBrush(QColor(colour))
                p.drawEllipse(QPointF(281, y), 4.2, 4.2)
            else:                     # unknown: hollow ring, not a green dot
                p.setBrush(Qt.BrushStyle.NoBrush)
                p.setPen(QPen(QColor(tk.TEXT_FAINT), 1.4))
                p.drawEllipse(QPointF(281, y), 3.8, 3.8)
                p.setPen(Qt.PenStyle.NoPen)


# --- recent events (model / view) -------------------------------------------------

COLUMNS = ("TIME", "EVENT ID", "TYPE", "SOURCE", "DESCRIPTION")
COLUMN_WIDTHS = (127, 146, 144, 137)     # description stretches


class EventModel(QAbstractTableModel):
    ColorRole = Qt.ItemDataRole.UserRole + 1
    IconRole = Qt.ItemDataRole.UserRole + 2
    RowRole = Qt.ItemDataRole.UserRole + 3

    def __init__(self, events=synthetic.EVENTS, parent=None) -> None:
        super().__init__(parent)
        self.events = list(events)

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802, B008
        return 0 if parent.isValid() else len(self.events)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802, B008
        return len(COLUMNS)

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        ev = self.events[index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            return (ev.time, ev.event_id, ev.type, ev.source, ev.description)[index.column()]
        if role == self.ColorRole:
            return ev.color
        if role == self.IconRole:
            return ev.icon
        if role == Qt.ItemDataRole.ToolTipRole:
            tips = getattr(ev, "tooltips", None)
            if tips:
                return plain_tip(tips[index.column()])      # agent strings: literal
            return (ev.time, ev.event_id, ev.type, ev.source, ev.description)[index.column()]
        if role == self.RowRole:
            return ev
        return None

    def set_rows(self, rows) -> None:
        """Replace all rows (Stage B1 live data). Selection is reset by the view."""
        self.beginResetModel()
        self.events = list(rows)
        self.endResetModel()

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None


# Reference glyph colour and inner-mark colour of each event type.
TYPE_GLYPH = {
    "warning": (tk.ORANGE, "#1a1206"),
    "process": ("#4f86f0", "#ffffff"),
    "usb": ("#2fd6c4", "#06242a"),
    "network": ("#f4615f", "#2a0b0b"),
    "file": ("#e9c58f", "#1a1206"),
}


class EventDelegate(QStyledItemDelegate):
    def paint(self, p: QPainter, option: QStyleOptionViewItem, index) -> None:
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(option.rect)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        colour = COLOR[index.data(EventModel.ColorRole)]
        col = index.column()
        if selected:
            # Reference: a warm amber wash, strongest at the left, fading
            # rightwards, with only a faint hairline — not a boxed outline.
            band = r.adjusted(0, 1, 0, -1)
            view = option.widget
            full = (float(view.viewport().width()) if isinstance(view, QAbstractItemView)
                    else r.width())
            wash = QLinearGradient(0, 0, full, 0)
            wash.setColorAt(0.0, QColor("#4a3414"))
            wash.setColorAt(0.45, QColor("#33260f"))
            wash.setColorAt(1.0, QColor("#221c14"))
            p.fillRect(band, wash)
            p.setPen(QPen(tk.qc(tk.SELECT_BORDER, 70), 1))
            p.drawLine(band.topLeft(), band.topRight())
            p.drawLine(band.bottomLeft(), band.bottomRight())
        elif index.row() % 2:
            p.fillRect(r, QColor("#04111d"))
        if col == 0:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(colour))
            p.drawRoundedRect(QRectF(r.left(), r.top() + 2, 5, r.height() - 4), 2, 2)
        text = str(index.data())
        x = r.left() + (26, 3, 33, 12, 3)[col]
        if col == 2:
            # Type glyph colours follow the reference per type — they are not
            # the row's left-bar colour (e.g. Process: purple bar, blue glyph).
            icon = index.data(EventModel.IconRole)
            glyph, inner = TYPE_GLYPH.get(icon, (colour, "#ffffff"))
            box = QRectF(r.left() + 7, r.center().y() - 8, 16, 16)
            if icon in ("warning", "file"):
                paint_icon(p, "warning" if icon == "warning" else "file_solid", glyph, box, 2.0)
            else:
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(glyph))
                p.drawEllipse(box)
                paint_icon(p, icon, inner, box.adjusted(3, 3, -3, -3), 2.6)
        fg = tk.TEXT
        if selected:
            fg = "#ffd29b" if col in (2, 4) else "#ffe7c7"
        p.setPen(QColor(fg))
        p.setFont(font(13.5))
        p.drawText(QRectF(x, r.top(), r.right() - x - 6, r.height()),
                   Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                   QFontMetrics(p.font()).elidedText(text, Qt.TextElideMode.ElideRight,
                                                     int(r.right() - x - 6)))
        p.restore()

    def sizeHint(self, option, index) -> QSize:  # noqa: N802
        return QSize(100, 30)


class Segmented(QWidget):
    changed = Signal(str)

    def __init__(self, options, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.buttons = []
        for i, text in enumerate(options):
            b = QPushButton(text, self)
            b.setCheckable(True)
            b.setChecked(i == 0)
            b.setFont(font(14))
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setFixedHeight(25)
            b.setStyleSheet(
                "QPushButton { color: #c6d4df; background: #0a1c29; border: 1px solid #10293a;"
                " border-radius: 4px; padding: 0 12px; }"
                "QPushButton:checked { color: #ffffff; background: #0b4a52; border-color: #0f5f66; }"
                f"QPushButton:focus {{ border-color: {tk.SKY}; }}")
            b.clicked.connect(lambda _c=False, t=text: self._select(t))
            layout.addWidget(b)
            self.buttons.append(b)

    def _select(self, text: str) -> None:
        for b in self.buttons:
            b.setChecked(b.text() == text)
        self.changed.emit(text)


class Toggle(QPushButton):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setCheckable(True)
        self.setChecked(True)
        self.setFixedSize(38, 22)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName("Live updates (prototype)")

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(tk.SKY if self.isChecked() else "#22384a"))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        knob = r.height() - 6
        x = r.right() - knob - 3 if self.isChecked() else r.left() + 3
        p.setBrush(QColor("#e8f6ff"))
        p.drawEllipse(QRectF(x, r.top() + 3, knob, knob))
        if self.hasFocus():
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(QColor("#ffffff"), 1))
            p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        p.end()


class RecentEventsPanel(Panel):
    row_selected = Signal(object)       # EventRow | None (Stage B1)
    more_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=8)
        self.title = panel_title("RECENT EVENTS", self)
        self.tabs = Segmented(synthetic.EVENT_TABS, self)
        self.live_label = label("Live", 14, tk.TEXT_SOFT, 400, 0, self)
        self.live_pause = QLabel(self)
        self.live_pause.setPixmap(icon_pixmap("pause", "#ffffff", 14, stroke=2.4, dpr=2.0))
        self.live_pause.setStyleSheet("background: #0b4a52; border-radius: 4px;")
        self.live_pause.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.toggle = Toggle(self)
        self.pause_btn = icon_button("pause", self, 16, "#a9bccb", "Pause (prototype)")
        self.model = EventModel(parent=self)
        self.view = QTableView(self)
        self.view.setModel(self.model)
        self.view.setItemDelegate(EventDelegate(self.view))
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setShowGrid(False)
        self.view.verticalHeader().setVisible(False)
        self.view.verticalHeader().setDefaultSectionSize(30)
        self.view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        header = self.view.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setFixedHeight(26)
        header.setHighlightSections(False)
        for i, width in enumerate(COLUMN_WIDTHS):
            header.resizeSection(i, width)
        header.setSectionResizeMode(len(COLUMNS) - 1, QHeaderView.ResizeMode.Stretch)
        header.setFont(font(12.5, 500, spacing=0.6))
        self.view.setStyleSheet(
            "QTableView { background: transparent; border: none; outline: 0; }"
            "QHeaderView::section { background: transparent; color: #a9bccb; border: none;"
            " padding-left: 3px; }"
            "QHeaderView::section:first { padding-left: 19px; }"
            "QHeaderView { background: transparent; }"
            "QTableView:focus { border: none; }"
            "QScrollBar:vertical { background: transparent; width: 6px; }"
            "QScrollBar::handle:vertical { background: #1d3a4c; border-radius: 3px; min-height: 30px; }"
            "QScrollBar::add-line, QScrollBar::sub-line { height: 0; }")
        self.view.selectRow(0)
        # Stage B1 truthful-state widgets; hidden (and unused) in synthetic mode.
        self._status_text = ""
        self.status_label = label("", 12, tk.TEXT_DIM, 500, 0, self)
        self.status_label.hide()
        self.empty_label = label("", 13, tk.TEXT_DIM, 400, 0, self.view.viewport())
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label.setWordWrap(True)
        self.empty_label.hide()
        self._live = False

    def set_live_mode(self, *, tab_tip: str, toggle_tip: str, pause_tip: str) -> None:
        """Bind the approved table to real rows: no synthetic row remains, no
        row is auto-selected, only controls with real behaviour stay enabled."""
        self._live = True
        self.model.set_rows([])
        plain(self.status_label)
        plain(self.empty_label)
        self.status_label.show()
        for i, button in enumerate(self.tabs.buttons):
            if i:
                button.setEnabled(False)
                button.setToolTip(tab_tip)
        self.toggle.setChecked(False)
        self.toggle.setToolTip(toggle_tip)
        self.toggle.setAccessibleName(toggle_tip)
        self.pause_btn.setEnabled(False)
        self.pause_btn.setToolTip(pause_tip)
        self.view.selectionModel().selectionChanged.connect(self._selection_changed)
        self.view.verticalScrollBar().valueChanged.connect(self._scrolled)

    def selected_event_id(self) -> str:
        rows = self.view.selectionModel().selectedRows()
        row = self.model.data(rows[0], EventModel.RowRole) if rows else None
        return str(getattr(row, "event_id", "") or "")

    def set_rows(self, rows) -> None:
        """Replace rows, keeping the selection on the SAME event (B1-R4).

        The selection is identified by event ID, not row position. Signals are
        held only while the model is swapped and the same event re-selected, so
        no new detail request is sent for an unchanged selection. If the event
        is gone the selection is simply empty; `LiveBinding._rows_updated` is
        the explicit reconciliation that then invalidates the detail and resets
        the Inspector."""
        keep = self.selected_event_id()
        selection = self.view.selectionModel()
        selection.blockSignals(True)
        try:
            self.model.set_rows(rows)
            if keep:
                for index, row in enumerate(self.model.events):
                    if getattr(row, "event_id", "") == keep:
                        self.view.selectRow(index)
                        break
        finally:
            selection.blockSignals(False)
        self._place_empty()

    def _elide_status(self) -> None:
        metrics = QFontMetrics(self.status_label.font())
        self.status_label.setText(metrics.elidedText(self._status_text, Qt.TextElideMode.ElideRight,
                                                     max(40, self.status_label.width())))

    def set_status(self, text: str, tone: str, empty: str) -> None:
        colour = TONE_COLOR.get(tone, tk.TEXT_DIM)
        self.status_label.setStyleSheet(f"color: {colour}; background: transparent;")
        self._status_text = text
        self._elide_status()
        self.status_label.setToolTip(plain_tip(text))
        self.status_label.setAccessibleName(text)
        self.empty_label.setText(empty)
        self.empty_label.setStyleSheet(
            f"color: {TONE_COLOR['critical'] if tone == 'critical' else tk.TEXT_DIM}; background: transparent;")
        self._place_empty()

    def _place_empty(self) -> None:
        empty = self._live and self.model.rowCount() == 0
        self.empty_label.setVisible(empty)
        if empty:
            vp = self.view.viewport()
            self.empty_label.setGeometry(16, 8, max(60, vp.width() - 32), max(40, vp.height() - 16))

    def _selection_changed(self, *_args) -> None:
        rows = self.view.selectionModel().selectedRows()
        self.row_selected.emit(self.model.data(rows[0], EventModel.RowRole) if rows else None)

    def _scrolled(self, value: int) -> None:
        bar = self.view.verticalScrollBar()
        if bar.maximum() > 0 and value >= bar.maximum():
            self.more_requested.emit()

    def resizeEvent(self, _event) -> None:  # noqa: N802
        w = self.width()
        self.title.setGeometry(23, 12, 200, 22)
        self.tabs.adjustSize()
        tabs_w = self.tabs.sizeHint().width()
        # Narrower than the reference: the filters end before the Live controls.
        tabs_x = min(int(377 + (w - 929) * 0.5), w - 172 - tabs_w)
        self.tabs.setGeometry(tabs_x, 10, tabs_w, 26)
        self.live_label.setGeometry(w - 164, 12, 40, 22)
        self.live_pause.setGeometry(w - 129, 13, 20, 20)
        self.toggle.setGeometry(w - 100, 12, 38, 22)
        self.pause_btn.setGeometry(w - 46, 12, 22, 22)
        self.view.setGeometry(12, 49, w - 23, self.height() - 55)
        # No room beside the title: the state of the rows matters more than the title.
        narrow = tabs_x - 175 < 60 and not self.status_label.isHidden()
        self.title.setVisible(not narrow)
        left = 23 if narrow else 165
        self.status_label.setGeometry(left, 12, max(60, tabs_x - 10 - left), 22)
        if self._status_text:
            self._elide_status()
        self._place_empty()

    def paint_content(self, p: QPainter) -> None:
        p.setPen(QPen(QColor("#0d2333"), 1))
        p.drawLine(QPointF(12, 75), QPointF(self.width() - 12, 75))
        p.setPen(QPen(QColor("#2b4456"), 1))
        p.drawLine(QPointF(18, 56), QPointF(18, 70))


# --- event timeline ----------------------------------------------------------------


class TimelinePanel(Panel):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=8)
        self.title = panel_title("EVENT TIMELINE", self)
        self.expand_btn = icon_button("expand", self, 15, "#8ea3b4", "Expand (prototype)")
        self.close_btn = icon_button("close", self, 15, "#8ea3b4", "Close (prototype)")
        self.setAccessibleName("Event timeline (synthetic activity)")
        self._unavailable: str | None = None
        rnd = random.Random(42)
        self._marks = []
        for track in synthetic.TIMELINE_TRACKS:
            marks = []
            for lo, hi in track.segments:
                u = lo
                while u < hi:
                    step = 0.0015 + rnd.random() * 0.007 / track.density
                    width = 0.002 + rnd.random() * (0.012 if rnd.random() < 0.25 else 0.004)
                    alpha = 120 + int(rnd.random() * 135)
                    marks.append((u, min(width, hi - u), alpha))
                    u += step + width
            self._marks.append(marks)

    def resizeEvent(self, _event) -> None:  # noqa: N802
        self.title.setGeometry(23, 12, 200, 22)
        self.expand_btn.setGeometry(self.width() - 69, 13, 20, 20)
        self.close_btn.setGeometry(self.width() - 39, 13, 20, 20)

    def track_rect(self) -> QRectF:
        return QRectF(157, 52, self.width() - 157 - 26, 128)

    def set_unavailable(self, text: str, button_tip: str) -> None:
        """Stage B1: no synthetic activity tracks once real data is shown."""
        self._unavailable = text
        self.setAccessibleName(text)
        for button in (self.expand_btn, self.close_btn):
            button.setEnabled(False)
            button.setToolTip(button_tip)
        self.update()

    def set_live_state(self, text: str, can_open: bool, open_tip: str) -> None:
        """Stage B2: the same text area, plus the approved expand button as the
        handoff to the existing investigation timeline (enabled only when there
        is something that may be opened). No activity tracks are drawn."""
        self._unavailable = text
        self.setAccessibleName(text)
        self.expand_btn.setEnabled(bool(can_open))
        self.expand_btn.setToolTip(open_tip)
        self.expand_btn.setAccessibleName(open_tip)
        self.update()

    def paint_content(self, p: QPainter) -> None:
        if self._unavailable is not None:
            p.setPen(QColor(tk.TEXT_DIM))
            p.setFont(font(13.5))
            p.drawText(QRectF(24, 46, self.width() - 48, self.height() - 60),
                       Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap, self._unavailable)
            return
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        tr = self.track_rect()
        hours = synthetic.TIMELINE_HOURS
        # axis: hour labels at reference x 441..1023 (rel to panel 213..795)
        x0, x1 = 213.0 * self.width() / 929, 795.0 * self.width() / 929
        step = (x1 - x0) / (len(hours) - 1)
        p.setFont(font(12.5))
        for i, hour in enumerate(hours):
            x = x0 + i * step
            p.setPen(QColor("#aabccb"))
            p.drawText(QRectF(x - 30, 26, 60, 18), Qt.AlignmentFlag.AlignCenter, hour)
        p.setPen(QPen(QColor("#2a3f50"), 1))
        p.drawLine(QPointF(tr.left(), 47), QPointF(tr.right(), 47))
        minor = step / 6
        x = x0 - 3 * step
        while x < tr.right():
            if x > tr.left():
                p.drawLine(QPointF(x, 47), QPointF(x, 51 if (round((x - x0) / minor) % 6) else 54))
            x += minor
        p.setPen(QPen(tk.qc("#18303f", 160), 1))
        for i in range(len(hours)):
            x = x0 + i * step
            p.drawLine(QPointF(x, 54), QPointF(x, self.height() - 14))
        rows = synthetic.TIMELINE_TRACKS
        pitch = 25.0
        for i, track in enumerate(rows):
            y = 68 + i * pitch
            colour = COLOR[track.color]
            p.fillRect(QRectF(19, y - 8, 3, 16), QColor(colour))
            p.setPen(QColor(tk.TEXT_SOFT))
            p.setFont(font(13.5))
            p.drawText(QRectF(34, y - 10, 130, 20), Qt.AlignmentFlag.AlignVCenter, track.label)
            p.fillRect(QRectF(tr.left(), y - 3, tr.width(), 6), tk.qc(colour, 26))
            p.fillRect(QRectF(tr.left(), y - 0.5, tr.width(), 1), tk.qc(colour, 55))
            for u, width, alpha in self._marks[i]:
                mx = tr.left() + u * tr.width()
                tall = 8 if width > 0.008 else 6
                p.fillRect(QRectF(mx, y - tall / 2, max(1.6, width * tr.width()), tall),
                           tk.qc(colour, alpha))
        cx = tr.left() + synthetic.TIMELINE_CURSOR * tr.width()
        p.setPen(QPen(tk.qc("#f2b552", 230), 1.4))
        p.drawLine(QPointF(cx, 55), QPointF(cx, self.height() - 12))
        g = QRadialGradient(QPointF(cx, 55), 9)
        g.setColorAt(0, tk.qc("#ffd27a", 255))
        g.setColorAt(0.45, tk.qc("#f2b552", 200))
        g.setColorAt(1, tk.qc("#f2b552", 0))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawEllipse(QPointF(cx, 55), 9, 9)
        # scrollbar hint at the right like the reference
        p.fillRect(QRectF(self.width() - 12, 52, 3, 70), QColor("#1d3a4c"))


# --- event inspector ---------------------------------------------------------------


LINK_ACTIONS = ("explorer", "incident")


class InspectorPanel(Panel):
    explorer_requested = Signal(str)      # event_id (Stage B1)
    incident_requested = Signal(str)      # incident_id (Stage B1)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=8)
        data = synthetic.INSPECTOR
        self._live_icon: tuple[str, str] | None = None   # (colour, glyph) in live mode
        self._copy_value = ""
        self.title = panel_title("EVENT INSPECTOR", self)
        self.pin_btn = icon_button("pin", self, 16, "#8ea3b4", "Pin (prototype)")
        self.close_btn = icon_button("close", self, 15, "#8ea3b4", "Close (prototype)")
        self.event_title = label(data.title, 15, "#f2f7fb", 600, 0, self)
        self.badge = label(data.badge, 13, tk.AMBER, 500, 0, self)
        self.badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.badge.setStyleSheet(f"color: {tk.AMBER}; background: #2a1d07;"
                                 f" border: 1px solid {tk.AMBER}; border-radius: 5px;")
        self.rows = []
        for name, value, style in data.fields:
            colour = {"link": "#4cc3ea", "critical": "#ff5d5d"}.get(style, "#eef4f9")
            lab = label(name, 14, "#9db0c0", 400, 0, self)
            val = label(value, 14, colour, 400, 0, self)
            val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            copy = icon_button("copy", self, 15, "#8ea3b4", "Copy (prototype)") if style == "copy" else None
            self.rows.append((lab, val, copy))
        self.details_label = label("Details", 14, "#9db0c0", 400, 0, self)
        self.details = label(data.details, 12, "#c3d3e0", 400, 0, self)
        self.details.setWordWrap(True)
        self.details.setStyleSheet("color: #c3d3e0; background: #04121e; border: 1px solid #12293a;"
                                   " border-radius: 4px; padding: 2px 8px;")
        self.related_title = label("RELATED INFORMATION", 12.5, tk.TITLE, 500, 0.5, self)
        self.related = []
        for name, value, style in data.related:
            lab = label(name, 14, "#c3d3e0", 400, 0, self)
            text = f"{value}  →" if style == "link" else value
            val = label(text, 14, "#4cc3ea" if style == "link" else "#eef4f9", 400, 0, self)
            if style == "link":
                val.setCursor(Qt.CursorShape.PointingHandCursor)
                val.setToolTip(f"{name}: not available in the Stage A visual prototype")
            self.related.append((lab, val))

    def resizeEvent(self, _event) -> None:  # noqa: N802
        w = self.width()
        self.title.setGeometry(23, 13, 220, 22)
        self.pin_btn.setGeometry(w - 67, 13, 22, 22)
        self.close_btn.setGeometry(w - 38, 13, 22, 22)
        self.event_title.setGeometry(70, 68, 170, 24)
        self.badge.setGeometry(w - 114, 66, 85, 27)
        for i, (lab, val, copy) in enumerate(self.rows):
            y = 111 + i * 25.2
            lab.setGeometry(23, int(y), 120, 22)
            val.setGeometry(139, int(y), w - 175, 22)
            if copy is not None:
                copy.setGeometry(w - 38, int(y), 22, 22)
        self.details_label.setGeometry(23, 290, 100, 22)
        self.details.setGeometry(139, 290, w - 158, 69)
        self.related_title.setGeometry(23, 387, 260, 20)
        for i, (lab, val) in enumerate(self.related):
            y = 418 + i * 26.2
            lab.setGeometry(27, int(y), 150, 22)
            val.setGeometry(177, int(y), 140, 22)

    # --- Stage B1: real event detail ------------------------------------------------

    def set_live_mode(self, *, details_label: str, related_title: str, disabled_tip: str) -> None:
        """Real-data mode: no synthetic claim (badge, "Suspicious") remains."""
        self.badge.hide()
        self.details_label.setText(details_label)
        self.related_title.setText(related_title)
        for button in (self.pin_btn, self.close_btn):
            button.setEnabled(False)
            button.setToolTip(disabled_tip)
        plain(self.event_title)
        plain(self.details)
        for lab, val, copy in self.rows:
            plain(lab)
            plain(val)
            if copy is not None:
                copy.clicked.connect(self._copy)
        for lab, val in self.related:
            plain(lab)
            val.linkActivated.connect(self._link)

    def show_content(self, content: dict) -> None:
        """Render a content dict built by `live.inspector_content` — every
        value there comes from the agent payload or is an explicit state text."""
        self._live_icon = content.get("icon")
        self.event_title.setGeometry(70, 68, self.width() - 90, 24)   # badge is hidden in live mode
        self.event_title.setText(content.get("title", ""))
        self.event_title.setToolTip(plain_tip(content.get("title", "")))
        fields = content.get("fields") or []
        for i, (lab, val, copy) in enumerate(self.rows):
            if i < len(fields):
                name, value, colour = fields[i]
                lab.setText(name)
                # Full-width value (no copy button except on row 0); timestamps a
                # little smaller so date, time, milliseconds AND offset all fit.
                val.setGeometry(139, val.y(), self.width() - (175 if copy is not None else 157), 22)
                val.setFont(font(12.5 if name in content.get("compact_fields", ()) else 14))
                metrics = QFontMetrics(val.font())
                val.setText(metrics.elidedText(value, Qt.TextElideMode.ElideMiddle, max(40, val.width())))
                val.setToolTip(plain_tip(value))
                val.setStyleSheet(f"color: {colour}; background: transparent;")
                lab.show()
                val.show()
            else:
                lab.hide()
                val.hide()
            if copy is not None:
                copy.setVisible(bool(content.get("copy_value")))
        self._copy_value = content.get("copy_value", "")
        self.details.setText(content.get("details", ""))
        self.details.setToolTip(plain_tip(content.get("details", "")))
        tone = content.get("details_tone", "neutral")
        self.details.setStyleSheet(
            f"color: {TONE_COLOR.get(tone, '#c3d3e0') if tone != 'neutral' else '#c3d3e0'};"
            " background: #04121e; border: 1px solid #12293a; border-radius: 4px; padding: 2px 8px;")
        related = content.get("related") or []
        # Link targets stay in Python; the markup only ever names a fixed action.
        self._link_targets = {k: str(v) for k, v in (content.get("link_targets") or {}).items()
                              if k in LINK_ACTIONS and v}
        self.related_title.setVisible(bool(related))
        for i, (lab, val) in enumerate(self.related):
            if i < len(related):
                name, text, href, tip = related[i]
                lab.setText(name)
                if href in LINK_ACTIONS and self._link_targets.get(href):
                    # Fixed internal action only; visible text escaped.
                    val.setTextFormat(Qt.TextFormat.RichText)
                    val.setTextInteractionFlags(Qt.TextInteractionFlag.LinksAccessibleByMouse
                                                | Qt.TextInteractionFlag.LinksAccessibleByKeyboard)
                    val.setText(f'<a href="{_escape(href)}" style="color:#4cc3ea;text-decoration:none">'
                                f'{_escape(text)}</a>')
                    val.setCursor(Qt.CursorShape.PointingHandCursor)
                    val.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
                else:
                    val.setTextFormat(Qt.TextFormat.PlainText)
                    val.setTextInteractionFlags(Qt.TextInteractionFlag.NoTextInteraction)
                    val.setText(text)
                    val.unsetCursor()
                    val.setFocusPolicy(Qt.FocusPolicy.NoFocus)
                val.setToolTip(plain_tip(tip))
                lab.show()
                val.show()
            else:
                lab.hide()
                val.hide()
        self.update()

    def _link(self, href: str) -> None:
        """Only the two fixed internal actions exist; the target comes from the
        content dict, never from the link markup."""
        target = getattr(self, "_link_targets", {}).get(href, "")
        if href == "explorer" and target:
            self.explorer_requested.emit(target)
        elif href == "incident" and target:
            self.incident_requested.emit(target)

    def _copy(self) -> None:
        if self._copy_value:
            QApplication.clipboard().setText(self._copy_value)

    def paint_content(self, p: QPainter) -> None:
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor("#0f2636"), 1))
        p.drawLine(QPointF(1, 46), QPointF(self.width() - 1, 46))
        p.drawLine(QPointF(23, 378), QPointF(self.width() - 23, 378))
        c = QPointF(40, 80)
        if self._live_icon is not None:
            colour, glyph = self._live_icon
            p.setBrush(QColor(colour).darker(520))
            p.setPen(QPen(QColor(colour), 2.2))
            p.drawEllipse(c, 17, 17)
            paint_icon(p, glyph, colour, QRectF(c.x() - 10, c.y() - 10, 20, 20), 2.0)
            return
        p.setBrush(QColor("#1d1405"))
        p.setPen(QPen(QColor(tk.ORANGE), 2.2))
        p.drawEllipse(c, 17, 17)
        paint_icon(p, "warning", tk.ORANGE, QRectF(c.x() - 10, c.y() - 11, 20, 20), 2.0)


# --- top event types (donut) ---------------------------------------------------------


class TopTypesPanel(Panel):
    activated = Signal()          # Stage B2: open the selected type in the catalog

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent, radius=8)
        self.title = panel_title("TOP EVENT TYPES", self)
        self.setAccessibleName("Top event types (synthetic): " + ", ".join(
            f"{name} {pct}%" for name, pct, _c in synthetic.TOP_TYPES))
        self._unavailable: str | None = None
        self._can_open = False

    def set_unavailable(self, text: str, tooltip: str) -> None:
        self._unavailable = text
        self.setToolTip(tooltip)
        self.setAccessibleName(f"Top event types: {text}")
        self.update()

    def set_live_state(self, text: str, can_open: bool, tooltip: str) -> None:
        """Stage B2: still no counts; the text names the selected event's
        catalog type and the panel becomes activatable (click, Enter, Space)
        only when that type can be handed to the existing catalog."""
        self.set_unavailable(text, plain_tip(tooltip))
        self._can_open = bool(can_open)
        if self._can_open:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        else:
            self.unsetCursor()
            self.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if self._can_open and event.button() == Qt.MouseButton.LeftButton \
                and self.rect().contains(event.position().toPoint()):
            self.activated.emit()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if self._can_open and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.activated.emit()
            return
        super().keyPressEvent(event)

    def resizeEvent(self, _event) -> None:  # noqa: N802
        self.title.setGeometry(23, 12, 220, 22)

    def paint_content(self, p: QPainter) -> None:
        if self._unavailable is not None:
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            c = QPointF(87, 106)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(QColor("#0b2a33"), 22))
            p.drawEllipse(c, 45, 45)
            p.setPen(QColor(tk.TEXT_DIM))
            p.setFont(font(13))
            p.drawText(QRectF(170, 46, self.width() - 186, 120),
                       Qt.AlignmentFlag.AlignVCenter | Qt.TextFlag.TextWordWrap, self._unavailable)
            if self._can_open and self.hasFocus():      # keyboard focus is visible
                p.setPen(QPen(QColor(tk.SKY), 1))
                p.drawRoundedRect(QRectF(self.rect()).adjusted(1.5, 1.5, -1.5, -1.5), 7, 7)
            return
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c = QPointF(87, 106)
        outer, ring = 56.0, 22.0
        rect = QRectF(c.x() - outer + ring / 2, c.y() - outer + ring / 2,
                      2 * outer - ring, 2 * outer - ring)
        start = 90.0
        total = sum(pct for _n, pct, _c in synthetic.TOP_TYPES)
        for _name, pct, colour in synthetic.TOP_TYPES:
            span = 360.0 * pct / total
            p.setPen(QPen(QColor(COLOR[colour]), ring, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
            p.drawArc(rect, int(start * 16), -int((span - 1.2) * 16))
            start -= span
        p.setPen(Qt.PenStyle.NoPen)
        for i, (name, pct, colour) in enumerate(synthetic.TOP_TYPES):
            y = 56 + i * 20.5
            p.setBrush(QColor(COLOR[colour]))
            p.drawEllipse(QPointF(178, y), 4.2, 4.2)
            p.setPen(QColor(tk.TEXT_SOFT))
            p.setFont(font(13))
            p.drawText(QRectF(191, y - 10, 120, 20), Qt.AlignmentFlag.AlignVCenter, name)
            p.drawText(QRectF(self.width() - 80, y - 10, 61, 20),
                       Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, f"{pct}%")
            p.setPen(Qt.PenStyle.NoPen)


__all__ = ["HealthPanel", "InspectorPanel", "NavRail", "RecentEventsPanel", "StatCard",
           "TimelinePanel", "TopBar", "TopTypesPanel"]
