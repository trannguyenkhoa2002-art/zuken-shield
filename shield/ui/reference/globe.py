"""Hybrid decorative globe, kept separate from real interactive Qt callouts.

The bundled reference-derived artwork contains only geography, atmosphere and
ribbons: the source's callout cards, text and icons are cut out. A per-size
QPixmap cache holds that layer; QPainter animates independent travelling pulses,
node bloom and particles. No geolocation or incident relationship is implied.
No GPU context, additional dependency or backend connection is required.
"""

from __future__ import annotations

import math
import random
from pathlib import Path

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, Signal
import numpy as np
from PySide6.QtGui import (
    QColor,
    QImage,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
    QRadialGradient,
    QTransform,
)
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget

from shield.ui.reference import synthetic
from shield.ui.reference import tokens as tk
from shield.ui.reference.icons import icon_pixmap

ACCENT = {"orange": tk.ORANGE, "cyan": tk.CYAN, "blue": tk.BLUE, "red": tk.RED,
          "purple": tk.PURPLE, "green": tk.GREEN}

# Reference frame of the globe region (absolute reference pixels).
REF_X, REF_Y, REF_W, REF_H = tk.GEOMETRY["globe"]
REF_CX, REF_CY, REF_R = 700.0, 466.0, 258.0
LON0, LAT0 = 3.0, 8.0

# Nodes and arcs, in units of the globe radius relative to its centre.
def _rel(x: float, y: float) -> tuple[float, float]:
    return ((x - REF_CX) / REF_R, (y - REF_CY) / REF_R)


NODES = {
    "o1": (_rel(502, 312), "orange", 1.0),
    "o2": (_rel(550, 357), "orange", 1.1),
    "o3": (_rel(707, 325), "orange", 1.5),
    "c1": (_rel(561, 392), "cyan", 1.1),
    "c2": (_rel(653, 457), "cyan", 0.9),
    "b1": (_rel(877, 393), "blue", 1.2),
    "r1": (_rel(806, 432), "red", 1.2),
}

# (start, end, control, colour, width, pulse-speed)
ARCS = (
    (_rel(502, 312), _rel(550, 357), _rel(512, 345), "orange", 1.6, 0.31),
    (_rel(538, 282), _rel(707, 325), _rel(650, 232), "orange", 2.0, 0.21),
    (_rel(550, 357), _rel(640, 330), _rel(600, 330), "orange", 1.0, 0.27),
    (_rel(330, 395), _rel(550, 357), _rel(450, 340), "orange", 1.3, 0.17),
    (_rel(561, 392), _rel(707, 325), _rel(600, 300), "cyan", 1.2, 0.18),
    (_rel(561, 392), _rel(653, 457), _rel(588, 445), "cyan", 1.4, 0.23),
    (_rel(380, 412), _rel(561, 392), _rel(470, 420), "cyan", 1.4, 0.19),
    (_rel(653, 457), _rel(560, 540), _rel(630, 520), "cyan", 1.1, 0.22),
    (_rel(877, 393), _rel(922, 302), _rel(925, 365), "blue", 2.0, 0.26),
    (_rel(806, 432), _rel(948, 482), _rel(860, 486), "red", 2.0, 0.24),
    (_rel(707, 325), _rel(877, 393), _rel(820, 300), "cyan", 0.9, 0.16),
    (_rel(806, 432), _rel(653, 457), _rel(735, 418), "red", 0.9, 0.2),
    (_rel(707, 325), _rel(806, 432), _rel(790, 360), "orange", 0.8, 0.19),
)

# Round 2: guide curves along the artwork's light-ribbon bundles (reference
# pixels: start, control 1, control 2, end, colour, speed, beads). Glowing beads
# flow along them so the "signal paths" visibly move; the ribbon texture itself
# is static artwork.
FLOW_GUIDES = (
    ((228, 432), (330, 420), (440, 420), (561, 392), "cyan", 0.11, 3),
    ((228, 452), (330, 445), (470, 430), (653, 457), "cyan", 0.09, 2),
    ((228, 392), (330, 380), (450, 372), (550, 357), "orange", 0.10, 3),
    ((228, 360), (320, 350), (420, 330), (502, 312), "orange", 0.08, 2),
    ((1157, 372), (1080, 380), (960, 395), (877, 393), "blue", 0.10, 2),
    ((1157, 398), (1060, 400), (960, 420), (806, 432), "red", 0.09, 2),
    ((1157, 352), (1060, 360), (980, 340), (958, 330), "orange", 0.12, 2),
)


# Widescreen continuation: source columns copied outward, and the fraction of
# the extra width over which they fade into the window base colour.
EDGE_STRIP_PX = 90
FEATHER = 0.85


def inpaint_holes(art: QPixmap) -> QPixmap:
    """Fill the transparent callout cut-outs from their own row neighbours.

    The reference's baked callout cards were cut out as fully transparent
    rectangles; where a real card or disc does not cover them, a hard dark seam
    showed. Each transparent run is filled by linear interpolation between the
    pixels left and right of it — the ribbons are mostly horizontal, so they
    continue naturally — then lightly smoothed vertically inside the run only.
    No text, icon or address from the reference is restored: only colour.
    """
    image = art.toImage().convertToFormat(QImage.Format.Format_RGBA8888)
    w, h = image.width(), image.height()
    buf = np.frombuffer(image.constBits(), dtype=np.uint8).reshape(h, image.bytesPerLine())
    rgba = buf[:, : w * 4].reshape(h, w, 4).astype(np.float32)
    hole = rgba[:, :, 3] < 8
    if not hole.any():
        return art
    filled = rgba.copy()
    for y in range(h):
        row = hole[y]
        if not row.any():
            continue
        x = 0
        while x < w:
            if not row[x]:
                x += 1
                continue
            start = x
            while x < w and row[x]:
                x += 1
            end = x                                  # [start, end) is transparent
            if start == 0 and end == w:
                continue                             # whole row transparent: nothing to blend
            lo = rgba[y, start - 1] if start > 0 else rgba[y, end]
            hi = rgba[y, end] if end < w else lo
            t = (np.arange(start, end) - start + 1) / (end - start + 1)
            filled[y, start:end] = lo[None, :] * (1 - t[:, None]) + hi[None, :] * t[:, None]
            filled[y, start:end, 3] = 255
    smooth = filled.copy()
    k = 6
    for dy in range(-k, k + 1):
        if dy:
            smooth += np.roll(filled, dy, axis=0)
    smooth /= 2 * k + 1
    out = rgba.copy()
    out[hole] = smooth[hole]
    out[:, :, 3] = np.where(hole, 255, rgba[:, :, 3])
    data = np.ascontiguousarray(np.clip(out, 0, 255).astype(np.uint8))
    result = QImage(data.data, w, h, w * 4, QImage.Format.Format_RGBA8888).copy()
    return QPixmap.fromImage(result)


PING_PERIOD = 2.4
TAIL_STEPS = 9
TAIL_SPACING = 0.008


def _q(p: tuple[float, float], cx: float, cy: float, r: float) -> QPointF:
    return QPointF(cx + p[0] * r, cy + p[1] * r)


class Callout(QFrame):
    """Floating event callout: icon disc overlapping a translucent card."""

    activated = Signal(str)

    def __init__(self, data: synthetic.Callout, parent: QWidget) -> None:
        super().__init__(parent)
        self.data = data
        self.setObjectName("globeCallout")
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Synthetic preview event — live details are not connected in Stage A.")
        color = ACCENT[data.color]
        self.setStyleSheet(
            f"QFrame#globeCallout {{ background: rgba(3, 17, 30, 245);"
            f" border: 1px solid {tk.qc(color, 160).name(QColor.NameFormat.HexArgb)};"
            f" border-radius: 7px; }}"
            f"QLabel {{ background: transparent; border: none; }}")
        layout = self._layout = QVBoxLayout(self)
        layout.setContentsMargins(32 + data.disc_inset, 6, 8, 6)
        layout.setSpacing(1)
        title = QLabel(data.title)
        title.setStyleSheet(f"color: {tk.TEXT}; font: 500 13px '{tk.FONT}';")
        detail = QLabel(data.detail)
        detail.setStyleSheet(f"color: {tk.TEXT_SOFT}; font: 12.5px '{tk.FONT}';")
        count = QLabel(data.count)
        count.setStyleSheet(f"color: {tk.TEXT_DIM}; font: 12.5px '{tk.FONT}';")
        for label in (title, detail, count):
            layout.addWidget(label)
        self._labels = (title, detail, count)
        self.disc = CalloutDisc(color, data.icon, parent)
        self.setAccessibleName(f"{data.title}, {data.detail}, {data.count}")

    def place(self, x: float, y: float, scale: float = 1.0) -> None:
        w, h = self.data.box[2], self.data.box[3]
        self.setGeometry(round(x), round(y), round(w * scale), round(h * scale))
        self._layout.setContentsMargins(round((32 + self.data.disc_inset) * scale),
                                         round(6 * scale), round(8 * scale), round(6 * scale))
        for label, size, color in zip(self._labels, (13, 12.5, 12.5),
                                      (tk.TEXT, tk.TEXT_SOFT, tk.TEXT_DIM), strict=True):
            label.setStyleSheet(f"color: {color}; font: {size * scale}px '{tk.FONT}';")
        self.disc.setFixedSize(round(48 * scale), round(48 * scale))
        d = self.disc.width()
        self.disc.move(round(x + (self.data.disc_inset + 1) * scale - d / 2),
                       round(y + 28 * scale - d / 2))
        self.disc.raise_()

    decorative = False

    def set_decorative(self) -> None:
        """Empty, non-interactive glass card (live mode): every sample value is
        removed and nothing can select, focus, hover-explain or activate it."""
        self.decorative = True
        for label in self._labels:
            label.clear()
            label.hide()
        self.setToolTip("")
        self.setAccessibleName("")
        self.setAccessibleDescription("")
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.clearFocus()
        self.unsetCursor()
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.disc.icon = None             # ring only: no event-type glyph
        self.disc.update()

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802
        if (not self.decorative and event.button() == Qt.MouseButton.LeftButton
                and self.rect().contains(event.position().toPoint())):
            self.activated.emit(self.data.title)
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if not self.decorative and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self.activated.emit(self.data.title)
            event.accept()
        else:
            super().keyPressEvent(event)


class CalloutDisc(QWidget):
    def __init__(self, color: str, icon: str, parent: QWidget) -> None:
        super().__init__(parent)
        self.color = color
        self.icon: str | None = icon
        self.setFixedSize(48, 48)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(self.width() / 48, self.height() / 48)
        c = QPointF(24, 24)
        glow = QRadialGradient(c, 24)
        glow.setColorAt(0.55, tk.qc(self.color, 150))
        glow.setColorAt(1.0, tk.qc(self.color, 0))
        p.setBrush(glow)
        p.setPen(Qt.PenStyle.NoPen)
        p.drawEllipse(c, 24, 24)
        tint = QColor(self.color).darker(520)
        p.setBrush(tint)
        p.setPen(QPen(tk.qc(self.color), 2.6))
        p.drawEllipse(c, 18, 18)
        if self.icon:
            p.drawPixmap(QRectF(13, 13, 22, 22).toRect(),
                         icon_pixmap(self.icon, self.color, 22, stroke=2.2, dpr=2.0))
        p.end()


class GlobeView(QWidget):
    """Signature visual. `set_time()` freezes a frame for screenshots."""

    FPS = 30

    def __init__(self, parent: QWidget | None = None, *, animate: bool = True) -> None:
        super().__init__(parent)
        # Round 2: NOT opaque. The window paints the base colour behind the
        # globe, so no rectangle of a different dark tone can show at any size.
        self.setMinimumSize(600, 300)
        self._t = 0.0
        self._static: QPixmap | None = None
        self._static_key: tuple = ()
        self._art = QPixmap(str(Path(__file__).parent / "assets" / "globe_decorative.png"))
        if self._art.isNull():
            raise RuntimeError("Missing reference-derived decorative globe artwork")
        self._art = inpaint_holes(self._art)
        rnd = random.Random(20261013)
        self._particles = [(rnd.random(), rnd.random(), rnd.random() * 6.28, 0.4 + rnd.random() * 1.2,
                            rnd.choice(("cyan", "cyan", "cyan", "orange", "blue")))
                           for _ in range(260)]
        self.callouts = [Callout(c, self) for c in synthetic.CALLOUTS]
        self._timer = QTimer(self)
        self._timer.setInterval(int(1000 / self.FPS))
        self._timer.timeout.connect(self._tick)
        self._animate = animate

    def set_callouts_decorative(self) -> None:
        """Stage B1 real-data mode (coordinator Task 054, option B): the four
        callout cards stay at their approved positions as EMPTY decorative
        glass — no title, address, count or event glyph — and cannot be
        selected, focused or activated. They cover the artwork's callout
        cut-outs exactly as in Stage A, so the globe layer is unchanged."""
        for callout in self.callouts:
            callout.set_decorative()

    # --- time -----------------------------------------------------------------

    def set_time(self, t: float) -> None:
        self._t = t
        self.update()

    def set_animated(self, on: bool) -> None:
        self._animate = on
        self._sync_timer()

    def _tick(self) -> None:
        # Repainting costs about a third of a CPU core (raster painting). While the
        # user works in another window the globe holds still and only looks twice a
        # second whether this one is active again.
        active = self.window().isActiveWindow()
        self._timer.setInterval(int(1000 / self.FPS) if active else 500)
        if not active:
            return
        self._t += 1.0 / self.FPS
        self.update()

    def _sync_timer(self) -> None:
        if self._animate and self.isVisible():
            self._timer.start()
        else:
            self._timer.stop()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        self._sync_timer()

    def hideEvent(self, event) -> None:  # noqa: N802
        super().hideEvent(event)
        self._timer.stop()

    # --- geometry -------------------------------------------------------------

    def _frame(self) -> tuple[float, float, float, float]:
        """(cx, cy, r, scale) — globe placed as in the reference, scaled by height."""
        w, h = self.width(), self.height()
        s = h / REF_H
        r = REF_R * s
        cx = (REF_CX - REF_X) / REF_W * w
        cy = (REF_CY - REF_Y) * s
        return cx, cy, r, s

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        cx, cy, r, scale = self._frame()
        for callout in self.callouts:
            bx, by = callout.data.box[0], callout.data.box[1]
            callout.place(cx + (bx - REF_CX) / REF_R * r,
                          cy + (by - REF_CY) / REF_R * r, scale)

    # --- static layer ---------------------------------------------------------

    def _make_static(self) -> QPixmap:
        """Cache only decorative artwork; callout holes contain no baked text.

        Width and height use the same reference mapping as the child widgets,
        so the holes stay beneath those widgets at either preview resolution.
        """
        dpr = self.devicePixelRatioF()
        pm = QPixmap(round(self.width() * dpr), round(self.height() * dpr))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pm)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
        # Preserve the sphere's aspect ratio: the globe itself is never
        # stretched. At 1536×1024 the artwork fills the widget exactly.
        _, _, _, scale = self._frame()
        width = REF_W * scale
        left = self._frame()[0] - (REF_CX - REF_X) * scale
        art_w, art_h = self._art.width(), self._art.height()
        right_gap = self.width() - (left + width)
        # Widescreen (Round 2): continue only the outer ribbon strips — no
        # globe content — into the extra width, then feather them into the
        # window base colour. Without this the artwork ended in a visible
        # rectangle and the ribbons stopped dead at its edges.
        # The strips are mirrored so the column touching the artwork is the
        # artwork's own edge column: the junction is continuous, no seam.
        strip = EDGE_STRIP_PX
        if left > 0.5:
            mirrored = self._art.copy(0, 0, strip, art_h).transformed(QTransform().scale(-1, 1))
            painter.drawPixmap(QRectF(0, 0, left + 1, self.height()), mirrored,
                               QRectF(mirrored.rect()))
        if right_gap > 0.5:
            mirrored = self._art.copy(art_w - strip, 0, strip, art_h).transformed(
                QTransform().scale(-1, 1))
            painter.drawPixmap(QRectF(left + width - 1, 0, right_gap + 1, self.height()),
                               mirrored, QRectF(mirrored.rect()))
        painter.drawPixmap(QRectF(left, 0, width, self.height()), self._art,
                           QRectF(self._art.rect()))
        painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_DestinationIn)
        for x0, x1 in ((0.0, left * FEATHER), (self.width(), self.width() - right_gap * FEATHER)):
            if abs(x1 - x0) < 1:
                continue
            ramp = QLinearGradient(x0, 0, x1, 0)
            ramp.setColorAt(0, QColor(0, 0, 0, 0))
            ramp.setColorAt(1, QColor(0, 0, 0, 255))
            painter.fillRect(QRectF(min(x0, x1), 0, abs(x1 - x0), self.height()), ramp)
        if left > 0.5 or right_gap > 0.5:
            # The artwork's darkest background (≈#00050c) is darker than the
            # window base (#010b16); in the extra width that tonal step drew a
            # faint rectangle. Lift only those darkest pixels to the base colour
            # (per-channel max): highlights, ribbons and geography are unchanged.
            # At the canonical 1536×1024 there is no extra width and the
            # artwork is left exactly as extracted.
            painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_DestinationOver)
            painter.fillRect(QRectF(0, 0, self.width(), self.height()), QColor(tk.BG))
            painter.setCompositionMode(QPainter.CompositionMode.CompositionMode_Lighten)
            painter.fillRect(QRectF(0, 0, self.width(), self.height()), QColor(tk.BG))
        painter.end()
        return pm

    # Independent animated accents over the reference artwork.

    def _paint_arcs(self, p: QPainter, cx, cy, r) -> None:
        for start, end, ctrl, colour, width, speed in ARCS:
            a, b, c = _q(start, cx, cy, r), _q(end, cx, cy, r), _q(ctrl, cx, cy, r)
            path = QPainterPath(a)
            path.quadTo(c, b)
            col = ACCENT[colour]
            p.setBrush(Qt.BrushStyle.NoBrush)
            # The source artwork supplies the intricate ribbon composition.
            # Only independently animated travelling light is painted here.
            if speed:
                phase = (hash((start, end)) % 997) / 997.0
                u = (self._t * speed + phase) % 1.0
                self._comet(p, path, u, col, 3.2 * width / 1.6 + 1.5)

    def _comet(self, p: QPainter, path: QPainterPath, u: float, col: str, head: float) -> None:
        """A travelling light: bright head plus a fading tail behind it."""
        p.setPen(Qt.PenStyle.NoPen)
        for k in range(TAIL_STEPS, -1, -1):
            v = u - k * TAIL_SPACING
            if v < 0:
                continue
            pt = path.pointAtPercent(v)
            fade = 1.0 - k / (TAIL_STEPS + 1)
            radius = head * (0.45 + 0.55 * fade)
            g = QRadialGradient(pt, radius)
            g.setColorAt(0, tk.qc("#ffffff", int(235 * fade if k == 0 else 120 * fade)))
            g.setColorAt(0.35, tk.qc(col, int(200 * fade)))
            g.setColorAt(1, tk.qc(col, 0))
            p.setBrush(g)
            p.drawEllipse(pt, radius, radius)
        p.setBrush(Qt.BrushStyle.NoBrush)

    def _paint_flow(self, p: QPainter) -> None:
        """Beads flowing along the ribbon bundles toward the globe."""
        _, _, _, scale = self._frame()
        left = self._frame()[0] - (REF_CX - REF_X) * scale

        def at(pt):
            return QPointF(left + (pt[0] - REF_X) * scale, (pt[1] - REF_Y) * scale)

        for a, c1, c2, b, colour, speed, beads in FLOW_GUIDES:
            path = QPainterPath(at(a))
            path.cubicTo(at(c1), at(c2), at(b))
            for i in range(beads):
                u = (self._t * speed + i / beads) % 1.0
                self._comet(p, path, u, ACCENT[colour], 2.6 * max(scale, 0.8))

    def _paint_nodes(self, p: QPainter, cx, cy, r, s) -> None:
        p.setPen(Qt.PenStyle.NoPen)
        for (rel, colour, size) in NODES.values():
            pt = _q(rel, cx, cy, r)
            col = ACCENT[colour]
            pulse = 0.5 + 0.5 * math.sin(self._t * 2.2 + rel[0] * 9)
            glow_r = (14 + 6 * pulse) * size * max(s, 0.7)
            g = QRadialGradient(pt, glow_r)
            g.setColorAt(0, tk.qc(col, 95))
            g.setColorAt(0.25, tk.qc(col, 45))
            g.setColorAt(1, tk.qc(col, 0))
            p.setBrush(g)
            p.drawEllipse(pt, glow_r, glow_r)
            p.setBrush(tk.qc("#fff6e8" if colour == "orange" else "#effcff", 140))
            p.drawEllipse(pt, 1.6 * size, 1.6 * size)
            # expanding "ping" ring, one every PING_PERIOD seconds per node
            age = (self._t + rel[1] * 3.1) % PING_PERIOD / PING_PERIOD
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.setPen(QPen(tk.qc(col, int(170 * (1 - age))), 1.4))
            ring = (5 + 22 * age) * size * max(s, 0.7)
            p.drawEllipse(pt, ring, ring)
            p.setPen(Qt.PenStyle.NoPen)

    def _paint_particles(self, p: QPainter) -> None:
        w, h = self.width(), self.height()
        p.setPen(Qt.PenStyle.NoPen)
        for (u, v, phase, size, colour) in self._particles:
            twinkle = 0.35 + 0.65 * (0.5 + 0.5 * math.sin(self._t * 1.7 + phase))
            x = (u * w + self._t * 6 * size) % w
            p.setBrush(tk.qc(ACCENT[colour], int(150 * twinkle)))
            p.drawEllipse(QPointF(x, v * h), size * 0.7, size * 0.7)

    def _connectors(self, p: QPainter, cx, cy, r) -> None:
        """Thin leader lines from callouts to their nodes."""
        for a, b, colour in ((_rel(500, 322), _rel(502, 312), "orange"),):
            p.setPen(QPen(tk.qc(ACCENT[colour], 160), 1.0))
            p.drawLine(_q(a, cx, cy, r), _q(b, cx, cy, r))

    def paintEvent(self, _event) -> None:  # noqa: N802
        key = (self.width(), self.height(), self.devicePixelRatioF())
        if self._static is None or self._static_key != key:
            self._static = self._make_static()
            self._static_key = key
        p = QPainter(self)
        p.drawPixmap(0, 0, self._static)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        cx, cy, r, s = self._frame()
        p.setCompositionMode(QPainter.CompositionMode.CompositionMode_Plus)
        self._paint_particles(p)
        p.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceOver)
        self._paint_arcs(p, cx, cy, r)
        self._paint_flow(p)
        self._connectors(p, cx, cy, r)
        p.setCompositionMode(QPainter.CompositionMode.CompositionMode_Plus)
        self._paint_nodes(p, cx, cy, r, s)
        p.setCompositionMode(QPainter.CompositionMode.CompositionMode_SourceOver)
        # fade the bottom edge into the panel below, like the reference
        fade = QLinearGradient(0, self.height() - 26, 0, self.height())
        fade.setColorAt(0, tk.qc(tk.BG, 0))
        fade.setColorAt(1, tk.qc(tk.BG, 230))
        p.fillRect(QRectF(0, self.height() - 26, self.width(), 26), fade)
        p.end()
