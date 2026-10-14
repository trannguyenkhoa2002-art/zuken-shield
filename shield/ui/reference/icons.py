"""Line icons drawn for the reference-locked UI (original SVG paths, 24×24).

Stroke icons in the style of the reference (rounded caps, 1.8 px stroke). They
are authored here rather than copied from an icon set, so no third-party asset
or licence is involved. `icon_pixmap` renders one at any size and colour.
"""

from __future__ import annotations

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

_PATHS = {
    "event_shield": '<path d="M3 3h8v6H8v3H3zM13 3h8v9h-5V9h-3zM3 14h5v2h3v5H3zM16 14h5v7h-8v-5h3z" fill="currentColor" stroke="none"/><path d="m12 8 4 2v4l-4 3-4-3v-4z" fill="currentColor" stroke="#052932" stroke-width="1"/>',
    "home": '<path d="M3 11.5 12 4l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z" fill="currentColor" stroke="none"/>',
    "events": '<path d="M5 3h13v4H5zM5 10h9M5 17h13v4H5zM3 5H2v8h3M19 19h3v-8h-3"/><circle cx="6" cy="5" r=".7" fill="currentColor"/><circle cx="6" cy="19" r=".7" fill="currentColor"/>',
    "incidents": '<path d="M12 2.8 19.8 7.3v9.4L12 21.2l-7.8-4.5V7.3z"/><path d="M12 7.6v6"/><circle cx="12" cy="16.6" r=".9" fill="currentColor"/>',
    "timeline": '<path d="M3 7h12M19 7h2M3 17h4M11 17h10"/><circle cx="17" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>',
    "forensics": '<path d="m8 13-5 7h18l-5-7M12 3a4 4 0 0 0-4 4c0 3 4 8 4 8s4-5 4-8a4 4 0 0 0-4-4z"/><circle cx="12" cy="7" r="1.1"/>',
    "explorer": '<path d="M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2h8.5A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z"/><path d="M3 10h18"/>',
    "reports": '<path d="M6 3h8l5 5v12a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/><path d="M14 3v5h5M8.5 13h7M8.5 17h7"/>',
    "search": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m15.5 15.5 5 5"/>',
    "filters": '<path d="M3.5 5h17l-6.5 8v6l-4-2v-4z"/>',
    "indicators": '<rect x="3.5" y="3.5" width="17" height="17" rx="2"/><path d="m7 16 4-5 3 3 4-6"/><path d="M15 8h3v3"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M12 2.8 14 5l3-.6 1 2.9 2.8 1.2-.6 3 1.6 2.5-2.3 2-.2 3-3 .3-1.9 2.4-2.4-1.7-2.4 1.7L7.7 19l-3-.3-.2-3-2.3-2 1.6-2.5-.6-3L6 7.3l1-2.9 3 .6z"/>',
    "about": '<circle cx="12" cy="12" r="9"/><path d="M12 11v6"/><circle cx="12" cy="7.8" r=".7" fill="currentColor"/>',
    "bell": '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/>',
    "minimize": '<path d="M5 12h14"/>',
    "maximize": '<rect x="5" y="5" width="14" height="14" rx="1"/>',
    "close": '<path d="m6 6 12 12M18 6 6 18"/>',
    "pin": '<path d="m14.5 3.5 6 6-3 1-3.5 3.5-.5 4-2.5-2.5L6 20l-.2-.2 4.5-5L7.5 12l4-.5L15 8z"/>',
    "copy": '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5.5A1.5 1.5 0 0 0 14.5 4h-9A1.5 1.5 0 0 0 4 5.5v9A1.5 1.5 0 0 0 5.5 16H8"/>',
    "pause": '<path d="M9 6v12M15 6v12"/>',
    "expand": '<path d="M14 4h6v6M20 4l-7 7M10 20H4v-6M4 20l7-7"/>',
    "warning": '<path d="M12 3.5 2.8 19.5h18.4z" fill="currentColor" stroke="none"/><path d="M12 9.5v5" stroke="#1a1206" stroke-width="2.2"/><circle cx="12" cy="17.2" r="1.1" fill="#1a1206" stroke="none"/>',
    "warning_line": '<path d="M12 4 3 19.5h18z"/><path d="M12 10v4.5"/><circle cx="12" cy="17" r=".7" fill="currentColor"/>',
    "gear_solid": '<circle cx="12" cy="12" r="3.2"/><path d="M12 3.5v2.3M12 18.2v2.3M3.5 12h2.3M18.2 12h2.3M6 6l1.6 1.6M16.4 16.4 18 18M6 18l1.6-1.6M16.4 7.6 18 6"/>',
    "usb": '<path d="M12 3v15"/><circle cx="12" cy="19.5" r="1.8"/><path d="m9.5 6.5 2.5-3.5 2.5 3.5M12 13l-4-2.5V8M12 15.5l4-2.5v-2.5"/><rect x="14.8" y="8.3" width="2.4" height="2.4"/><circle cx="8" cy="7.2" r="1.2"/>',
    "network": '<circle cx="12" cy="6" r="2.2"/><circle cx="6" cy="17.5" r="2.2"/><circle cx="18" cy="17.5" r="2.2"/><path d="M12 8.2v3.8M12 12l-4.6 3.8M12 12l4.6 3.8"/>',
    "process": '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="3"/><path d="M12 3.5v3M12 17.5v3M3.5 12h3M17.5 12h3"/>',
    "file": '<path d="M7 3h7l4 4v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z"/>',
    "file_solid": '<path d="M7 3h7l4 4v13a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z" fill="currentColor"/><path d="M9 12h6M9 16h6" stroke="#1a1206"/>',
    "gear_fill": '<circle cx="12" cy="12" r="6.5" fill="currentColor" stroke="none"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.2 5.2l2.1 2.1M16.7 16.7l2.1 2.1M5.2 18.8l2.1-2.1M16.7 7.3l2.1-2.1" stroke-width="3"/><circle cx="12" cy="12" r="2.6" fill="#0a1622" stroke="none"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/>',
    "alarm": '<path d="M7 18v-6a5 5 0 0 1 10 0v6z" fill="currentColor" stroke="none"/><path d="M5 20h14M12 3.5v1.5M4.5 7l1.2 1M19.5 7l-1.2 1"/>',
    "cube": '<path d="M12 3 4 7.5v9L12 21l8-4.5v-9z" fill="currentColor" fill-opacity=".2"/><path d="M4 7.5 12 12l8-4.5M12 12v9"/>',
    "windows": '<path d="M4 5.5 11 4.5v7H4zM13 4.2l7-1v8.3h-7zM4 12.5h7v7l-7-1zM13 12.5h7v8.3l-7-1z" fill="currentColor" stroke="none"/>',
    "arrow_up": '<path d="M12 19V5M6.5 10.5 12 5l5.5 5.5"/>',
    "arrow_right": '<path d="M4 12h15M13.5 6.5 19 12l-5.5 5.5"/>',
    "kbd": '<rect x="3" y="6" width="18" height="12" rx="2"/>',
}


def svg(name: str, color: str, stroke: float = 1.8) -> bytes:
    body = _PATHS[name].replace("currentColor", color)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
            f'stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" '
            f'stroke-linejoin="round">{body}</svg>').encode()


def icon_pixmap(name: str, color: str, size: int, *, stroke: float = 1.8,
                dpr: float = 1.0) -> QPixmap:
    renderer = QSvgRenderer(QByteArray(svg(name, color, stroke)))
    pixmap = QPixmap(int(size * dpr), int(size * dpr))
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    renderer.render(painter, QRectF(0, 0, size * dpr, size * dpr))
    painter.end()
    pixmap.setDevicePixelRatio(dpr)
    return pixmap


def paint_icon(painter: QPainter, name: str, color: str, rect: QRectF, stroke: float = 1.8) -> None:
    QSvgRenderer(QByteArray(svg(name, color, stroke))).render(painter, rect)


def qicon(name: str, color: str, size: int = 22) -> QIcon:
    return QIcon(icon_pixmap(name, color, size, dpr=2.0))


NAMES = tuple(_PATHS)
