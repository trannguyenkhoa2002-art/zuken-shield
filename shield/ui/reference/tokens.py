"""Design tokens of the reference-locked UI (Sprint 6, Task 047, Stage A).

Every value here was measured from the user-approved reference image
`ZUKEN_SHIELD_UI_REFERENCE_1536x1024.png` (SHA-256 27491b62…49760) by pixel
sampling and edge scanning at its native 1536 × 1024 size. The reference is the
specification: change a value only to get closer to it.
"""

from __future__ import annotations

from PySide6.QtGui import QColor

# --- canonical viewport ------------------------------------------------------
REF_W, REF_H = 1536, 1024

# --- surfaces ---------------------------------------------------------------
BG = "#010b16"            # window base (sampled #010b18 / #010b15)
BG_DEEP = "#00050c"       # gutters between panels
PANEL = "#03111d"         # panel body
PANEL_TOP = "#061826"     # panel header tint (table header band)
PANEL_BORDER = "#0e2738"  # 1px panel border
PANEL_BORDER_HI = "#16384d"
ROW_ALT = "#030f1b"
FIELD = "#00131f"         # search field
FIELD_BORDER = "#1d4a5a"

# --- text -------------------------------------------------------------------
TEXT = "#e3edf5"
TEXT_SOFT = "#c3d3e0"
TEXT_DIM = "#8a9fb2"
TEXT_FAINT = "#5b7083"
TITLE = "#9cc6e4"         # panel titles: "RECENT EVENTS", "EVENT INSPECTOR"

# --- accents ----------------------------------------------------------------
CYAN = "#22d8c6"          # teal/cyan illumination, healthy
CYAN_BRIGHT = "#2fe3c6"   # agent dot (sampled)
CYAN_GLOW = "#0ebaa3"     # ring
SKY = "#37b8d3"           # toggle / links
BLUE = "#4f86f0"          # informational (donut blue sampled #567fe0)
ORANGE = "#f7a24b"        # warning (donut orange sampled #faa64f)
AMBER = "#fdc345"         # "Suspicious" badge
RED = "#f4615f"           # critical (donut red sampled #f86e69)
PURPLE = "#9b6cf2"
GREEN = "#2fe3a0"

SELECT_BG = "#2a2216"     # selected row (sampled)
SELECT_BORDER = "#c98a2c"

FONT = "Noto Sans"
FONT_DISPLAY = "Noto Sans Display"


def qc(hex_color: str, alpha: int | None = None) -> QColor:
    color = QColor(hex_color)
    if alpha is not None:
        color.setAlpha(alpha)
    return color


# --- measured geometry at 1536 × 1024 (x, y, w, h) ---------------------------
# Edge scans of the reference: panel borders found at these coordinates.
GEOMETRY = {
    "topbar": (0, 0, 1536, 77),
    "rail": (12, 90, 203, 917),
    "card_events": (238, 90, 286, 107),
    "card_alerts": (536, 90, 303, 107),
    "card_investigations": (852, 90, 304, 107),
    "globe": (228, 197, 929, 353),
    "recent_events": (228, 550, 929, 235),
    "timeline": (228, 795, 929, 202),
    "health": (1171, 90, 346, 147),
    "inspector": (1171, 249, 346, 561),
    "top_types": (1171, 819, 346, 184),
}
