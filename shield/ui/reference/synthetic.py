"""SYNTHETIC prototype data for the Stage A visual prototype — NOT Shield data.

Nothing in this module comes from a Shield database, agent, socket or network.
The values reproduce the user-approved reference image so its layout can be
matched. Two deliberate differences from the reference text:

- every IP address is replaced by an RFC 5737 documentation address
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24): the repository is public and
  must not carry real or LAN addresses;
- the dataset is labelled synthetic (`SYNTHETIC = True`), and the window shows a
  "SYNTHETIC PREVIEW DATA" marker, so no value can be mistaken for live health,
  geolocation or detection.

Stage B (not authorised yet) replaces this module with read-only Shield data.
"""

from __future__ import annotations

from dataclasses import dataclass, field

SYNTHETIC = True
MARKER = "SYNTHETIC PREVIEW DATA"

IP_SSH = "203.0.113.23"
IP_NETCHANGE = "198.51.100.45"
IP_OUTBOUND = "192.0.2.23"


@dataclass(frozen=True)
class Stat:
    key: str
    title: str
    value: str
    delta: str
    accent: str
    icon: str
    bars: tuple[float, ...]


def _bars(seed: int, n: int, rise: float) -> tuple[float, ...]:
    """Deterministic sparkline: noisy, rising towards the right like the reference."""
    out, x = [], seed
    for i in range(n):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        noise = (x % 1000) / 1000.0
        base = 0.08 + rise * (i / n) ** 3
        spike = 0.55 if (x >> 7) % 9 == 0 and i > n * 0.55 else 0.0
        out.append(min(1.0, base + noise * (0.18 + 0.5 * (i / n) ** 2) + spike))
    out[-1], out[-3] = 1.0, 0.92
    return tuple(out)


STATS = (
    Stat("events", "Events Today", "12,482", "12%", "cyan", "event_shield", _bars(7, 30, 0.55)),
    Stat("alerts", "Alerts", "27", "3", "red", "alarm", _bars(11, 34, 0.6)),
    Stat("investigations", "Investigations", "5", "2 active", "blue", "windows", _bars(3, 30, 0.65)),
)

HEALTH_PERCENT = 100          # synthetic — never shown as real health
HEALTH_ITEMS = ("Agent", "Database", "Audit", "UI")


@dataclass(frozen=True)
class Callout:
    title: str
    detail: str
    count: str
    color: str
    icon: str
    # anchor of the callout box in reference pixels (x, y, w, h)
    box: tuple[int, int, int, int]
    disc_inset: int = 0      # icon disc centre, from the box's left edge


CALLOUTS = (
    Callout("SSH Authentication", IP_SSH, "3 events", "orange", "warning", (373, 252, 166, 70)),
    Callout("Process Activity", "svchost.exe", "7 events", "blue", "gear_fill", (898, 268, 185, 69), 24),
    Callout("USB Connection", "DESKTOP-01", "2 events", "cyan", "usb", (444, 423, 162, 69)),
    Callout("Network Change", IP_NETCHANGE, "4 events", "red", "network", (921, 452, 193, 68), 28),
)


@dataclass(frozen=True)
class Event:
    time: str
    event_id: str
    type: str
    source: str
    description: str
    color: str
    icon: str


EVENTS = (
    Event("14:23:11", "EVT-2026-001482", "Authentication", "Auth Log",
          f"Failed password for root from {IP_SSH}", "orange", "warning"),
    Event("14:22:58", "EVT-2026-001481", "Process", "System",
          "Process started: svchost.exe (PID 4321)", "purple", "process"),
    Event("14:22:40", "EVT-2026-001480", "USB", "System",
          "USB device connected: Kingston DataTraveler", "blue", "usb"),
    Event("14:21:15", "EVT-2026-001479", "Network", "Firewall",
          f"Outbound connection to {IP_OUTBOUND}", "red", "network"),
    Event("14:20:03", "EVT-2026-001478", "File", "File Monitor",
          "File created: C:\\Users\\Public\\temp\\data.tmp", "cyan", "file"),
)

EVENT_TABS = ("All", "Security", "System", "Application")


@dataclass(frozen=True)
class Inspector:
    title: str
    badge: str
    fields: tuple[tuple[str, str, str], ...]     # label, value, style
    details: str
    related: tuple[tuple[str, str, str], ...]    # label, value, style


INSPECTOR = Inspector(
    "SSH Authentication", "Suspicious",
    (("Event ID", "EVT-2026-001482", ""), ("Time", "2026-10-13 14:23:11", ""),
     ("Source", "Auth Log", ""), ("Host", "server-01", "link"), ("User", "root", ""),
     ("IP Address", IP_SSH, "copy"), ("Result", "Failed", "critical")),
    f"Failed password for root\nfrom {IP_SSH} port 54022\nssh2",
    (("Related Events", "7", ""), ("Same Source IP", "12", ""), ("Same User", "3", ""),
     ("Timeline View", "Open", "link"), ("Raw Evidence", "View", "link")),
)

TOP_TYPES = (
    ("Process", 38, "blue"), ("Network", 24, "red"), ("Authentication", 18, "orange"),
    ("File System", 12, "cyan"), ("USB", 6, "green"), ("Others", 2, "slate"),
)

TIMELINE_HOURS = ("09:00", "10:00", "11:00", "12:00", "13:00", "14:00", "15:00")
TIMELINE_CURSOR = 0.792       # fraction of the track width (reference: x≈975)


@dataclass(frozen=True)
class Track:
    label: str
    color: str
    density: float
    seed: int
    segments: tuple[tuple[float, float], ...] = field(default=())


TIMELINE_TRACKS = (
    Track("Authentication", "orange", 0.75, 5, ((0.0, 1.0),)),
    Track("Process", "blue", 0.7, 9, ((0.0, 0.08), (0.24, 1.0))),
    Track("File System", "cyan", 0.55, 13, ((0.08, 0.27), (0.55, 1.0))),
    Track("Network", "red", 0.7, 17, ((0.0, 1.0),)),
    Track("USB Device", "green", 0.5, 21, ((0.0, 1.0),)),
)
