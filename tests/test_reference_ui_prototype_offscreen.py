"""Sprint 6 / Task 047 Stage A — reference-locked visual prototype.

The prototype must (1) reproduce the reference layout geometry, (2) be a real,
animated Qt scene rendered from the running application, (3) stay isolated from
Shield's backend, and (4) never present synthetic values as real data.
"""

from __future__ import annotations

import ast
import ipaddress
import os
import re
import socket
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "shield" / "ui" / "reference"
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


# --- isolation -----------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


# Stage B1 (Task 053) integrates the approved window with EXISTING UI code only.
# Pure, Qt-free view-models are allowed everywhere in the package; the two
# existing integration points are allowed only where they are needed. Backend,
# database, socket, subprocess and network modules stay banned.
ALLOWED_EVERYWHERE = {"shield.ui.reference", "shield.ui.event_catalog", "shield.ui.evidence_view",
                      "shield.ui.timeline_view", "shield.ui.i18n"}
ALLOWED_IN = {
    "__main__.py": {"shield.ui.client"},             # existing IPC client, live mode only
    "live.py": {"shield.ui.__main__", "shield.ui.theme"},  # existing screens, on demand
}


def test_prototype_imports_nothing_from_the_backend():
    for path in sorted(PKG.glob("*.py")):
        allowed = ALLOWED_EVERYWHERE | ALLOWED_IN.get(path.name, set())
        for name in _imports(path):
            if name.startswith("shield"):
                assert any(name == a or name.startswith(a + ".") for a in allowed), (path, name)
                assert not name.startswith(("shield.agent", "shield.evidence")), (path, name)
            for banned in ("sqlite3", "socket", "subprocess", "requests", "urllib", "http"):
                assert name != banned and not name.startswith(banned + "."), (path, name)


def test_existing_ui_does_not_import_the_prototype():
    for path in (ROOT / "shield").rglob("*.py"):
        # 3.0.0a12: the production entry point is the ONE importer, live mode only.
        if PKG in path.parents or path.name == "command_center.py":
            continue
        assert "shield.ui.reference" not in path.read_text(encoding="utf-8"), path


# --- synthetic data is labelled and uses documentation addresses only ---------


def test_synthetic_module_is_labelled_and_addresses_are_documentation_only():
    from shield.ui.reference import synthetic

    assert synthetic.SYNTHETIC is True
    assert "SYNTHETIC" in synthetic.MARKER
    for path in sorted(PKG.glob("*.py")):
        for text in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", path.read_text(encoding="utf-8")):
            addr = ipaddress.ip_address(text)
            assert any(addr in net for net in DOC_NETS), (path.name, text)


# --- geography (decorative) -----------------------------------------------------


def test_coarse_land_mask_is_plausible():
    import numpy as np

    from shield.ui.reference import geo

    lon = np.array([10.0, -30.0, 34.0, 100.0, -100.0, -60.0, 135.0, 0.0])
    lat = np.array([20.0, 30.0, 43.5, 60.0, 40.0, -10.0, -25.0, 0.0])
    #               Sahara  Atlantic Black Sea Siberia  USA   Amazon  Australia  Gulf of Guinea
    assert geo.is_land(lon, lat).tolist() == [True, False, False, True, True, True, True, False]


# --- the window -------------------------------------------------------------------


@pytest.fixture(scope="module")
def app():
    from PySide6.QtWidgets import QApplication

    return QApplication.instance() or QApplication([])


@pytest.fixture
def no_side_effects(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("prototype must not open sockets or start processes")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


@pytest.fixture
def window(app, no_side_effects):
    from shield.ui.reference.window import ReferenceWindow

    win = ReferenceWindow(animate=False)
    win.resize(1536, 1024)
    win.show()
    for _ in range(3):
        app.processEvents()
    try:
        yield win
    finally:
        win.close()
        app.processEvents()


def _rect(widget):
    g = widget.geometry()
    return (g.x(), g.y(), g.width(), g.height())


def test_layout_matches_the_measured_reference_geometry(window):
    from shield.ui.reference import tokens as tk

    actual = {
        "rail": _rect(window.rail), "card_events": _rect(window.cards[0]),
        "card_alerts": _rect(window.cards[1]), "card_investigations": _rect(window.cards[2]),
        "globe": _rect(window.globe), "recent_events": _rect(window.recent),
        "timeline": _rect(window.timeline), "health": _rect(window.health),
        "inspector": _rect(window.inspector), "top_types": _rect(window.top_types),
    }
    for name, got in actual.items():
        want = tk.GEOMETRY[name]
        assert all(abs(a - b) <= 2 for a, b in zip(got, want, strict=True)), (name, got, want)


def test_every_region_of_the_reference_exists_as_real_widgets(window):
    from PySide6.QtWidgets import QTableView

    from shield.ui.reference.globe import Callout

    assert [c.stat.title for c in window.cards] == ["Events Today", "Alerts", "Investigations"]
    callouts = window.globe.findChildren(Callout)
    assert {c.data.title for c in callouts} == {
        "SSH Authentication", "Process Activity", "USB Connection", "Network Change"}
    assert all(c.isVisible() and c.accessibleName() for c in callouts)
    view = window.recent.findChild(QTableView)
    assert view.model().rowCount() == 5 and view.model().columnCount() == 5
    assert view.selectionModel().selectedRows()[0].row() == 0
    assert list(window.rail.items) == ["Overview", "Events", "Incidents", "Timeline", "Forensics",
                                       "Explorer", "Reports", "Search", "Filters", "Indicators",
                                       "Settings", "About"]
    assert window.rail.items["Overview"].isChecked()


def test_synthetic_marker_and_health_disclaimer_are_visible(window):
    assert window.topbar.marker.isVisible()
    assert "SYNTHETIC" in window.topbar.marker.text()
    assert "synthetic" in window.health.accessibleName()
    assert "not a measured" in window.health.toolTip()


def test_unavailable_destinations_say_so_and_do_not_navigate(app, window):
    window.rail.items["Incidents"].click()
    app.processEvents()
    assert window.toast.isVisible()
    assert "not available" in window.toast.text()
    assert window.rail.items["Overview"].isChecked()
    assert not window.rail.items["Incidents"].isChecked()


def test_globe_is_animated_and_stops_when_hidden(app, window):
    from PySide6.QtGui import QImage

    globe = window.globe
    globe.set_time(0.0)
    app.processEvents()
    a = globe.grab().toImage().convertToFormat(QImage.Format.Format_RGB32)
    globe.set_time(1.7)
    app.processEvents()
    b = globe.grab().toImage().convertToFormat(QImage.Format.Format_RGB32)
    assert a != b, "animated layer must change between frames"
    globe.set_animated(True)
    assert globe._timer.isActive()
    window.hide()
    app.processEvents()
    assert not globe._timer.isActive()


def test_ctrl_k_focuses_search(app, window):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    window.activateWindow()
    QTest.keyClick(window, Qt.Key.Key_K, Qt.KeyboardModifier.ControlModifier)
    app.processEvents()
    if window.isActiveWindow():
        assert window.topbar.search.hasFocus()


@pytest.mark.parametrize("size", ["1536x1024", "1920x1080"])
def test_screenshot_entry_point_renders_exact_size(app, no_side_effects, tmp_path, size):
    from PySide6.QtGui import QImage

    from shield.ui.reference.__main__ import main

    out = tmp_path / f"shot_{size}.png"
    assert main(["--screenshot", str(out), "--size", size, "--time", "2.0"]) == 0
    image = QImage(str(out))
    w, h = (int(v) for v in size.split("x"))
    assert (image.width(), image.height()) == (w, h)


def test_decorative_asset_is_bundled():
    from PySide6.QtGui import QImage

    image = QImage(str(PKG / "assets" / "rail_mountains.png"))
    assert (image.width(), image.height()) == (199, 230)
