"""Hybrid globe keeps actual widgets, source-art cutouts and clipping honest."""
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QImage
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from shield.ui.reference.window import ReferenceWindow


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def test_source_art_excludes_all_callout_text():
    asset = Path(__file__).parents[1] / "shield/ui/reference/assets/globe_decorative.png"
    image = QImage(str(asset))
    assert (image.width(), image.height()) == (929, 353)
    for x, y, w, h in [(348, 250, 191, 74), (898, 268, 185, 69),
                        (419, 422, 187, 71), (921, 450, 193, 71)]:
        assert all(image.pixelColor(px - 228, py - 197).alpha() == 0
                   for px in range(x, x + w) for py in range(y, y + h))
    assert image.pixelColor(700 - 228, 220 - 197).alpha() == 255


def test_callout_mouse_and_keyboard_are_real_controls(app):
    win = ReferenceWindow(animate=False)
    try:
        win.show()
        app.processEvents()
        callout = win.globe.callouts[0]
        QTest.mouseClick(callout, Qt.MouseButton.LeftButton)
        assert "live details is not available" in win.toast.text()
        win.toast.hide()
        QTest.keyClick(callout, Qt.Key.Key_Return)
        assert win.toast.isVisible()
        assert "SYNTHETIC" in win.topbar.marker.text()
    finally:
        win.close()


@pytest.mark.parametrize("size", [(1536, 1024), (1920, 1080)])
def test_scaled_callouts_stay_in_globe_and_cache_is_reused(app, size):
    win = ReferenceWindow(animate=False)
    try:
        win.resize(*size)
        win.show()
        app.processEvents()
        scale = win.globe.height() / 353
        for callout in win.globe.callouts:
            assert abs(callout.width() - callout.data.box[2] * scale) <= 1
            assert win.globe.rect().contains(callout.geometry())
        win.globe.grab()
        cached = win.globe._static.cacheKey()
        win.globe.set_time(3)
        app.processEvents()
        win.globe.grab()
        assert win.globe._static.cacheKey() == cached
    finally:
        win.close()
