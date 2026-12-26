"""3.0.0a13: every Shield page opens inside the Command Center, not in a second window."""
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("PySide6.QtWidgets")
from PySide6.QtWidgets import QApplication, QWidget  # noqa: E402

from shield.ui.reference.window import MODE_LIVE, ReferenceWindow  # noqa: E402

sys.path.insert(0, str(Path(__file__).parent))


@pytest.fixture
def win(tmp_path, monkeypatch):
    from _reference_fake_agent import build_fixture

    from shield.ui.client import SocketClient

    app = QApplication.instance() or QApplication([])
    db = tmp_path / "fixture.db"
    build_fixture(db, now=time.time())
    monkeypatch.setenv("SHIELD_DB", str(db))
    monkeypatch.setattr(SocketClient, "start", lambda self: None)
    window = ReferenceWindow(animate=False, mode=MODE_LIVE)
    window.resize(1536, 1024)
    window.show()
    app.processEvents()
    yield window
    window.close()
    app.processEvents()


DESTINATIONS = {"Events": "evidence_tab", "Incidents": "incidents_tab", "Timeline": "evidence_tab",
                "Forensics": "advanced_tab", "Explorer": "evidence_tab", "Reports": "reports_tab",
                "Search": "evidence_tab", "Filters": "evidence_tab", "Settings": "settings_tab", "About": "help_tab"}


def shown_windows():
    return [w for w in QApplication.topLevelWidgets() if w.isVisible() and w.windowTitle()]


def test_every_entry_opens_in_the_same_window(win):
    for name, attr in DESTINATIONS.items():
        win.rail.items[name].click()
        QApplication.processEvents()
        assert shown_windows() == [win], name
        assert win.pages.isVisible() and win.pages.window() is win
        assert win.pages.current_page() is getattr(win.pages, attr)
        assert [k for k, i in win.rail.items.items() if i.isChecked()] == [name]
        assert not any(w.isVisible() for w in win._dashboard())


def test_overview_returns_to_the_dashboard_and_keeps_the_pages(win):
    win.rail.items["Settings"].click()
    pages = win.pages
    win.rail.items["Overview"].click()
    assert not pages.isVisible() and all(w.isVisible() for w in win._dashboard())
    assert win.rail.items["Overview"].isChecked()
    win.topbar.bell.click()
    assert win.pages is pages and pages.current_page() is pages.alerts_tab
    assert not any(i.isChecked() for i in win.rail.items.values())     # alerts have no entry of their own


def test_the_rail_follows_the_tabs_of_the_pages(win):
    win.rail.items["Incidents"].click()
    win.pages._show_evidence_tab()
    assert win.rail.items["Explorer"].isChecked()
    win.pages.show_incident("none")
    assert win.rail.items["Incidents"].isChecked()


@pytest.mark.parametrize("size", [(1280, 800), (1536, 1024), (1920, 1080)])
def test_pages_stay_inside_their_area(win, size):
    win.rail.items["Settings"].click()
    win.resize(*size)
    QApplication.processEvents()
    assert win.pages.geometry().getRect() == (228, 90, size[0] - 245, size[1] - 107)
    assert win.pages.width() >= win.pages.minimumSizeHint().width()


def test_a_page_opens_at_its_top(win):
    win.rail.items["Timeline"].click()
    area = win.pages.evidence_tab.parentWidget().parentWidget()
    area.verticalScrollBar().setValue(200)
    assert area.verticalScrollBar().value() > 0
    win.rail.items["Explorer"].click()
    assert area.verticalScrollBar().value() == 0


def test_no_page_was_lost_and_the_monitoring_switch_stays(win):
    win.rail.items["Settings"].click()
    count = sum(section.count() for section in win.pages._section_tabs)
    assert count == 18 and win.pages.tabs.tabBar().isVisible()
    assert win.pages.monitoring_control.isVisible()


def test_changing_the_appearance_leaves_the_command_center_alone(win):
    win.rail.items["Settings"].click()
    app = QApplication.instance()
    before = app.styleSheet()
    win.pages._on_appearance_changed("light")
    assert app.styleSheet() == before and "#f5f7fa" in win.pages.styleSheet()


def test_closing_releases_the_pages(win):
    win.rail.items["Settings"].click()
    pages: QWidget = win.pages
    closed = []
    pages.store.close = lambda real=pages.store.close: (closed.append(1), real())
    win.close()
    assert closed == [1] and win.navigator.window is None
