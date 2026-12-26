"""3.0.0a12: real numbers on the approved cards, and controls that do what they show."""
import time

import pytest

pytest.importorskip("PySide6.QtWidgets")
from PySide6.QtCore import QObject, Signal  # noqa: E402
from PySide6.QtGui import QFontMetrics  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from shield.agent.dashboard import bounded_since, summary  # noqa: E402
from shield.agent.store import Store  # noqa: E402
from shield.common.models import Alert, Event  # noqa: E402
from shield.ui.reference.live import NAV_DESTINATIONS, search_field  # noqa: E402
from shield.ui.reference.panels import font  # noqa: E402
from shield.ui.reference.summary import DashboardSummary  # noqa: E402
from shield.ui.reference.window import ReferenceWindow  # noqa: E402


class Client(QObject):
    message_received = Signal(dict)
    connection_status = Signal(bool)

    def __init__(self):
        super().__init__()
        self.sent = []

    def send_command(self, msg):
        self.sent.append(msg)
        return True

    def stop(self):
        pass

    def reply(self, **data):
        request = [m for m in self.sent if m["cmd"] == "dashboard_summary_now"][-1]
        self.message_received.emit({"type": "dashboard_summary",
                                    "data": {"request_id": request["request_id"], **data}})


class Navigator(QObject):
    message = Signal(str)

    def __init__(self):
        super().__init__()
        self.calls = []

    def available(self, name):
        return name in NAV_DESTINATIONS

    def open_page(self, name):
        self.calls.append(("page", name))
        return True

    def open_search(self, text):
        self.calls.append(("search", text))
        return True


@pytest.fixture
def live():
    QApplication.instance() or QApplication([])
    client, navigator = Client(), Navigator()
    window = ReferenceWindow(animate=False, mode="live", client=client, navigator=navigator)
    window.attach_summary(DashboardSummary(client, parent=window))
    yield window, client, navigator
    window.close()


COUNTS = {"events": 12345, "alerts": 0, "incidents_total": 7, "incidents_open": 2, "database": "healthy"}


def test_cards_show_the_agents_numbers_and_forget_them_on_disconnect(live):
    window, client, _nav = live
    client.connection_status.emit(True)
    assert [c._measured for c in window.cards] == ["—"] * 3
    client.reply(**COUNTS)
    assert [c._measured for c in window.cards] == ["12,345", "0", "7"]
    assert window.health._live[1] == "#2fe3c6"
    client.connection_status.emit(False)
    assert [c._measured for c in window.cards] == ["—"] * 3
    assert window.health._live[1] == ""


@pytest.mark.parametrize("change,index", [({"events": None}, 0), ({"alerts": "9"}, 1), ({"incidents_open": None}, 2)])
def test_a_missing_number_is_unavailable_never_zero(live, change, index):
    window, client, _nav = live
    client.connection_status.emit(True)
    client.reply(**{**COUNTS, **change})
    assert window.cards[index]._measured == "—"


def test_a_foreign_or_late_reply_is_ignored_and_an_unverified_database_is_not_green(live):
    window, client, _nav = live
    client.connection_status.emit(True)
    client.message_received.emit({"type": "dashboard_summary", "data": {"request_id": "other", **COUNTS}})
    assert window.cards[0]._measured == "—"
    client.reply(**{**COUNTS, "database": "unknown"})
    assert window.health._live[1] == ""
    client.connection_status.emit(True)
    client.reply(**{**COUNTS, "database": "failed"})
    assert window.health._live[1] == "#f4615f"


def test_bell_gear_and_search_reach_the_existing_screens(live):
    window, _client, navigator = live
    window.topbar.bell.click()
    window.topbar.gear.click()
    window.topbar.search.setText(" 192.0.2.7 ")
    window.topbar.search.returnPressed.emit()
    assert navigator.calls == [("page", "Alerts"), ("page", "Settings"), ("search", "192.0.2.7")]


@pytest.mark.parametrize("text,expected", [
    ("192.0.2.7", ("ip", "192.0.2.7")), ("::1", ("ip", "::1")), ("process_exec", ("kind", "process_exec")),
    ("pid: 42", ("pid", "42")), ("source:kernel", ("source", "kernel")), ("  ", ("kind", ""))])
def test_search_text_selects_one_existing_filter(text, expected):
    assert search_field(text) == expected


def test_summary_counts_the_database_and_reports_none_when_it_cannot(tmp_path):
    path, now = tmp_path / "s.db", time.time()
    store = Store(path, allow_migration=True)
    for age in (10, 20, 100000):
        store.insert_event(Event(ts=now - age, kind="k", source="s", data={}))
    store.insert_alert(Alert(now, "R", "critical", "t", "d", "s", evidence={}, playbook=[]))
    assert summary(path, now - 3600) == {"events": 2, "alerts": 1, "incidents_open": 0, "incidents_total": 0}
    store.close()
    assert set(summary(tmp_path / "missing.db", 0).values()) == {None}


def test_the_window_start_is_bounded():
    assert bounded_since(1000.0 - 50, 1000.0) == 950.0
    for bad in (0, None, True, "x", 1e12, float("nan")):
        assert bounded_since(bad, 1e6) == 1e6 - 86400


def test_production_entry_point_has_no_sample_mode(monkeypatch, tmp_path):
    from shield.ui import command_center

    monkeypatch.setenv("SHIELD_SOCK", str(tmp_path / "none.sock"))
    QApplication.instance() or QApplication([])
    window = command_center.build_window(animate=False)
    try:
        assert window.mode == "live" and all(c._measured == "—" for c in window.cards)
    finally:
        window.close()
    with pytest.raises(SystemExit):
        command_center.main(["--data", "synthetic"])


@pytest.mark.parametrize("width", [1280, 1366, 1536, 1920])
def test_header_and_filter_controls_do_not_overlap(live, width):
    window, _client, _nav = live
    window.resize(width, 1024)
    window.show()
    QApplication.processEvents()
    bar, events = window.topbar, window.recent
    assert bar.search.geometry().right() < bar.agent_dot.geometry().left()
    assert events.tabs.geometry().right() < events.live_label.geometry().left()
    assert events.status_label.geometry().right() < events.tabs.geometry().left()
    assert events.title.isHidden() or events.title.geometry().left() + 135 < events.status_label.geometry().left()
    assert events.title.isHidden() == (width == 1280)


def test_a_long_number_is_never_cut_off(live):
    window, client, _nav = live
    window.resize(1280, 800)
    window.show()
    QApplication.processEvents()
    client.connection_status.emit(True)
    client.reply(**{**COUNTS, "events": 123456789})
    card = window.cards[0]
    width = QFontMetrics(font(card._value_size(), 600)).horizontalAdvance(card._measured)
    assert 75 + width < card.width()
    window.summary.request()
    client.reply(**{**COUNTS, "events": 12})
    assert card._value_size() == 28


def test_the_globe_only_animates_in_the_window_in_use(live, monkeypatch):
    globe = live[0].globe
    before = globe._t
    monkeypatch.setattr(ReferenceWindow, "isActiveWindow", lambda _self: False)
    globe._tick()
    assert globe._t == before and globe._timer.interval() == 500
    monkeypatch.setattr(ReferenceWindow, "isActiveWindow", lambda _self: True)
    globe._tick()
    assert globe._t > before and globe._timer.interval() == 33


@pytest.mark.parametrize(("scopes", "title"), [
    (["active_scan", "capture", "passive"], "ref.agent.paused"), (["active_scan"], "ref.agent.paused_part"),
    ([], "ref.agent.connected")])
def test_the_header_says_when_monitoring_is_paused(live, monkeypatch, scopes, title):
    from shield.ui.i18n import t

    window, client, _navigator = live
    client.connection_status.emit(True)
    assert window.topbar.agent_sub.text() == t("ref.agent.monitoring_unknown"), "not known yet is not normal"
    client.message_received.emit({"type": "monitoring_state", "data": {"paused": scopes}})
    assert window.topbar.agent_title.text() == t(title)
    client.reply(**COUNTS, paused=scopes)
    assert window.topbar.agent_title.text() == t(title)
    monkeypatch.setattr(window.summary, "_clock", lambda: time.time() + 1000)     # replies stopped
    window.summary.tick()
    assert window.cards[0]._measured == "—" and window.topbar.agent_title.text() == t(title)
    client.connection_status.emit(False)
    assert window.topbar.agent_title.text() == t("ref.agent.disconnected")
