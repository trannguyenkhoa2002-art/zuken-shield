"""Live numbers of the three cards and the Database health row.

Asks the agent (`dashboard_summary_now`) once connected and every 30 s. Numbers
are shown only while they are current: a lost connection, a missing reply or an
agent without this query returns the cards to "not available".
"""

from __future__ import annotations

import time
import uuid

from PySide6.QtCore import QObject, QTimer, Signal

REFRESH_MS = 30_000
STALE_AFTER_S = 90.0


def start_of_today(now: float) -> float:
    local = time.localtime(now)
    return time.mktime((local.tm_year, local.tm_mon, local.tm_mday, 0, 0, 0, 0, 0, -1))


class DashboardSummary(QObject):
    changed = Signal(object)          # dict of the last accepted reply, or None
    monitoring = Signal(object)       # paused scopes; [] = running; None = not known

    def __init__(self, client, *, clock=time.time, parent=None) -> None:
        super().__init__(parent)
        self._client, self._clock = client, clock
        self._pending = ""
        self._received = 0.0
        self._shown = False
        self.closed = False
        self._timer = QTimer(self)
        self._timer.setInterval(REFRESH_MS)
        self._timer.timeout.connect(self.tick)
        client.message_received.connect(self.on_message)
        client.connection_status.connect(self.on_connection)

    def on_connection(self, connected: bool) -> None:
        if self.closed:
            return
        self.monitoring.emit(None)       # the last known state belongs to the old connection
        if connected:
            self.request()
            self._timer.start()
        else:
            self._timer.stop()
            self._clear()

    def tick(self) -> None:
        if self._shown and self._clock() - self._received > STALE_AFTER_S:
            self._clear()
        self.request()

    def request(self) -> None:
        request_id = uuid.uuid4().hex
        if self._client.send_command({"cmd": "dashboard_summary_now", "request_id": request_id,
                                      "since": start_of_today(self._clock())}):
            self._pending = request_id

    def on_message(self, msg: dict) -> None:
        if self.closed or not isinstance(msg, dict):
            return
        if msg.get("type") == "monitoring_state":
            self._monitoring(msg.get("data"))
            return
        if msg.get("type") != "dashboard_summary":
            return
        data = msg.get("data")
        if not isinstance(data, dict) or not self._pending or data.get("request_id") != self._pending:
            return
        self._pending, self._received, self._shown = "", self._clock(), True
        self._monitoring(data)
        self.changed.emit(data)

    def _monitoring(self, data) -> None:
        paused = data.get("paused") if isinstance(data, dict) else None
        if isinstance(paused, list):
            self.monitoring.emit(paused)

    def _clear(self) -> None:
        self._pending, self._shown = "", False
        self.changed.emit(None)

    def retire(self) -> None:
        if self.closed:
            return
        self.closed = True
        self._timer.stop()
        for signal, slot in ((self._client.message_received, self.on_message),
                             (self._client.connection_status, self.on_connection)):
            try:
                signal.disconnect(slot)
            except (RuntimeError, TypeError):
                pass
