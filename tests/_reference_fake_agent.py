"""Private fake Shield agent for Stage B1 UI tests — NOT the production agent.

A Unix-socket JSON-lines server speaking the existing IPC envelope
(`{"type": ..., "data": ...}`). It answers ONLY the two existing query
commands the reference UI uses, through the REAL `EvidenceQueries` over a
private fixture SQLite file, so payload shapes are the agent's own:

- `expert_search_events` -> `expert_search_events_result`
- `expert_get_event`     -> `expert_get_event_result`
- failures               -> `command_error` with `cmd`, `error`, `request_id`

Test controls: per-command injected error codes (e.g. ``query_timeout``,
``query_busy``, ``audit_failed``), per-command delays, swallowed replies,
pushed `evidence_event` messages and abrupt disconnects. Everything lives in a
temporary directory; nothing touches a production path or the network.
"""

from __future__ import annotations

import json
import os
import socket
import sqlite3
import tempfile
import threading
import time
from pathlib import Path

from shield.agent.store import Store
from shield.common.models import Event
from shield.evidence.queries import EvidenceQueries

NOW = 1_800_000_000.0     # fixed "now" for deterministic fixtures (2027-01-15 UTC)


def build_fixture(db_path: Path, now: float = NOW) -> dict:
    """Deterministic fixture: 6 recent events (one with a linked incident and a
    retained raw line, one with an unknown kind) + 1 event older than 24 h."""
    store = Store(db_path, allow_migration=True)
    events = [
        Event(now - 60, "journal", "ssh_auth_failure", {"remote_ip": "203.0.113.7", "user": "root"},
              event_id="ev-ssh-1", ts_ingested=now - 59.5,
              raw="Failed password for root from 203.0.113.7 port 54022 ssh2"),
        Event(now - 120, "auditd", "process_exec", {"exe": "/usr/bin/curl", "pid": 4321},
              event_id="ev-proc-2", ts_ingested=now - 119),
        Event(now - 180, "kernel", "usb_attach", {"device": "Kingston DataTraveler"},
              event_id="ev-usb-3", ts_ingested=now - 179),
        Event(now - 240, "conn_watch", "outbound_connection", {"remote_ip": "192.0.2.23", "port": 443},
              event_id="ev-net-4", ts_ingested=now - 239),
        Event(now - 300, "fim", "file_modified", {"path": "/etc/hosts"},
              event_id="ev-file-5", ts_ingested=now - 299),
        Event(now - 360, "custom_probe", "totally_new_kind", {"message": "hello"},
              event_id="ev-unknown-6", ts_ingested=0.0),
        Event(now - 3 * 86400, "journal", "ssh_login", {"user": "old"},
              event_id="ev-old-7", ts_ingested=now - 3 * 86400),
    ]
    for event in events:
        store.insert_event(event)
    incident = store.open_or_update_incident(
        correlation_id="SSH_BRUTE", subject="203.0.113.7", title="SSH brute force",
        severity="warning", risk_score=60, evidence_refs=["ev-ssh-1"],
        recommended_action="Review sessions")
    store.close()
    return {"event_ids": [e.event_id for e in events], "incident_id": str(incident["incident_id"]),
            "recent_ids": [e.event_id for e in events[:6]], "old_id": "ev-old-7"}


class FakeAgent:
    def __init__(self, db_path: Path, *, sock_dir: str | None = None) -> None:
        self.db_path = Path(db_path)
        self.dir = tempfile.mkdtemp(prefix="fa-", dir=sock_dir or os.environ.get("TMPDIR"))
        self.sock_path = Path(self.dir) / "a.sock"
        self.errors: dict[str, str] = {}
        self.delays: dict[str, float] = {}
        self.swallow: set[str] = set()
        self.requests: list[dict] = []
        self._clients: list[socket.socket] = []
        self._lock = threading.Lock()
        self._server: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- lifecycle ---------------------------------------------------------------

    def start(self) -> FakeAgent:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(self.sock_path))
        server.listen(4)
        server.settimeout(0.2)
        self._server = server
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self.disconnect_all()
        if self._server is not None:
            self._server.close()
        if self._thread is not None:
            self._thread.join(2)
        try:
            self.sock_path.unlink()
        except FileNotFoundError:
            pass

    def disconnect_all(self) -> None:
        with self._lock:
            clients, self._clients = self._clients, []
        for conn in clients:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            conn.close()

    def pause_accepting(self, paused: bool) -> None:
        """While paused, new connections are accepted and immediately closed."""
        self._refuse = paused

    _refuse = False

    # --- io ------------------------------------------------------------------------

    def push(self, msg_type: str, data: dict) -> None:
        line = (json.dumps({"type": msg_type, "data": data}) + "\n").encode()
        with self._lock:
            clients = list(self._clients)
        for conn in clients:
            try:
                conn.sendall(line)
            except OSError:
                pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            if self._refuse:
                conn.close()
                continue
            with self._lock:
                self._clients.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        db = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        buf = b""
        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(65536)
                except OSError:
                    return
                if not chunk:
                    return
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if line.strip():
                        self._handle(conn, db, json.loads(line))
        finally:
            db.close()
            with self._lock:
                if conn in self._clients:
                    self._clients.remove(conn)

    def _send(self, conn: socket.socket, msg_type: str, data: dict) -> None:
        try:
            conn.sendall((json.dumps({"type": msg_type, "data": data}) + "\n").encode())
        except OSError:
            pass

    def _handle(self, conn, db, msg: dict) -> None:
        self.requests.append(dict(msg))
        cmd = msg.get("cmd")
        if cmd not in ("expert_search_events", "expert_get_event"):
            return                      # the reference UI must not send anything else
        if cmd in self.delays:
            time.sleep(self.delays[cmd])
        if cmd in self.swallow:
            return
        request_id = msg.get("request_id")
        if cmd in self.errors:
            self._send(conn, "command_error", {"cmd": cmd, "error": self.errors[cmd],
                                               "request_id": request_id})
            return
        queries = EvidenceQueries(db, caller="fake-agent-test")
        if cmd == "expert_get_event":
            payload = {"event": queries.get_event(str(msg.get("event_id", "")))}
        else:
            payload = queries.search_events(
                start_time=msg.get("start_time"), end_time=msg.get("end_time"),
                kind=str(msg.get("kind", "")), source=str(msg.get("source", "")),
                origin=str(msg.get("origin", "")), event_id=str(msg.get("event_id", "")),
                incident_id=str(msg.get("incident_id", "")), alert_id=msg.get("alert_id"),
                filters=msg.get("filters"), limit=msg.get("limit", 100),
                cursor=str(msg.get("cursor", "")))
        payload["request_id"] = request_id
        self._send(conn, cmd + "_result", payload)
