"""Defects found on 2026-12-26 by running the package in a real GNOME session."""

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import pytest

from shield.agent.collectors import packet_ingest
from shield.agent.problems import detect_problems

ROOT = Path(__file__).resolve().parents[1]

_INGEST = """
import os, pathlib, sys, time
from shield.agent.store import Store
from shield.common.models import Event
spill = os.environ["SQLITE_TMPDIR"]; store = Store(pathlib.Path(sys.argv[1])); created = 0
for i in range(200):
    before = os.stat(spill).st_mtime_ns
    store.ingest_event(Event(ts=time.time(), kind="file_write", source="kernel", data={
        "pid": 100 + i, "uid": 0, "comm": f"c{i}", "path": f"/tmp/f{i}", "exe": f"/usr/bin/e{i}",
        "process_identity": f"{100 + i}:{i}", "start_ticks": str(i), "ppid": 1, "parent_start_ticks": "13"}))
    created += os.stat(spill).st_mtime_ns != before
assert store.conn.execute("select count(*) from graph_edges").fetchone()[0] > 0
print(created)
"""


def test_storing_an_event_creates_no_temporary_file(tmp_path):
    """Each temporary file became a new file_write event, which created the next one."""
    spill = tmp_path / "spill"
    spill.mkdir()
    out = subprocess.run([sys.executable, "-c", _INGEST, str(tmp_path / "s.db")], cwd=ROOT,
                         env={**os.environ, "SQLITE_TMPDIR": str(spill), "PYTHONPATH": str(ROOT)},
                         capture_output=True, text=True, timeout=120, check=True)
    assert out.stdout.strip() == "0"


def test_the_notifier_unit_needs_no_user_namespace():
    """AppArmor confines user-namespace units on Ubuntu and denies the agent socket."""
    unit = (ROOT / "systemd/user/shield-notify.service").read_text(encoding="utf-8")
    keys = {line.split("=")[0] for line in unit.splitlines() if "=" in line and not line.startswith("#")}
    assert not {k for k in keys if k.startswith(("Private", "Protect"))}, keys
    assert {"NoNewPrivileges", "RestrictAddressFamilies", "RestrictNamespaces"} <= keys


@pytest.mark.parametrize("installed", [False, True])
def test_only_an_installed_packet_collector_can_have_stopped(tmp_path, monkeypatch, installed):
    monkeypatch.setattr(packet_ingest, "INSTALL_DIR", str(tmp_path if installed else tmp_path / "none"))
    rows = []

    class Health:
        def set_collector_health(self, component, backend, healthy, detail, **_):
            rows.append({"component": component, "backend": backend, "healthy": healthy, "detail": detail})

    asyncio.run(packet_ingest.ingest_loop(None, socket_path=str(tmp_path / "absent.sock"),
                                          store=Health(), retry=False))
    assert bool(detect_problems(rows)) is installed


def test_a_graph_error_does_not_discard_another_threads_open_write(tmp_path, monkeypatch):
    from shield.agent.store import GraphIngestError, Store
    from shield.common.models import Event
    from shield.evidence import graph

    store = Store(tmp_path / "s.db")
    monkeypatch.setattr(graph.EvidenceGraph, "ingest", lambda *_: (_ for _ in ()).throw(ValueError("x")))
    # As set_incident_state does: the statement, then (lock released between them) the commit.
    store.conn.execute("INSERT INTO baseline(key,value,set_ts) VALUES('pending','1',0)")
    with pytest.raises(GraphIngestError):
        store.ingest_event(Event(1.0, "kernel", "socket_connect", {
            "pid": 7, "start_ticks": "1", "comm": "x", "remote_ip": "192.0.2.9", "remote_port": 443}))
    store.conn.commit()
    assert store.get_baseline("pending") == "1"
    assert store.conn.execute("SELECT count(*) FROM events").fetchone()[0] == 1
