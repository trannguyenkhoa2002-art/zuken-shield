"""Task 082-C-R2 (Codex R1-QA-02): idleness from what was actually observed.

R1 divided the events of the last 60 s by 60 even right after start-up, so a fresh tracker
and a 200-event start-up burst both read as idle. `BackupIdleObserver` divides by the time
actually observed, checks every 5-second span for bursts, needs a complete 60-second
observation (else UNKNOWN), keeps a 60-second cool-down after activity, and restarts its
observation when the wall clock jumps against the monotonic clock. Threshold unchanged
(provisional 5 events/s). Every clock here is injected.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from shield.agent import __main__ as agent
from shield.agent.livestats import LiveStats
from shield.agent.store import Store
from tests.test_t082c_quarantine_recovery import run_one_maintenance_pass

EV = SimpleNamespace(source="journal", kind="process_exec", data={})


class Clocks:
    """A wall clock (for LiveStats) and a monotonic clock (for the observer) moved together."""

    def __init__(self, wall: float = 1_800_000_000.0) -> None:
        self.wall, self.mono = wall, 1000.0

    def advance(self, seconds: float) -> None:
        self.wall += seconds
        self.mono += seconds

    def tracker(self) -> tuple[LiveStats, agent.BackupIdleObserver]:
        live = LiveStats(clock=lambda: self.wall)
        return live, agent.BackupIdleObserver(live, monotonic=lambda: self.mono)


def burst(live: LiveStats, n: int) -> None:
    for _ in range(n):
        live.record(EV)


def state(observer: agent.BackupIdleObserver, threshold: float = 5.0):
    return observer.state(threshold)


def test_1_start_up_with_no_activity_samples_is_unknown():
    clocks = Clocks()
    _live, observer = clocks.tracker()
    idle, detail, info = state(observer)
    assert idle is None and "observed 0.0 s of the 60 s window" in detail and info["events"] == 0


def test_2_a_one_second_start_up_burst_is_active():
    clocks = Clocks()
    live, observer = clocks.tracker()
    burst(live, 200)
    idle, detail, info = state(observer)
    assert idle is False and "active ingestion" in detail
    assert info["rate"] == 200.0                                    # 200 events / 1 s, not / 60 s
    clocks.advance(1.0)
    assert state(observer)[0] is False                              # still active a second later


def test_3_several_bursts_inside_one_minute_are_active():
    clocks = Clocks()
    live, observer = clocks.tracker()
    clocks.advance(61)                                              # a complete quiet observation
    assert state(observer)[0] is True
    for _ in range(3):                                              # 30 events in 1 s, every 15 s
        burst(live, 30)
        clocks.advance(15)
    idle, detail, info = state(observer)
    assert info["rate"] == 1.5                                      # the 60 s average alone looks idle
    assert idle is False and "burst of 6.00 events/s within 5 s" in detail


def test_4_a_burst_followed_by_a_verified_quiet_interval():
    clocks = Clocks()
    live, observer = clocks.tracker()
    burst(live, 200)
    assert state(observer)[0] is False
    clocks.advance(30)
    assert state(observer)[0] is False                              # the burst is still in the window
    clocks.advance(31)                                              # burst rolled out of the history
    idle, detail, _ = state(observer)
    assert idle is False and "cooling down" in detail               # 31 s since the last active verdict
    clocks.advance(30)
    idle, detail, _ = state(observer)
    assert idle is True and detail.startswith("idle:")


def test_5_a_complete_low_rate_minute_is_idle():
    clocks = Clocks()
    live, observer = clocks.tracker()
    for _ in range(60):
        clocks.advance(1.0)
        burst(live, 2)
    idle, detail, info = state(observer)
    assert idle is True and info["observed_s"] >= 60 and info["rate"] <= 2.0


def test_6_no_events_during_a_complete_valid_observation_is_idle():
    clocks = Clocks()
    _live, observer = clocks.tracker()
    clocks.advance(60.5)
    idle, _detail, info = state(observer)
    assert idle is True and info["events"] == 0


def test_7_missing_stale_or_invalid_timestamps_are_unknown():
    assert agent.backup_idle_state(None)[0] is None
    clocks = Clocks()
    live, observer = clocks.tracker()
    live.started_ts = None
    assert state(observer)[0] is None
    live.started_ts = float("nan")
    assert state(observer)[0] is None
    clocks2 = Clocks()
    live2 = LiveStats(clock=lambda: clocks2.wall)
    live2.started_ts = clocks2.wall + 3600                          # "started" in the future
    observer2 = agent.BackupIdleObserver(live2, monotonic=lambda: clocks2.mono)
    idle, detail, _ = state(observer2)
    assert idle is None and "observation restarted" in detail


def test_8_a_wall_clock_jump_restarts_the_observation():
    clocks = Clocks()
    live, observer = clocks.tracker()
    clocks.advance(61)
    assert state(observer)[0] is True
    clocks.wall -= 3600                                             # NTP/RTC step backwards
    idle, detail, info = state(observer)
    assert idle is None and "observation restarted" in detail and info["clock_drift_s"] < 0
    clocks.advance(30)
    assert state(observer)[0] is None                               # the 60 s must be observed again
    clocks.advance(31)
    assert state(observer)[0] is True
    clocks.wall += 7200                                             # and forwards
    assert state(observer)[0] is None


def steady(clocks: Clocks, live: LiveStats, rate: int, seconds: int = 60) -> None:
    for _ in range(seconds):
        clocks.advance(1.0)
        burst(live, rate)


def test_9_active_ingestion_with_the_wal_below_warning_postpones(tmp_path, monkeypatch):
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = {"n": 0}
    monkeypatch.setattr(store, "create_backup", lambda *a, **k: calls.__setitem__("n", calls["n"] + 1))
    clocks = Clocks()
    live = LiveStats(clock=lambda: clocks.wall)
    steady(clocks, live, 20)
    run_one_maintenance_pass(store, tmp_path, monkeypatch, live=live)    # no monitor: WAL not deferring
    detail = {h["metric"]: h for h in store.system_health()}["last_backup"]["detail"]
    store.close()
    assert calls["n"] == 0 and "postponed: active ingestion" in detail


def test_10_a_manual_backup_during_a_start_up_burst_runs_with_every_safety_bound(tmp_path):
    from shield.agent.bus import Bus

    store = Store(tmp_path / "shield.db", allow_migration=True)
    clocks = Clocks()
    live = LiveStats(clock=lambda: clocks.wall)
    burst(live, 500)
    sent = []

    class Ipc:
        async def send_to(self, client, kind, payload):
            sent.append(payload)

        async def broadcast(self, *a):
            pass

    msg = {"cmd": "backup_now", "request_id": "r", "_peer": {"client_id": "c", "uid": 0, "pid": 1}}
    asyncio.run(agent.handle_command(msg, store, None, None, Bus(), Ipc(), None, None, None, {}, None, None,
                                     None, {}, live=live))
    report = store.last_backup_report
    store.close()
    assert agent.backup_idle_state(live)[0] is False                # it IS active
    assert sent[-1]["ok"] is True                                   # manual: exempt from the idle rule
    assert report["worker"]["reaped"] and report["durable"] is True  # same bounded worker + deadline
    assert report["deadline_s"] > 0 and report["manifest"] == "recorded"


def test_11_the_scheduled_backup_runs_once_idleness_is_established(tmp_path, monkeypatch):
    """One maintenance loop: start-up burst -> postponed (no attempt recorded); 70 s later the
    burst and the cool-down are over and the observation is complete -> the backup runs."""
    store = Store(tmp_path / "shield.db", allow_migration=True)
    calls = {"n": 0, "at": []}
    clocks = Clocks()

    def create(*a, **k):
        calls["n"] += 1
        return {"family": "daily", "status": "published", "report": {}}

    monkeypatch.setattr(store, "create_backup", create)
    monkeypatch.setenv("SHIELD_FORENSIC_CHECKPOINT", str(tmp_path / "cp.json"))
    monkeypatch.setenv("SHIELD_PCAP_DIR", str(tmp_path / "pcaps"))
    real_observer = agent.BackupIdleObserver                    # the loop's observer, injected clock
    monkeypatch.setattr(agent, "BackupIdleObserver", lambda live: real_observer(live, monotonic=lambda: clocks.mono))
    live = LiveStats(clock=lambda: clocks.wall)
    burst(live, 200)
    sleeps = {"n": 0}

    async def sleep(delay, result=None):
        sleeps["n"] += 1
        calls["at"].append((calls["n"], store.get_baseline("database_last_backup_attempt")))
        if sleeps["n"] >= 2:
            raise asyncio.CancelledError
        clocks.advance(70)

    monkeypatch.setattr(agent.asyncio, "sleep", sleep)
    from shield.agent.bus import Bus

    async def scenario():
        try:
            await agent.maintenance_loop(store, Bus(max_queue_size=8), None, live)
        except asyncio.CancelledError:
            pass

    asyncio.run(scenario())
    store.close()
    assert calls["at"][0] == (0, None)                              # pass 1: postponed, no attempt
    assert calls["n"] == 1                                          # pass 2: idle -> ran once


def test_12_a_backup_already_running_when_the_next_becomes_due(tmp_path, monkeypatch):
    """Idle and due, but a backup of this database is still running: no second worker, the
    attempt is `skipped_busy`."""
    store = Store(tmp_path / "shield.db", allow_migration=True)
    from shield.agent import backup as backup_mod

    spawned = {"n": 0}
    real = backup_mod.run_worker

    def counting(*a, **k):
        spawned["n"] += 1
        return real(*a, **k)

    monkeypatch.setattr(backup_mod, "run_worker", counting)
    clocks = Clocks()
    live = LiveStats(clock=lambda: clocks.wall)
    clocks.advance(61)
    assert store._backup_lock.acquire(blocking=False)               # the running backup
    try:
        run_one_maintenance_pass(store, tmp_path, monkeypatch, live=live)
    finally:
        store._backup_lock.release()
    row = {h["metric"]: h for h in store.system_health()}["last_backup"]
    store.close()
    assert spawned["n"] == 0 and "skipped_busy" in row["detail"]
