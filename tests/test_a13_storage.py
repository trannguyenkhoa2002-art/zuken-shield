"""3.0.0a13: findings of the operations review of 27/12/2026 (disk writes, pruning, daily backup)."""
import asyncio
import concurrent.futures
import sqlite3
import threading
import time

import pytest

import shield.agent.__main__ as agent
import shield.agent.store as store_module
from shield.agent.bus import Bus
from shield.agent.store import Store
from shield.common.models import Event


def execs(count, ts=None, start=0):
    base = time.time() if ts is None else ts
    return [Event(base + i / 1000, "kernel", "file_write",
                  {"pid": 1000 + i, "start_ticks": str(i + 1), "uid": 1000, "exe": f"/opt/t/prog-{i}",
                   "comm": f"p{i}", "path": f"/srv/data/{i}"})
            for i in range(start, start + count)]


def count(store, table):
    return store.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.db", allow_migration=True)
    yield s
    s.close()


class Ipc:
    async def broadcast(self, *_a):
        pass


class Seen:
    def __init__(self):
        self.events = []

    def handle_event(self, ev):
        self.events.append(ev)
        return []


def consume(store, events, *, governor=None, seconds=0.9):
    async def go():
        bus, seen = Bus(), Seen()
        task = asyncio.create_task(agent.run_event_consumer(
            bus, Bus(), store, [seen], Ipc(), governor=governor))
        await asyncio.sleep(0)
        for ev in events:
            await bus.publish(ev)
        await asyncio.sleep(seconds)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return seen.events
    return asyncio.run(go())


def test_a_batch_stores_the_same_rows_as_single_writes(tmp_path):
    one, many = (Store(tmp_path / n, allow_migration=True) for n in ("one.db", "many.db"))
    events = execs(60)
    for ev in events:
        one.ingest_event(ev)
    many.ingest_events(events)
    for sql in ("SELECT ts,source,kind,data,event_id FROM events ORDER BY id",
                "SELECT entity_id,entity_type,canonical_key,attributes,observation_count FROM graph_entities ORDER BY 1",
                "SELECT edge_id,evidence_refs,observation_count,last_seen FROM graph_edges ORDER BY 1"):
        assert one.conn.execute(sql).fetchall() == many.conn.execute(sql).fetchall()
    one.close()
    many.close()


def test_a_batch_writes_far_less(tmp_path):
    sizes = []
    for name, batch in (("one.db", 1), ("many.db", 50)):
        s = Store(tmp_path / name, allow_migration=True)
        s.ingest_events(execs(3000))
        s.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        s.conn.execute("PRAGMA wal_autocheckpoint=0").fetchone()
        rest = execs(200, start=5000)
        for i in range(0, 200, batch):
            s.ingest_events(rest[i:i + batch])
        sizes.append((tmp_path / f"{name}-wal").stat().st_size)
        s.close()
    assert sizes[1] * 3 < sizes[0], sizes


def test_the_consumer_stores_and_detects_every_event_in_order(store, monkeypatch):
    batches = []
    real = store.ingest_events
    monkeypatch.setattr(store, "ingest_events", lambda evs: (batches.append(len(evs)), real(evs)))
    events = execs(120)
    assert consume(store, events, seconds=1.5) == events
    assert count(store, "events") == 120 and batches and max(batches) == agent.EVENT_BATCH_MAX


def test_one_bad_event_does_not_cost_the_others(store):
    events = execs(10)
    broken = store.ingest_events
    calls = []

    def fail(evs):
        calls.append(len(evs))
        with store.conn:
            store._insert_event_row(evs[0])
            raise ValueError("graph refused")
    store.ingest_events = fail
    assert consume(store, events) == events
    store.ingest_events = broken
    assert calls and count(store, "events") == 10       # nothing of the failed batch twice
    ids = [r[0] for r in store.conn.execute("SELECT event_id FROM events")]
    assert len(ids) == len(set(ids))


def test_events_taken_from_the_queue_are_stored_when_the_agent_stops(store):
    assert consume(store, execs(5), seconds=0.1) == []
    assert count(store, "events") == 5


def test_a_batch_still_queued_for_a_thread_is_stored_at_stop(store):
    async def go():
        loop = asyncio.get_running_loop()
        pool = concurrent.futures.ThreadPoolExecutor(1)
        loop.set_default_executor(pool)
        release = threading.Event()
        pool.submit(release.wait, 10)
        bus = Bus()
        task = asyncio.create_task(agent.run_event_consumer(bus, Bus(), store, [], Ipc()))
        await asyncio.sleep(0)
        for ev in execs(50):
            await bus.publish(ev)
        await asyncio.sleep(0.3)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        release.set()
    asyncio.run(go())
    assert count(store, "events") == 50
    assert {r[0] for r in store.conn.execute("SELECT observation_count FROM graph_edges")} == {1}


def test_stopping_during_the_one_by_one_writes_loses_nothing(store, monkeypatch):
    def refuse(_evs):
        raise ValueError("graph refused")
    single = store.ingest_event

    def slow(ev):
        time.sleep(0.02)
        single(ev)
        if ev.data["pid"] % 5 == 0:
            raise store_module.GraphIngestError("refused")
    monkeypatch.setattr(store, "ingest_events", refuse)
    monkeypatch.setattr(store, "ingest_event", slow)
    done = consume(store, execs(50), seconds=0.2)
    assert len(done) < 50 and count(store, "events") == 50
    assert {r[0] for r in store.conn.execute("SELECT observation_count FROM graph_edges")} == {1}


def test_a_failed_health_note_does_not_repeat_the_batch(store, monkeypatch):
    def full(*_a):
        raise sqlite3.OperationalError("database or disk is full")
    monkeypatch.setattr(store, "touch_collector_event", full)
    store.ingest_events(execs(5))
    assert count(store, "events") == 5


def test_a_paused_class_is_counted_once_per_event(store):
    governor = agent.PersistenceGovernor(low_value=frozenset({("kernel", "*")}))
    governor.paused, governor.pause_reason, governor.paused_since = True, "test", time.time()
    governor.update = lambda _m: None
    consume(store, execs(7), governor=governor)
    assert governor.skipped == {"kernel:file_write": 7} and count(store, "events") == 0


# --- pruning -------------------------------------------------------------------------


def test_edges_of_deleted_events_go_first_with_their_nodes(store, monkeypatch):
    monkeypatch.setattr(store_module, "GRAPH_PRUNE_STEP", 40)
    now = time.time()
    store.ingest_events(execs(200, ts=now - 1000))
    store.ingest_events(execs(200, ts=now, start=1000))
    live = count(store, "graph_edges") // 2
    store.conn.execute("DELETE FROM events WHERE ts < ?", (now - 500,))
    store.conn.commit()
    # A cursor far behind them: the round trip alone would not reach them in this slice.
    store.set_baseline(store_module.GRAPH_PRUNE_CURSOR_KEY, str(live + 1))
    result = store._prune_graph_slice(max_edges=2 * live)
    assert result["edges_removed"] == live == count(store, "graph_edges")
    assert live
    left = {r[0] for r in store.conn.execute("SELECT src_id FROM graph_edges UNION SELECT dst_id FROM graph_edges")
            if not r[0].startswith("host:")}
    assert {r[0] for r in store.conn.execute(
        "SELECT entity_id FROM graph_entities WHERE entity_type != 'host'")} == left


def test_old_edges_that_stay_do_not_block_the_ones_behind_them(store, monkeypatch):
    monkeypatch.setattr(store_module, "GRAPH_PRUNE_STEP", 10)
    now = time.time()
    old = execs(60, ts=now - 1000)
    store.ingest_events(old)
    store.ingest_events(execs(20, ts=now, start=1000))
    # The oldest 30 are kept as incident evidence.
    store.conn.execute("PRAGMA foreign_keys=OFF")
    for ev in old[:30]:
        store.conn.execute("INSERT INTO incident_refs(incident_id, ref_kind, ref_id, ts) VALUES ('i', 'evidence', ?, 1)",
                           (ev.event_id,))
    store.conn.execute("DELETE FROM events WHERE ts < ? AND event_id NOT IN "
                       "(SELECT ref_id FROM incident_refs)", (now - 500,))
    store.conn.commit()
    for _ in range(12):
        store._prune_graph_slice(max_edges=80)
    refs = " ".join(r[0] for r in store.conn.execute("SELECT evidence_refs FROM graph_edges"))
    assert all(ev.event_id in refs for ev in old[:30]) and not any(ev.event_id in refs for ev in old[30:])


def test_a_cursor_of_an_older_release_starts_again(store):
    store.ingest_events(execs(5))
    for bad in ("e3b0c44298fc1c149afbf4c8996fb924", "9" * 40):
        store.set_baseline(store_module.GRAPH_PRUNE_CURSOR_KEY, bad)
        store.set_baseline(store_module.GRAPH_ENTITY_CURSOR_KEY, bad)
        assert store._prune_graph_slice()["edges_scanned"] == count(store, "graph_edges")


def test_garbage_that_comes_back_does_not_stop_the_size_cap(store, monkeypatch):
    """Review finding: every pass saw 25 % garbage nodes and no event was ever trimmed."""
    for minimum in (store_module.GRAPH_FIRST_MIN_NODES, 1):      # small sample; then the other guard
        monkeypatch.setattr(store_module, "GRAPH_FIRST_MIN_NODES", minimum)
        trimmed = 0
        for turn in range(6):
            for ev in execs(300, start=300 * turn):
                ev.data.pop("start_ticks")                      # nodes without an edge
                store.ingest_event(ev)
            trimmed += store._enforce_size_cap(1, batch=100)
        assert trimmed >= 200, minimum


def test_events_are_not_trimmed_while_a_quarter_of_the_nodes_is_garbage(store, monkeypatch):
    monkeypatch.setattr(store_module, "GRAPH_FIRST_MIN_NODES", 10)
    store.ingest_events(execs(100))
    nodes = count(store, "graph_entities")
    store.conn.executemany(
        "INSERT INTO graph_entities(entity_id,entity_type,canonical_key,first_seen,last_seen) "
        "VALUES (?, 'file', ?, 1, 1)", ((f"x{i}", f"/var/tmp/etilqs_{i}") for i in range(nodes)))
    store.conn.commit()
    assert store._enforce_size_cap(1) == 0
    assert count(store, "events") == 100 and count(store, "graph_entities") == nodes
    assert store._enforce_size_cap(1) > 0               # the garbage is gone: the cap acts on events again


def test_the_lock_is_free_between_the_steps(store, monkeypatch):
    monkeypatch.setattr(store_module, "GRAPH_PRUNE_STEP", 25)
    store.ingest_events(execs(200))
    store.conn.execute("DELETE FROM events")
    store.conn.commit()
    store.conn.drain_lock_stats()
    steps = []
    real = store_module.EvidenceGraph.prune
    monkeypatch.setattr(store_module.EvidenceGraph, "prune", lambda self, *a, **k: (
        steps.append(store.conn.in_transaction), real(self, *a, **k))[1])
    store._prune_graph_slice(max_edges=200)
    assert len(steps) >= 8 and not any(steps)           # each step begins outside a transaction


# --- the daily backup ------------------------------------------------------------------


def test_a_due_backup_waits_for_an_idle_minute_but_not_for_ever(store):
    assert not agent.backup_waited_enough(store)
    since = float(store.get_baseline(agent.BACKUP_WAITING_KEY))
    assert not agent.backup_waited_enough(store)
    assert float(store.get_baseline(agent.BACKUP_WAITING_KEY)) == since
    store.set_baseline(agent.BACKUP_WAITING_KEY, str(time.time() - agent.BACKUP_IDLE_PATIENCE_S - 1))
    assert agent.backup_waited_enough(store)
    store.set_baseline(agent.BACKUP_WAITING_KEY, str(time.time() + 9999))      # clock went back
    assert not agent.backup_waited_enough(store)


def test_the_loop_makes_the_overdue_backup_on_a_busy_machine(store, monkeypatch):
    made = []

    async def backup(_store, family):
        made.append(family)
        return {"status": "failed_io", "family": family, "detail": "test"}
    monkeypatch.setattr(agent, "run_backup", backup)
    monkeypatch.setattr(agent, "backup_idle_state", lambda *_a: (False, "active ingestion"))

    def one_pass():
        async def go():
            task = asyncio.create_task(agent.maintenance_loop(store, Bus()))
            await asyncio.sleep(1.0)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        asyncio.run(go())
    one_pass()
    assert made == []
    store.set_baseline(agent.BACKUP_WAITING_KEY, str(time.time() - agent.BACKUP_IDLE_PATIENCE_S - 1))
    one_pass()
    assert made == []                                    # just started: a busy moment
    monkeypatch.setattr(agent, "BACKUP_START_GRACE_S", 0)
    monkeypatch.setattr(agent, "backup_idle_state", lambda *_a: (None, "unknown"))
    one_pass()
    assert made == []
    monkeypatch.setattr(agent, "backup_idle_state", lambda *_a: (False, "active ingestion"))
    one_pass()
    assert made == ["daily"]
    store.set_baseline("database_last_backup_attempt", "0")
    one_pass()
    assert made == ["daily", "daily"]                    # it failed: no second six-hour wait
    store.set_baseline("database_last_backup", str(time.time()))
    one_pass()
    assert store.get_baseline(agent.BACKUP_WAITING_KEY) == ""
