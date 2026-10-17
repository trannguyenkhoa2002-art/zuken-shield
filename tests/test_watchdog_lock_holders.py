"""Không việc bảo trì dài nào được giữ cái khoá mà ping watchdog cần.

Sự cố có thật, sau bản sửa ping-sớm của Beta 1.0: journal ghi 41 lần watchdog
timeout từ 29/08 tới 27/09/2026, và ngày 27/09 agent nằm ở `failed` sau năm
lần SIGABRT liên tiếp. Dấu vết trên đĩa: một file `backups/shield-*.db.tmp`
dở dang đúng giờ bị giết — backup hằng ngày 2,5 GB chạy qua `self.conn`, tức
giữ khoá `_ThreadSafeConnection` suốt lượt chép, trong khi `watchdog_loop`
chứng minh store còn sống bằng `get_baseline` trên chính khoá đó. Khởi động
lại thì backup vẫn tới hạn, nên chết lặp lại cho tới khi systemd bỏ cuộc.

Các lần boot nguội khác chết TRƯỚC dòng log khởi động đầu tiên: khởi động dài
hơn 90 giây, mà `Type=simple` đếm watchdog từ lúc tiến trình bắt đầu.
"""

from __future__ import annotations

import os
import inspect
import re
import threading
import time
from pathlib import Path

from shield.agent.store import Store
from shield.common.models import Event

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "shield" / "agent" / "__main__.py"
UNIT = ROOT / "systemd" / "shield-agent.service"


def _store_with_data(tmp_path, count=2000):
    store = Store(tmp_path / "s.db")
    for index in range(count):
        store.insert_event(Event(time.time(), "test", "process_exec", {"i": index, "pad": "x" * 200}))
    store.conn.commit()
    return store


def _holds_shared_lock_during(store, operation) -> bool:
    """Chạy `operation` trong khi một luồng khác đang giữ khoá chung.

    Nếu `operation` cần khoá chung thì nó phải chờ; ta thả khoá sau 1 giây và
    đo. Không cần khoá thì nó xong ngay trong lúc khoá còn bị giữ.
    """
    held = threading.Event()
    release = threading.Event()

    def holder():
        with store.conn._lock:
            held.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    held.wait(5)
    finished = threading.Event()

    def run():
        operation()
        finished.set()

    worker = threading.Thread(target=run)
    worker.start()
    # Task 082-C-R2: an operation that needs the lock can never finish while it is held,
    # however long we wait - the window only has to exceed the operation's own duration.
    # 1 s was below the occasional ~0.8 s worker start-up stall seen on both pre-R2 and R2
    # (spawn_to_first_message_s), so a lock-free backup could be misread as lock-bound.
    completed_while_locked = finished.wait(4.0)
    release.set()
    worker.join(10)
    thread.join(5)
    return not completed_while_locked


def test_the_daily_backup_does_not_take_the_shared_lock(tmp_path):
    store = _store_with_data(tmp_path)
    target = tmp_path / "backups" / "shield-1.db"
    assert not _holds_shared_lock_during(store, lambda: store.backup_database(target)), (
        "backup chép cả database trong lúc giữ khoá mà watchdog cần")
    assert target.exists()
    copy = Store(target)
    assert copy.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2000


def test_the_backup_is_a_consistent_copy_while_the_agent_keeps_writing(tmp_path):
    store = _store_with_data(tmp_path)
    target = tmp_path / "backups" / "shield-2.db"
    store.backup_database(target)
    store.insert_event(Event(time.time(), "test", "process_exec", {"after": True}))
    store.conn.commit()
    copy = Store(target)
    assert copy.check_integrity() == (True, "ok")
    assert copy.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2000


def test_the_maintenance_integrity_check_does_not_take_the_shared_lock(tmp_path):
    store = _store_with_data(tmp_path)
    result = {}

    def check():
        result["value"] = store.check_integrity(separate_connection=True)

    assert not _holds_shared_lock_during(store, check)
    assert result["value"] == (True, "ok")


def test_the_maintenance_loop_uses_the_separate_connection_and_a_daily_cadence():
    source = AGENT.read_text(encoding="utf-8")
    start = source.index("async def maintenance_loop(")
    body = source[start:source.index("\ndef ", start)]
    # Task 082-C (amended; design §5, approved contract): the scheduled FULL read of the
    # LIVE database is removed from the maintenance loop. Integrity is verified on the
    # completed backup COPY (in the supervised worker, `backup.worker_main`, after the live
    # source connection is closed - Task 082-C-R1), and
    # `database_integrity` comes from `Store.integrity_health()` (verified copies, 48 h).
    # Before 082-C this test asserted the live `store.integrity_status` call and its daily
    # cadence constant (`INTEGRITY_CHECK_INTERVAL_S`), which the new contract removes.
    code = "\n".join(line for line in body.splitlines() if not line.strip().startswith("#"))
    assert "store.integrity_status" not in code and "integrity_check" not in code
    assert "store.integrity_health()" in body
    from shield.agent import backup as backup_mod
    worker_src = inspect.getsource(backup_mod.worker_main)
    copy_op = worker_src[worker_src.index('if op == "backup":'):worker_src.index('elif op == "inspect":')]
    assert copy_op.index("src.close()") < copy_op.index("PRAGMA integrity_check")
    assert '_ro_uri(spec["dst_dirfd"], spec["partial"])' in copy_op
    # `integrity_status` stays for explicit offline/operator use - still never on the
    # shared connection (the original Task 081 assertion, kept).
    status_src = inspect.getsource(Store.integrity_status)
    assert "self._side_connection()" in status_src and "self.conn.execute" not in status_src
    assert not re.search(r"^INTEGRITY_CHECK_INTERVAL_S = ", source, re.MULTILINE)


# --- Type=notify ---------------------------------------------------------


def test_the_agent_unit_starts_the_watchdog_only_after_ready():
    unit = UNIT.read_text(encoding="utf-8")
    assert re.search(r"^Type=notify$", unit, re.MULTILINE)
    assert re.search(r"^NotifyAccess=main$", unit, re.MULTILINE)
    start = int(re.search(r"^TimeoutStartSec=(\d+)$", unit, re.MULTILINE).group(1))
    assert start >= 180, "khởi động nguội đã vượt 90 giây trên máy thật"
    # Không nới phát hiện treo.
    assert re.search(r"^WatchdogSec=90$", unit, re.MULTILINE)


def test_ready_is_sent_only_after_the_store_answers():
    source = AGENT.read_text(encoding="utf-8")
    start = source.index("async def watchdog_loop(")
    body = source[start:source.index("\nasync def ", start + 1)]
    first_alive = body.index("if await alive():")
    first_ready = body.index('notify("READY=1")')
    assert first_alive < first_ready


# --- sao lưu có giới hạn --------------------------------------------------


def _touch(path: Path, size: int = 10) -> None:
    path.write_bytes(b"x" * size)


def test_backups_are_pruned_per_family_and_stale_temporaries_removed(tmp_path):
    store = Store(tmp_path / "shield.db")
    backups = tmp_path / "backups"
    backups.mkdir()
    for ts in (100, 200, 300, 400, 500):
        _touch(backups / f"shield-{ts}.db")
        _touch(backups / f"shield-pre-upgrade-{ts}.db")
    _touch(backups / "shield-600.db.tmp")
    _touch(backups / "shield-600.db.tmp-journal")
    keep_out = [
        backups / "shield-pre-migration-v9-100.db",
        backups / "operator-copy.db",
    ]
    for path in keep_out:
        _touch(path)
    # Task 082-C-R5: the managed copies are registered (identity records); `operator-copy.db`
    # is not a recognized name and stays unmanaged (never touched).
    _register_backups(backups)

    result = store.prune_backups(keep=3)

    names = sorted(p.name for p in backups.iterdir())
    assert [n for n in names if re.fullmatch(r"shield-\d+\.db", n)] == [
        "shield-300.db", "shield-400.db", "shield-500.db"]
    assert [n for n in names if n.startswith("shield-pre-upgrade-")] == [
        "shield-pre-upgrade-300.db", "shield-pre-upgrade-400.db", "shield-pre-upgrade-500.db"]
    assert not any(n.endswith((".tmp", ".tmp-journal")) for n in names)
    for path in keep_out:
        assert path.exists(), f"{path.name} không thuộc sao lưu tự động, không được xoá"
    assert result["deleted"] == 4
    assert result["temporary_deleted"] == 2


def test_backup_pruning_never_follows_symlinks(tmp_path):
    store = Store(tmp_path / "shield.db")
    backups = tmp_path / "backups"
    backups.mkdir()
    outside = tmp_path / "outside.db"
    _touch(outside)
    for ts in (1, 2, 3, 4):
        _touch(backups / f"shield-{ts}.db")
    os.symlink(outside, backups / "shield-0.db")
    store.prune_backups(keep=1)
    assert outside.exists()


# --- size cap giữ bằng chứng gốc -----------------------------------------


def test_the_size_cap_prunes_orphaned_graph_before_deleting_real_events(tmp_path):
    from tests.test_maintenance_bounds import _edges

    store = Store(tmp_path / "s.db")
    _edges(store, 500)  # 500 cạnh mồ côi
    live = [Event(time.time(), "test", "process_exec", {"i": i}) for i in range(300)]
    for event in live:
        store.insert_event(event)
    store.conn.commit()

    removed = store._enforce_size_cap(1)  # trần nhỏ tới mức luôn ở trên

    assert removed == 0, "còn cạnh mồ côi mà đã xoá event thật"
    assert store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 300
    assert store.conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0] == 0


def test_the_size_cap_still_trims_events_once_the_graph_is_clean(tmp_path):
    store = Store(tmp_path / "s.db")
    for index in range(300):
        store.insert_event(Event(time.time(), "test", "process_exec", {"i": index}))
    store.conn.commit()
    assert store._enforce_size_cap(1, batch=100) == 100


def test_backups_are_pruned_after_the_new_copy_exists():
    """Dọn trước khi chép để lại keep+1 bản (thấy trên máy thật) và có thể xoá
    một bản tốt trước khi bản mới chép xong."""
    # Task 082-C (amended): the maintenance loop calls `run_backup` -> `Store.create_backup`,
    # which keeps the original rule: the per-family COUNT prune runs only after the new
    # copy was published (before 082-C the loop called backup_database then prune_backups
    # itself). Before the copy only the global-budget prune may delete, never the newest
    # or newest-verified copy (test_t082c_backup_budget.py).
    source = AGENT.read_text(encoding="utf-8")
    start = source.index("async def maintenance_loop(")
    body = source[start:source.index("\ndef ", start)]
    assert "run_backup(store, \"daily\")" in body and "store.prune_backups" not in body
    create = inspect.getsource(Store.create_backup)
    assert create.index("self.backup_database(") < create.index("self.prune_backups(")
    # Task 082-C-R3: only a SUCCESSFUL attempt (`published`) reaches the success branch with
    # the post-publication count prune; still before the prune.
    published = create.index('if outcome["status"] == "published":')
    assert published < create.index("self.prune_backups(")


def test_a_refused_checkpoint_does_not_abort_maintenance(tmp_path):
    """Máy thật 29/09/2026: `wal_checkpoint(TRUNCATE)` ném `database table is
    locked` khi kết nối chung còn một câu lệnh dở dang, và cả lượt bảo trì —
    kèm integrity check và backup phía sau — bị bỏ. Checkpoint là tối ưu."""
    from tests.test_maintenance_bounds import _edges

    store = Store(tmp_path / "s.db")
    _edges(store, 300)
    pending = store.conn._conn.execute("SELECT edge_id FROM graph_edges")
    pending.fetchone()                       # câu lệnh dở dang trên CÙNG kết nối
    try:
        result = store.maintain(30, 90, 30, 1)
    finally:
        pending.close()
    assert result["graph_edges_deleted"] > 0, "lượt bảo trì phải vẫn dọn được graph"


def test_a_mostly_healthy_graph_does_not_stop_the_size_cap(tmp_path):
    """Máy thật 29/09/2026: mỗi lát dọn chỉ gỡ ~4,6 % cạnh, nhưng "gỡ được
    cạnh nào" đã đủ để bỏ qua cắt event — dung lượng vượt trần mãi."""
    from shield.common.models import Event as _Event
    from tests.test_maintenance_bounds import _edges

    store = Store(tmp_path / "s.db")
    _edges(store, 5)                                     # vài cạnh mồ côi
    for index in range(200):                             # nhiều cạnh CÒN bằng chứng
        event = _Event(time.time(), "kernel", "socket_connect",
                       {"pid": 1000 + index, "start_ticks": "1", "comm": "x",
                        "remote_ip": f"192.0.2.{index % 250 + 1}", "remote_port": 443})
        store.insert_event(event)
        store.graph_ingest_event(event)
    for index in range(300):
        store.insert_event(_Event(time.time(), "test", "process_exec", {"i": index}))
    store.conn.commit()
    before = store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    removed = store._enforce_size_cap(1, batch=100)
    assert removed == 100, "graph gần như sạch thì trần dung lượng phải cắt event"
    assert store.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == before - 100


def test_orphaned_health_rows_are_retired_and_live_ones_kept(tmp_path):
    """Máy thật 29/09/2026: collector đã gỡ khỏi lõi vẫn hiện "stopped" sau 31 ngày."""
    store = Store(tmp_path / "s.db")
    store.set_collector_health("kernel", "ebpf", True, "running", state="running")
    store.set_collector_health("port_monitor", "scapy", False, "collector stopped", state="stopped")
    store.conn.execute("UPDATE collector_health SET updated_ts=? WHERE component='port_monitor'",
                       (time.time() - 31 * 86400,))
    store.conn.commit()
    assert store.retire_stale_health() == ["port_monitor"]
    assert [row["component"] for row in store.collector_health()] == ["kernel"]


def test_orphan_entity_pruning_never_scans_the_whole_edge_table(tmp_path):
    """Máy thật 30/09/2026: `DELETE FROM graph_entities WHERE entity_id NOT IN
    (SELECT src_id ... UNION SELECT dst_id ...)` quét cả bảng cạnh, 3 lần mỗi
    lượt, giữ khoá; dưới giới hạn 1 GB nó thrash cache và agent bị watchdog kill."""
    from tests.test_maintenance_bounds import _edges

    store = Store(tmp_path / "s.db")
    _edges(store, 400)
    statements = []
    original = store.conn._conn

    class Spy:
        def __getattr__(self, name):
            return getattr(original, name)

        def execute(self, sql, params=()):
            statements.append(" ".join(sql.split()))
            return original.execute(sql, params)

        def __enter__(self):
            return original.__enter__()

        def __exit__(self, *exc):
            return original.__exit__(*exc)

    store.conn._conn = Spy()
    result = store.maintain(30, 90, 30, 1)
    store.conn._conn = original
    assert not [s for s in statements if "NOT IN (SELECT src_id" in s], "quay lại anti-join toàn bảng"
    assert result["graph_entities_deleted"] > 0, "vẫn phải dọn được thực thể mồ côi"
    remaining = store.conn.execute(
        "SELECT COUNT(*) FROM graph_entities g WHERE NOT EXISTS (SELECT 1 FROM graph_edges e "
        "WHERE e.src_id=g.entity_id OR e.dst_id=g.entity_id)").fetchone()[0]
    assert remaining == 0


def test_old_orphan_entities_are_cleaned_over_repeated_passes(tmp_path, monkeypatch):
    """Cửa sổ có trần + con trỏ: phần mồ côi tồn từ trước vẫn được dọn hết, không bị bỏ sót."""
    from shield.evidence import graph as graph_module
    from tests.test_maintenance_bounds import _edges

    monkeypatch.setattr(graph_module, "GRAPH_ORPHAN_ENTITY_SCAN", 50)
    store = Store(tmp_path / "s.db")
    _edges(store, 300)
    for _ in range(40):
        if not store.maintain(30, 90, 30, 1)["more_work"]:
            break
    assert store.conn.execute("SELECT COUNT(*) FROM graph_entities").fetchone()[0] == 0


def test_event_trimming_releases_the_lock_between_chunks(tmp_path, monkeypatch):
    from shield.agent import store as store_module

    monkeypatch.setattr(store_module, "SIZE_CAP_DELETE_CHUNK", 100)
    store = Store(tmp_path / "s.db")
    for index in range(450):
        store.insert_event(Event(time.time(), "test", "process_exec", {"i": index}))
    store.conn.commit()
    commits = []
    original = store.conn._conn

    class Spy:
        def __getattr__(self, name):
            return getattr(original, name)

        def execute(self, sql, params=()):
            return original.execute(sql, params)

        def __enter__(self):
            return original.__enter__()

        def __exit__(self, *exc):
            commits.append(1)
            return original.__exit__(*exc)

    store.conn._conn = Spy()
    assert store._enforce_size_cap(1, batch=450) == 450
    store.conn._conn = original
    assert len(commits) >= 5, "450 dòng chia đợt 100 phải là >= 5 transaction riêng"


def _register_backups(backups):
    """Task 082-C-R5 fixture: a verified identity record (dev, inode, size, mtime) for every
    recognized backup present - copies that really were registered. An empty or partial
    record over existing backups is NOT provenance (they would be unresolved: `unmatched`)."""
    import json
    import re as _re
    entries = {}
    for p in backups.iterdir():
        if _re.fullmatch(r"shield-(?:manual-|pre-upgrade-|pre-migration-v\d+-)?\d+\.db", p.name) and p.is_file():
            st = p.stat()
            entries[p.name] = {"state": "verified", "integrity": "ok", "dev": st.st_dev, "ino": st.st_ino,
                               "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    record = backups / ".shield-backup-verified.json"
    record.write_text(json.dumps({"version": 1, "entries": entries}))
    os.chmod(record, 0o600)
