"""SQLite: agent ghi, UI đọc song song (WAL mode).

Đường dẫn DB không hard-code — dò theo thứ tự:
1. Biến môi trường SHIELD_DB.
2. /var/lib/shield/shield.db nếu thư mục ghi được (production, có systemd).
3. Fallback $XDG_DATA_HOME/shield/shield.db (dev, không cần root) — chạy
   giống nhau trên Ubuntu và Kali, không phụ thuộc distro.
"""

from __future__ import annotations

import dataclasses
import errno
import math
import os
import stat
import hashlib
import hmac
import json
import logging
import re
import sqlite3
import secrets
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from shield.agent import backup as backup_mod
from shield.agent import storage_health
from shield.agent.backup import BackupError, BackupLimits
from shield.common import sdnotify, sqlite_errors
from shield.common.diaglog import LockSnapshot, RateLimiter, TrackedRLock, event
from shield.common.models import Alert, Event
from shield.ai.audit import AI_AUDIT_INDEXES, AI_AUDIT_SCHEMA
from shield.ai.chat import CHAT_SCHEMA
from shield.ai.enrichment import ENRICHMENT_SCHEMA
from shield.decision.calibration import CALIBRATION_INDEXES, CALIBRATION_SCHEMA
from shield.evidence.graph import GRAPH_INDEXES, GRAPH_SCHEMA, EvidenceGraph
from shield.response.jobs import RESPONSE_INDEXES, RESPONSE_SCHEMA
from shield.security.gray_zone import GRAY_INDEXES, GRAY_SCHEMA, GrayZoneStore
from shield.security.workspace import WORKSPACE_SCHEMA
from shield.security.knowledge import KNOWLEDGE_INDEXES, KNOWLEDGE_SCHEMA

logger = logging.getLogger("shield.store")

# Ngưỡng ghi log chẩn đoán (giây). Đặt bằng môi trường để chỉnh mà không sửa mã.
def _env_seconds(name: str, default: float) -> float:
    try:
        return max(0.05, float(os.environ.get(name, default)))
    except ValueError:
        return default


SLOW_SQL_S = _env_seconds("SHIELD_SLOW_SQL_S", 1.0)
SLOW_LOCK_HOLD_S = _env_seconds("SHIELD_SLOW_LOCK_HOLD_S", 1.0)
_SLOW_LOG = RateLimiter(interval_s=30.0)


def _sql_preview(sql: str, limit: int = 110) -> str:
    return " ".join(sql.split())[:limit]


def _log_slow_hold(snapshot: LockSnapshot) -> None:
    """Một luồng giữ khoá kết nối chung quá lâu — ping watchdog phải chờ nó."""
    allowed, suppressed = _SLOW_LOG.allow("lock_held_long")
    if allowed:
        logger.warning(event("lock_held_long", held_s=snapshot.held_for_s, thread=snapshot.thread,
                             doing=snapshot.label, threshold_s=SLOW_LOCK_HOLD_S,
                             suppressed=suppressed or None))

# --- Trần công việc cho MỘT lượt bảo trì ---
#
# Bảo trì phải TIẾN ĐỀU, không phải xong trong một lượt. Đo trên database
# production (1,59 triệu event, 1,24 triệu cạnh graph): một vòng "xoá 50k +
# dọn graph toàn bảng" mất 9,6 giây, và vòng lặp cũ chạy tới 40 vòng — gần 400
# giây giữ khoá `_ThreadSafeConnection`. Watchdog systemd ping mỗi 45 giây và
# lời ping đó phải đọc được store, tức phải chờ đúng cái khoá ấy. Kết quả đã
# quan sát được trên máy thật: bốn lần SIGABRT rồi service nằm ở `failed`.
#
# Các trần dưới đây giữ một lượt ở mức dưới hai giây trên cùng database đó.
SIZE_CAP_MAX_BATCHES = 1
RETENTION_DELETE_LIMIT = 50_000
# Task 082-A: retention deletes in short transactions (lock released between chunks).
RETENTION_DELETE_CHUNK = 5_000
GRAPH_PRUNE_MAX_EDGES = 20_000
# Tỷ lệ cạnh mồ côi trong một lát dọn để size cap dọn graph THAY cho cắt event.
GRAPH_FIRST_ORPHAN_RATIO = 0.5
# The same decision for nodes without any edge: they hold no evidence at all, so events
# are not trimmed while a quarter of the scanned nodes is such garbage. (27/12/2026: 40 %
# of 3.9 million nodes, while 350,000 events were deleted to make room.)
GRAPH_FIRST_ORPHAN_ENTITY_RATIO = 0.25
# Only a large sample counts, and only while the database keeps getting smaller: some
# events create nodes without edges all the time, so on a small graph this garbage comes
# back before every pass and events would never be trimmed again.
GRAPH_FIRST_MIN_NODES = 5_000
# One prune transaction. The whole slice in one held the connection lock for 14 s.
GRAPH_PRUNE_STEP = 2_000
# Con trỏ dọn graph, lưu trong `baseline` để một lần khởi động lại không làm
# lượt quét quay về đầu bảng mãi mãi.
GRAPH_PRUNE_CURSOR_KEY = "graph_prune_cursor"
GRAPH_ENTITY_CURSOR_KEY = "graph_entity_prune_cursor"
SIZE_CAP_DELETE_CHUNK = 1_000
# Convergence guard for the size cap (Task 081, U5). A deletion batch must lower the
# DATA-PAGE metric by at least this fraction of what the deleted rows plausibly
# occupied; otherwise deletion is not reclaiming anything (pinned WAL, metric fault,
# space held elsewhere) and the pass stops and reports instead of deleting more.
SIZE_CAP_MIN_PROGRESS_BYTES = 4096

# Non-destructive start-up (Task 081, U2). A busy / locked / unavailable database is
# retried a bounded number of times and then reported as UNAVAILABLE - never renamed,
# quarantined or replaced. Worst case ≈ RETRIES × (timeout + back-off) ≈ 40 s, well
# inside the unit's TimeoutStartSec.
STARTUP_BUSY_TIMEOUT_S = 5.0
STARTUP_BUSY_RETRIES = 4
# Explicit, safe recovery path for GENUINE corruption (Task 081, U2). Ordinary opens no
# longer scan the file, so mid-file corruption is not seen at open. When SQLite itself
# reports SQLITE_CORRUPT/NOTADB at runtime (or the daily verdict is "corrupt"), the
# agent records this marker; the NEXT agent start performs one deep check and only a
# confirmed corruption reaches quarantine. A lock can never create the marker.
CORRUPTION_MARKER_SUFFIX = ".corruption-suspected"
# Dedicated checkpoint connection (Task 081, U6): never waits under the shared lock.
CHECKPOINT_BUSY_TIMEOUT_MS = 250
# After a completed checkpoint SQLite reuses the WAL from its start but keeps the file at
# its largest size ever. One long reader therefore left a WAL above the P-09 warning level
# for good: maintenance only runs PASSIVE checkpoints, and reclamation (the TRUNCATE) and
# the daily backup are both postponed at that level. With this limit the first commit
# after the WAL restarts cuts the file back. A normal WAL (auto-checkpoint every 1,000
# pages) stays far below it.
WAL_SIZE_LIMIT_BYTES = 64 * 1024 * 1024
# Bounded incremental vacuum: at most this many free pages returned per call.
INCREMENTAL_VACUUM_PAGES = 2048
# Task 082-B physical reclamation (Reclamation Plan §2-3).
NEW_DATABASE_PAGE_SIZE = 4096
AUTO_VACUUM_INCREMENTAL = 2
AUTO_VACUUM_MODES = {0: "none", 1: "full", 2: "incremental"}
# At most this many `incremental_vacuum` calls per maintenance pass. A limit, not a
# quota: the pass stops early when anything is busy.
RECLAIM_MAX_CALLS = 64
# Pages per call. INCREMENTAL_VACUUM_PAGES (2,048) is the approved CEILING; the default
# is lower because the per-call lock-hold target (RECLAIM_LOCK_HOLD_TARGET_S) is the
# binding rule. Measured on ext4 with a cold page cache (100 MB fixture, oldest half
# deleted, so every call relocates live pages): 2,048 pages held the lock 0.10-0.51 s,
# 512 pages 0.03-0.05 s, 256 pages 0.02-0.04 s. 64 x 256 pages = 64 MiB per pass.
RECLAIM_PAGES_PER_CALL = 256
RECLAIM_MIN_PAGES_PER_CALL = 32
# A call that held the connection lock longer than this halves the page count of the
# remaining calls of the pass (never below the minimum, never grown back).
RECLAIM_LOCK_HOLD_TARGET_S = 0.05
# Wait at most this long for the shared connection lock before a call; a longer
# wait means another writer is active and the pass yields instead of queueing.
RECLAIM_LOCK_WAIT_S = 0.25
# SQLite busy timeout DURING one call (restored afterwards). The shared connection
# normally waits 5 s for another connection's write lock, while holding the process
# lock; a vacuum call must not, so a busy writer ends the pass after this long.
RECLAIM_BUSY_TIMEOUT_MS = 50
# Task 082-C: name of the pre-migration copy kept until a healthy post-migration pass.
PREMIGRATION_PENDING_KEY = "premigration_backup_pending"
# Task 082-C-R1: recovery record and deadline.
RECOVERY_MARKER_SUFFIX = ".recovery-pending.json"
RECOVERY_MAX_SECONDS_DEFAULT = 240.0
# Task 082-C-R2: ONE shared start-up budget for the expensive start-up storage work
# (pre-migration backup, recovery salvage/restore, migration, schema completion). Coordinator
# provisional decision: 240 s inside systemd's TimeoutStartSec=300, the rest left for other
# start-up stages and readiness; sufficiency is measured in Task 082-D/E2.
STARTUP_STORAGE_BUDGET_S = 240.0
# Task 082-C-R3: set once a backup verification record has existed in `backups/`, so that a
# later MISSING record (deleted, lost) is not mistaken for a legitimately absent first one.
MANIFEST_ESTABLISHED_KEY = "backup_manifest_established"
# Attempt outcomes in which a backup file exists or may exist, but the attempt did NOT meet
# the completion contract. Only `published` is a successful attempt.
INCOMPLETE_PUBLICATION_STATUSES = ("indeterminate", "published_unregistered", "published_late_registration")
# A database is "verified" only by a copy that passed integrity_check within this window.
VERIFIED_COPY_MAX_AGE_S = 48 * 3600

SCHEMA_VERSION = 11
# S-19: readable by group `shield`, writable only by the agent.
STATE_DIRECTORY_MODE = 0o750
DATABASE_MODE = 0o640
BACKUP_DIRECTORY_MODE = 0o700
CONFIG_SCHEMA_VERSION = 1


class GraphIngestError(RuntimeError):
    """Dựng evidence graph cho một event thất bại. Event ĐÃ được lưu."""


class DatabaseIntegrityError(RuntimeError):
    """Raised without modifying the original database when SQLite is corrupt."""


class DatabaseUnavailableError(RuntimeError):
    """The database is temporarily unusable (busy, locked, I/O, full) - NOT corrupt.

    The agent must stop loudly (systemd restarts it, Guardian reports it); it must
    never quarantine a healthy file because of this (2026-10-06 incident)."""

    def __init__(self, message: str, kind: str = sqlite_errors.UNAVAILABLE) -> None:
        super().__init__(message)
        self.kind = kind


class IncidentLinkError(ValueError):
    """A REQUIRED incident link was refused: its target does not exist (Task 082-A).

    `kind` is `evidence` | `asset` | `alert`; `ref` is the refused reference. Raised
    from inside the incident transaction, which is then rolled back as a whole, so a
    refusal never leaves a partial incident behind. Expected under normal operation
    (retention or the size cap removed the target between filtering and linking);
    callers handle it per correlation, never by catching broad exceptions."""

    def __init__(self, kind: str, ref: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.ref = ref


class UnsafePathError(PermissionError):
    """A private write was REFUSED before anything was published (Task 081-R1, P2-02).

    Raised for a symlinked or non-directory path component, a directory outside the
    trusted state root, or a directory whose owner/permissions are not trusted."""


class PublicationIndeterminateError(OSError):
    """The file was renamed into place but its directory could not be fsync-ed.

    The new content IS visible under the final name (`published` is True), but it
    is NOT confirmed durable: after a crash the old content or no file may be
    found. Callers must not treat this as a verified durable write, and must not
    delete the possibly-published file. The underlying error is `__cause__`."""

    def __init__(self, path: Path, cause: OSError, *, reason: str | None = None) -> None:
        # Task 082-C-R2: also raised for a backup published by its worker whose durability
        # was not confirmed before the operation's deadline (`reason`).
        detail = reason or f"directory fsync failed after rename ({cause.strerror or cause})"
        super().__init__(cause.errno, f"publication of {path} is indeterminate: {detail}")
        self.path = path
        self.published = True


class PublicationUnregisteredError(OSError):
    """Task 082-C-R2F: the backup file was published AND confirmed durable before the
    deadline, but its verification record (the identity that makes it a verified, managed
    backup) completed late (`published_late_registration`) or not at all
    (`published_unregistered`). Not a successful backup: reported degraded; the file is
    kept, and an unregistered one stays unresolved and protected (pending record)."""

    def __init__(self, path: Path, status: str, detail: str) -> None:
        super().__init__(errno.ETIMEDOUT if status == "published_late_registration" else errno.EIO,
                         f"backup {path} {status}: {detail}")
        self.path = path
        self.status = status
        self.detail = detail
        self.published = True
        self.durable = True


def _open_dir_component(parent_fd: int, name: str) -> int:
    """Open ONE directory component relative to `parent_fd`, never following a symlink."""
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                       dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise UnsafePathError(errno.EPERM, f"path component {name!r} is a symlink or not a "
                                               f"directory; refusing to traverse it") from exc
        raise


def _check_trusted_directory(fd: int, label: str, *, ancestor: bool, filesystem_root: bool) -> None:
    """Ownership/permission policy for a directory on the way to a private write.

    * every directory must be owned by root or by this process' effective user
      (the filesystem root `/` is the trust anchor and is exempt from the owner rule);
    * ANCESTORS of the trusted state root must not be writable by group/others
      unless the sticky bit is set (e.g. `/tmp`), so nobody else can rename them;
    * the trusted root and directories below it must not be world-writable. Group
      write IS allowed there: the state directory of releases before 3.0.0a12 is `0770 root:shield`
      (StateDirectoryMode). That group's write access is the open P0 S-19 issue
      (Task 085); the writer stays safe against it because every component is
      opened no-follow and owner-checked, temporary names are random and O_EXCL,
      and publication is a rename relative to the already-open directory fd."""
    st = os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode):
        raise UnsafePathError(errno.EPERM, f"{label} is not a directory")
    if not filesystem_root and st.st_uid not in (0, os.geteuid()):
        raise UnsafePathError(errno.EPERM, f"{label} is owned by uid {st.st_uid}, not root or the "
                                           f"service user; refusing to write beneath it")
    if ancestor:
        if st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX:
            raise UnsafePathError(errno.EPERM, f"{label} is writable by group/others without the "
                                               f"sticky bit; refusing to trust it as an ancestor")
    elif st.st_mode & 0o002:
        raise UnsafePathError(errno.EPERM, f"{label} is world-writable; refusing to write beneath it")


def _open_trusted_directory(root: Path, directory: Path, *, create: bool = True) -> int:
    """Return an fd for `directory`, reached component by component from `/` (R1).

    `root` is the TRUSTED STATE ROOT (the database directory for the Store, the
    state directory for the Guardian). It must already exist - it is provisioned
    by systemd `StateDirectory=` / the installer, never created here. `directory`
    must be `root` or lie beneath it (checked lexically on absolute paths; `..`
    cannot escape because no component is ever resolved through a symlink).
    Missing directories BELOW the root are created one at a time with mkdir
    relative to the already-validated parent fd (mode 0700), then reopened
    no-follow and validated - nothing is created through an unvalidated path."""
    root_abs = Path(os.path.abspath(root))
    dir_abs = Path(os.path.abspath(directory))
    if dir_abs != root_abs and root_abs not in dir_abs.parents:
        raise UnsafePathError(errno.EPERM, f"{dir_abs} is outside the trusted state root {root_abs}")
    root_parts = root_abs.parts[1:]
    below_root = dir_abs.relative_to(root_abs).parts
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        _check_trusted_directory(fd, "/", ancestor=bool(root_parts), filesystem_root=True)
        walked = Path("/")
        for index, name in enumerate(root_parts):
            walked = walked / name
            next_fd = _open_dir_component(fd, name)
            os.close(fd)
            fd = next_fd
            _check_trusted_directory(fd, str(walked), ancestor=index < len(root_parts) - 1,
                                     filesystem_root=False)
        for name in below_root:
            walked = walked / name
            try:
                next_fd = _open_dir_component(fd, name)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass                      # raced: whatever exists is validated below
                else:
                    os.fsync(fd)              # make the new directory entry durable
                next_fd = _open_dir_component(fd, name)
            os.close(fd)
            fd = next_fd
            _check_trusted_directory(fd, str(walked), ancestor=False, filesystem_root=False)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _write_private_file(path: Path, data: bytes, *, root: Path) -> None:
    """Atomically replace `path` with `data`, mode 0600, confined to the trusted `root`.

    Task 081 (U9) + R1 (P2-02). The state directory is writable by group `shield`.
    A fixed temporary name (`*.tmp`) written with `write_text` let a group member
    plant a symlink and make a root process overwrite and chmod an arbitrary file
    (S-20); a symlink in an ANCESTOR component redirected the whole write (R1).

    * the target directory is reached component by component from `/` with
      O_NOFOLLOW|O_DIRECTORY, and every directory is ownership/permission checked
      (`_open_trusted_directory`); a symlinked component is refused, not followed;
    * a RANDOM temporary name is created with O_CREAT|O_EXCL|O_NOFOLLOW relative to
      that directory fd; the data is written completely and fsync-ed;
    * rename(2) relative to the same fd replaces the final NAME (a symlink or a
      hardlink planted at the final name is replaced, never written through);
    * on any failure BEFORE the rename the temporary file is removed and the old
      final file is untouched;
    * the directory is then fsync-ed. If that fails, `PublicationIndeterminateError`
      is raised: the new file is already visible but not confirmed durable. It is
      NOT removed (that could destroy the only copy) and success is NOT reported.
    """
    path = Path(path)
    if path.name in ("", ".", ".."):
        raise UnsafePathError(errno.EPERM, f"invalid private file name {path!r}")
    dfd = _open_trusted_directory(root, path.parent)
    try:
        temp_name = f".{path.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dfd)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(data)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)
            os.rename(temp_name, path.name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(temp_name, dir_fd=dfd)
            except OSError:
                pass
            raise
        try:
            os.fsync(dfd)
        except OSError as exc:
            raise PublicationIndeterminateError(path, exc) from exc
    finally:
        os.close(dfd)

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    data TEXT NOT NULL,
    -- origin: "local" | "probe:<endpoint_id>" | "syslog:<ip>". Một dòng log
    -- không nói được nó đến từ đâu thì vô giá trị khi điều tra.
    origin TEXT NOT NULL DEFAULT 'local',
    -- trust: "authenticated" (có danh tính mật mã) | "unauthenticated"
    -- (syslog thô — ai trong LAN cũng giả mạo được). Xem KE-HOACH-SHIELD-1.1
    -- mục A2: trust quyết định event có được vào forensic_ledger hay không.
    trust TEXT NOT NULL DEFAULT 'authenticated'
);

CREATE TABLE IF NOT EXISTS probe_health (
    probe_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    last_seen REAL NOT NULL DEFAULT 0,
    last_event_ts REAL NOT NULL DEFAULT 0,
    lines_total INTEGER NOT NULL DEFAULT 0,
    lines_dropped INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    subject TEXT NOT NULL,
    evidence TEXT NOT NULL,
    playbook TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0.5,
    policy_action TEXT NOT NULL DEFAULT 'alert',
    count INTEGER NOT NULL DEFAULT 1,
    evidence_confidence INTEGER NOT NULL DEFAULT -1,
    evidence_assessment TEXT NOT NULL DEFAULT '{}',
    first_seen REAL NOT NULL DEFAULT 0,
    last_seen REAL NOT NULL DEFAULT 0,
    sources TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT,
    vendor TEXT,
    hostname TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS device_identities (
    device_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    owner_label TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    criticality TEXT NOT NULL DEFAULT 'Normal',
    created_ts REAL NOT NULL,
    updated_ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS device_links (
    mac TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    confidence REAL NOT NULL,
    reason TEXT NOT NULL,
    user_confirmed INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY(device_id) REFERENCES device_identities(device_id)
);
CREATE TABLE IF NOT EXISTS device_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    mac TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    observation_count INTEGER NOT NULL DEFAULT 1,
    UNIQUE(device_id,mac,ip,hostname),
    FOREIGN KEY(device_id) REFERENCES device_identities(device_id)
);
CREATE TABLE IF NOT EXISTS device_profiles (
    device_id TEXT PRIMARY KEY,
    device_type TEXT NOT NULL,
    label TEXT NOT NULL,
    confidence REAL NOT NULL,
    evidence TEXT NOT NULL,
    signals TEXT NOT NULL,
    updated_ts REAL NOT NULL,
    FOREIGN KEY(device_id) REFERENCES device_identities(device_id)
);

CREATE TABLE IF NOT EXISTS trusted (
    mac TEXT PRIMARY KEY,
    note TEXT,
    added_ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    action_id TEXT NOT NULL,
    params TEXT NOT NULL,
    result TEXT NOT NULL
);

-- Giai đoạn 2: baseline gateway/DHCP server "sạch", mọi detector MITM dựa
-- vào đây (KE-HOACH-SHIELD.md mục 2.1). key/value đơn giản, không cần bảng riêng.
CREATE TABLE IF NOT EXISTS baseline (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    set_ts REAL NOT NULL
);

-- Giai đoạn 5: gương của set nftables blocked_ips/blocked_macs — để UI
-- (chỉ đọc SQLite) hiện được danh sách đang chặn + nút Gỡ chặn, không phải
-- gọi `nft` trực tiếp từ UI. Nguồn sự thật vẫn là nftables; bảng này chỉ để
-- hiển thị, kernel tự xoá theo TTL độc lập với bảng này (mục 3 kế hoạch).
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    blocked_ts REAL NOT NULL,
    expires_ts REAL NOT NULL
);

-- Dải mạng ngoài subnet nhà, được bạn xác nhận là có cấp phép quét (ví dụ
-- mạng công ty được ủy quyền). `scan_authorized_range` ở agent/__main__.py
-- CHỈ chạy nếu cidr yêu cầu nằm trong (hoặc trùng) một dòng ở đây — bảng này
-- là hàng rào bảo vệ, không phải chỗ ghi log thông thường.
CREATE TABLE IF NOT EXISTS authorized_ranges (
    cidr TEXT PRIMARY KEY,
    note TEXT NOT NULL,
    added_ts REAL NOT NULL
);

-- Lưu lượng theo thiết bị đọc TỪ ROUTER (shield/agent/router_backends.py),
-- không phải Shield tự sniff. Số cộng dồn (cumulative) từ router; UI/agent
-- tự tính delta để ra tốc độ. Cấu hình backend (ssh_conntrack/custom_script)
-- nằm trong bảng `baseline` (key ROUTER_BACKEND_CONFIG), tái dùng thay vì
-- tạo bảng riêng chỉ để lưu 1 blob JSON.
CREATE TABLE IF NOT EXISTS router_traffic (
    ip TEXT PRIMARY KEY,
    mac TEXT,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    updated_ts REAL NOT NULL
);

-- Lịch sử kết quả self_port_scan theo host, để so sánh 2 lần quét cách nhau
-- (vd tuần trước/tuần này) và thấy thay đổi âm thầm trong cấu hình mạng —
-- kiểm thử định kỳ cần cái này, trước đây self_port_scan chỉ broadcast kết
-- quả 1 lần, không lưu lại gì ngoài dòng tóm tắt trong audit_log.
CREATE TABLE IF NOT EXISTS audit_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL,
    ts REAL NOT NULL,
    ports TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fim_baselines (
    path TEXT PRIMARY KEY,
    metadata TEXT NOT NULL,
    updated_ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel_cache (
    indicator_type TEXT NOT NULL,
    indicator TEXT NOT NULL,
    provider TEXT NOT NULL,
    verdict TEXT NOT NULL,
    payload TEXT NOT NULL,
    expires_ts REAL NOT NULL,
    PRIMARY KEY (indicator_type, indicator, provider)
);

CREATE TABLE IF NOT EXISTS forensic_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    category TEXT NOT NULL,
    payload TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    auth_tag TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessment_sessions (
    session_id TEXT PRIMARY KEY,
    profile_id TEXT NOT NULL,
    started_ts REAL NOT NULL,
    finished_ts REAL NOT NULL,
    result TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assessment_ground_truth (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    test_id TEXT NOT NULL,
    ts REAL NOT NULL,
    record TEXT NOT NULL
);

-- Incident: nhiều alert rời rạc gộp thành MỘT sự việc có đầu có cuối
-- (KE-HOACH-SHIELD-1.1.md mục B5). Trước 1.1, alert tương quan cũng chỉ là
-- một alert nữa, nên người dùng nhìn thấy 30 dòng thay vì 1 sự việc.
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0.5,
    state TEXT NOT NULL DEFAULT 'open',
    mitre_techniques TEXT NOT NULL DEFAULT '[]',
    recommended_action TEXT NOT NULL DEFAULT '',
    alert_count INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    UNIQUE(correlation_id, subject, state)
);
CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    alert_ts REAL NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    detail TEXT NOT NULL DEFAULT '',
    -- alerts.id — tham chiếu chính danh. Khoá chính bên dưới vẫn giữ nguyên
    -- (rule_id, alert_ts) để dữ liệu v9 đọc được không đổi; cột này là đường
    -- tra cứu ĐÚNG, còn cặp kia chỉ còn là khoá chống trùng lịch sử.
    alert_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(incident_id, rule_id, alert_ts),
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
);

-- LÝ DO GỘP, dạng có cấu trúc. Không có trường văn xuôi nào ở đây là cố ý:
-- một lý do viết bằng câu chữ thì không kiểm được, không so được giữa hai lần
-- chạy, và không truy được về cái gì đã tạo ra nó. Mỗi cột dưới đây hoặc là
-- ĐẦU VÀO của luật (`rule_id`, `window_s`, `required_rules`, `min_count`),
-- hoặc là thứ ĐO ĐƯỢC (`observed_rules`, `observed_count`, hai mốc thời gian).
--
-- Truy ngược: `rule_id` -> shield/rules/correlation.json (pack đã ký);
-- alert đóng góp -> incident_alerts.alert_id -> alerts.id.
CREATE TABLE IF NOT EXISTS incident_correlation_reasons (
    incident_id TEXT NOT NULL,
    -- 'rule_combination': đủ tổ hợp rule khác nhau trong cửa sổ.
    -- 'threshold_count': một loại rule lặp đủ số lần trong cửa sổ.
    reason_kind TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    window_s REAL NOT NULL,
    required_rules TEXT NOT NULL DEFAULT '[]',
    observed_rules TEXT NOT NULL DEFAULT '[]',
    min_count INTEGER NOT NULL DEFAULT 0,
    observed_count INTEGER NOT NULL DEFAULT 0,
    first_contributing_ts REAL NOT NULL,
    last_contributing_ts REAL NOT NULL,
    ts REAL NOT NULL,
    -- Khoá gồm cả hai mốc thời gian: cùng một luật khớp lại ở một khoảng khác
    -- là một lý do KHÁC, không phải bản ghi trùng. Cùng đầu vào thì cùng khoá,
    -- nên chạy lại cùng dữ liệu không sinh thêm dòng.
    PRIMARY KEY(incident_id, rule_id, first_contributing_ts, last_contributing_ts),
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
);

-- Tham chiếu sang các bảng ĐÃ CÓ. `ref_id` luôn là khoá chính của bảng gốc,
-- không phải một định danh mới:
--   'evidence' -> events.event_id
--   'asset'    -> graph_entities.entity_id
-- `response_job` KHÔNG có ở đây: `response_jobs.incident_id` đã tồn tại, nên
-- danh sách job của một incident được ĐỌC RA từ đó. Chép sang bảng thứ hai chỉ
-- tạo ra hai câu trả lời cho cùng một câu hỏi và một cơ hội để chúng lệch nhau.
CREATE TABLE IF NOT EXISTS incident_refs (
    incident_id TEXT NOT NULL,
    ref_kind TEXT NOT NULL,
    ref_id TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY(incident_id, ref_kind, ref_id),
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id)
);

CREATE TABLE IF NOT EXISTS security_cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    subject TEXT NOT NULL,
    state TEXT NOT NULL,
    created_ts REAL NOT NULL,
    updated_ts REAL NOT NULL,
    alert_rules TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    ts REAL NOT NULL,
    author TEXT NOT NULL,
    note TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES security_cases(case_id)
);
CREATE TABLE IF NOT EXISTS behavior_baselines (
    behavior_key TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    observation_count INTEGER NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    learning_until REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS suppressions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_pattern TEXT NOT NULL,
    subject_pattern TEXT NOT NULL,
    expires_ts REAL NOT NULL,
    reason TEXT NOT NULL,
    created_ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_endpoints (
    endpoint_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    certificate_fingerprint TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL,
    enrolled_ts REAL NOT NULL,
    last_seen REAL NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS collector_health (
    component TEXT PRIMARY KEY,
    backend TEXT NOT NULL,
    healthy INTEGER NOT NULL,
    detail TEXT NOT NULL,
    updated_ts REAL NOT NULL,
    state TEXT NOT NULL DEFAULT 'running',
    started_ts REAL NOT NULL DEFAULT 0,
    last_heartbeat REAL NOT NULL DEFAULT 0,
    last_event REAL NOT NULL DEFAULT 0,
    restart_count INTEGER NOT NULL DEFAULT 0,
    dropped_events INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS system_health (
    metric TEXT PRIMARY KEY,
    value REAL NOT NULL,
    unit TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    updated_ts REAL NOT NULL
);
""" + GRAPH_SCHEMA + CALIBRATION_SCHEMA + RESPONSE_SCHEMA + AI_AUDIT_SCHEMA + KNOWLEDGE_SCHEMA + ENRICHMENT_SCHEMA + CHAT_SCHEMA + GRAY_SCHEMA + WORKSPACE_SCHEMA

# Index tách khỏi SCHEMA có chủ ý: chúng tham chiếu cột mà một database cũ
# chưa có (v3 không có events.origin). CREATE TABLE IF NOT EXISTS là no-op
# trên bảng đã tồn tại, nên cột chỉ xuất hiện sau _migrate_schema(); tạo
# index trước đó sẽ đổ với "no such column". Thứ tự đúng: bảng → migrate →
# index.
SCHEMA_INDEXES = """
CREATE INDEX IF NOT EXISTS idx_events_origin ON events(origin, ts);
-- Index theo THỜI GIAN là index quan trọng nhất của bảng này: gần như mọi
-- truy vấn đều hỏi "chuyện gì vừa xảy ra". Thiếu nó thì mỗi câu quét toàn
-- bảng — đo trên 892 nghìn dòng thật: "100 event mới nhất" mất 900ms, có
-- index còn 0,2ms. Với 30 ngày lưu trữ bảng này lên tới hàng chục triệu
-- dòng, và khi đó chênh lệch đó là ứng dụng dùng được hay không.
-- idx_events_origin(origin, ts) KHÔNG thay thế được: SQLite chỉ dùng được
-- cột ts của nó khi câu truy vấn đã cố định origin.
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_subject_rule ON alerts(subject, rule_id);
CREATE INDEX IF NOT EXISTS idx_audit_snapshots_host_ts ON audit_snapshots(host, ts);
CREATE INDEX IF NOT EXISTS idx_incidents_state ON incidents(state, last_seen);
CREATE INDEX IF NOT EXISTS idx_incident_refs_kind ON incident_refs(ref_kind, ref_id);
CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert ON incident_alerts(alert_id);
-- event_id là UNIQUE nhưng chỉ với dòng ĐÃ có id: 892 nghìn dòng có sẵn từ
-- schema v4 mang chuỗi rỗng, và một UNIQUE thường sẽ coi chúng là trùng nhau
-- rồi làm hỏng cả lượt migrate. Index một phần cho phép chống ingest trùng ở
-- dữ liệu mới mà không phải viết lại toàn bộ dữ liệu cũ.
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_event_id
    ON events(event_id) WHERE event_id != '';
CREATE INDEX IF NOT EXISTS idx_events_ingested ON events(ts_ingested);
-- Lọc theo nguồn. Không có index này thì câu "200 event mới nhất của nguồn X"
-- đi ngược index `ts` qua TOÀN BỘ bảng, và nghịch lý là nguồn càng HIẾM càng
-- chậm — nó không bao giờ gom đủ 200 dòng nên phải quét hết.
--
-- Đo trên database production, 1.837.445 dòng:
--     source=journal   (       13 dòng)   510,26 ms  ->  0,25 ms
--     source=kernel    (1.065.392 dòng)     0,17 ms  ->  0,23 ms
--     source=endpoint  (   58.717 dòng)     1,63 ms  ->  0,27 ms
-- Chi phí: dựng 0,9 giây, +47 MB.
CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source, ts);
""" + GRAPH_INDEXES + CALIBRATION_INDEXES + RESPONSE_INDEXES + AI_AUDIT_INDEXES + KNOWLEDGE_INDEXES + GRAY_INDEXES


def _lexists(dfd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _lsize(dfd: int, name: str) -> int:
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return 0
    return st.st_size if stat.S_ISREG(st.st_mode) else 0


def _lstat(dfd: int, name: str) -> os.stat_result | None:
    try:
        return os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _watchdog_ping() -> None:
    """Long start-up recovery keeps the systemd watchdog fed from the supervising parent
    (the worker has no notify socket, and NotifyAccess=main would refuse it anyway)."""
    sdnotify.notify("WATCHDOG=1")


def startup_storage_budget_seconds() -> float:
    """The shared start-up storage budget (Task 082-C-R2). SHIELD_STARTUP_STORAGE_BUDGET_SECONDS
    may only LOWER it (never above 240 s, so it cannot outgrow TimeoutStartSec=300)."""
    try:
        value = float(os.environ.get("SHIELD_STARTUP_STORAGE_BUDGET_SECONDS", STARTUP_STORAGE_BUDGET_S))
    except ValueError:
        return STARTUP_STORAGE_BUDGET_S
    return min(STARTUP_STORAGE_BUDGET_S, max(1.0, value)) if math.isfinite(value) else STARTUP_STORAGE_BUDGET_S


def startup_cleanup_margin(limits: BackupLimits) -> float:
    """Time kept back from the shared budget so a worker stopped at its deadline can still be
    cancelled (grace), killed and reaped (grace) and its temporary files removed."""
    return 2 * limits.grace_seconds + 1.0


def recovery_max_seconds() -> float:
    """SHIELD_RECOVERY_MAX_SECONDS: one deadline for salvage plus restore at start-up
    (Task 082-C-R1). Provisional 240 s: inside systemd's TimeoutStartSec=300 with room for
    the rest of start-up; the value is for Task 082-D qualification and approval."""
    try:
        value = float(os.environ.get("SHIELD_RECOVERY_MAX_SECONDS", RECOVERY_MAX_SECONDS_DEFAULT))
    except ValueError:
        return RECOVERY_MAX_SECONDS_DEFAULT
    return min(86400.0, max(1.0, value))


def _describe_path(path: Path) -> str:
    """`drwx------ root:root` — dùng trong thông báo lỗi về quyền."""
    import grp
    import pwd
    import stat as stat_module

    try:
        info = path.stat()
    except OSError as exc:
        return f"không đọc được ({exc})"
    try:
        owner = pwd.getpwuid(info.st_uid).pw_name
    except KeyError:
        owner = str(info.st_uid)
    try:
        group = grp.getgrgid(info.st_gid).gr_name
    except KeyError:
        group = str(info.st_gid)
    return f"{stat_module.filemode(info.st_mode)} {owner}:{group}"


def default_db_path() -> Path:
    env = os.environ.get("SHIELD_DB")
    if env:
        return Path(env)

    prod_candidate = Path("/var/lib/shield/shield.db")
    if prod_candidate.parent.exists() and os.access(prod_candidate.parent, os.W_OK):
        return prod_candidate

    data_home = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    return data_home / "shield" / "shield.db"


class _Result:
    """Kết quả đã đọc sẵn của một câu lệnh, để cursor không bị dùng tiếp sau
    khi đã nhả khoá. `conn.execute(...).fetchall()` ở call site nghĩa là cursor
    còn sống ngoài vùng khoá — mà đọc cursor vẫn là chạm vào connection."""

    __slots__ = ("_rows", "rowcount")

    def __init__(self, rows: list, rowcount: int) -> None:
        self._rows, self.rowcount = rows, rowcount

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list:
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class StoreLockTimeout(TimeoutError):
    """Không lấy được khoá tiến trình của Store trong hạn đã cho (S5-R2).

    Chỉ những lời gọi CÓ HẠN (`Store.add_audit_log_within`) mới ném lỗi này;
    mọi người dùng khác của Store vẫn chờ khoá như cũ. Khi lỗi này được ném,
    thao tác ghi được bảo vệ CHƯA chạy."""


class _ThreadSafeConnection:
    """Bọc sqlite3.Connection bằng một khoá.

    Store mở connection với `check_same_thread=False` và được dùng từ nhiều
    luồng cùng lúc: event loop của agent, các `asyncio.to_thread(...)` (snapshot
    endpoint, backup DB, stop_process) và luồng callback của scapy AsyncSniffer.
    sqlite3.Connection KHÔNG an toàn khi nhiều luồng dùng chung mà không đồng
    bộ — biểu hiện thực tế là agent chết lúc khởi động với
    `sqlite3.OperationalError: cannot commit - no transaction is active` (luồng
    khác đã commit mất transaction ngầm mà luồng này vừa mở), hoặc
    `InterfaceError: bad parameter or other API misuse`.

    RLock chứ không phải Lock: một vài phương thức của Store gọi lẫn nhau
    (ví dụ set_collector_health -> đọc trạng thái cũ rồi ghi) trong cùng luồng.
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._lock = TrackedRLock(slow_hold_s=SLOW_LOCK_HOLD_S, on_slow_hold=_log_slow_hold)
        self._restore_normal = False

    def durable_commit(self) -> None:
        """Sau commit KẾ TIẾP, fsync WAL để những gì vừa commit là bền.

        Không đổi `synchronous` ngay: SQLite cấm đổi mức an toàn BÊN TRONG
        transaction ("Safety level may not be changed inside a transaction"),
        và chỗ gọi (ghi ledger) thường đã ở trong transaction.
        """
        with self._lock:
            self._restore_normal = True

    def _after_commit(self) -> None:
        if not self._restore_normal:
            return
        self._restore_normal = False
        # Ngoài transaction: một commit nhỏ với synchronous=FULL fsync file WAL,
        # và fsync là cho CẢ file — các khung ledger vừa commit đi theo.
        self._conn.execute("PRAGMA synchronous=FULL")
        try:
            self._conn.execute(
                "INSERT OR REPLACE INTO baseline (key, value, set_ts) "
                "VALUES ('forensic_ledger_synced', ?, ?)", (str(time.time()), time.time()))
            self._conn.commit()
        finally:
            self._conn.execute("PRAGMA synchronous=NORMAL")

    def __enter__(self) -> "_ThreadSafeConnection":
        # `with store.conn:` là transaction của sqlite3. Giữ khoá suốt cả khối
        # để transaction đó không bị luồng khác commit chen ngang.
        self._lock.acquire()
        try:
            self._conn.__enter__()
        except BaseException:
            self._lock.release()
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            result = self._conn.__exit__(exc_type, exc, tb)
            self._after_commit()
            return result
        finally:
            self._lock.release()

    def acquire_lock(self, timeout_s: float) -> bool:
        """Lấy khoá tiến trình với hạn (S5-R2). True = đang giữ (phải `release_lock`).

        `timeout_s <= 0` là thử một lần không chờ. Không đổi gì với người dùng
        khác của khoá: chỉ người gọi hàm này có hạn."""
        if timeout_s <= 0:
            return self._lock.acquire(blocking=False)
        return self._lock.acquire(blocking=True, timeout=timeout_s)

    def release_lock(self) -> None:
        self._lock.release()

    def lock_snapshot(self) -> LockSnapshot:
        return self._lock.snapshot()

    def drain_lock_stats(self) -> dict:
        return self._lock.drain_stats()

    def locked(self):
        """Hold the connection lock across several statements (re-entrant)."""
        return self._lock

    @property
    def in_transaction(self) -> bool:
        """True while this connection has an open SQLite transaction (caller-owned or not)."""
        with self._lock:
            return self._conn.in_transaction

    def _timed(self, sql: str, run):
        started = time.monotonic()
        self._lock.label(_sql_preview(sql))
        result = run()
        took = time.monotonic() - started
        if took >= SLOW_SQL_S:
            allowed, suppressed = _SLOW_LOG.allow("slow_sql:" + _sql_preview(sql, 60))
            if allowed:
                logger.warning(event("slow_sql", took_s=took, sql=_sql_preview(sql),
                                     threshold_s=SLOW_SQL_S, suppressed=suppressed or None))
        return result

    def execute(self, sql: str, params=()) -> _Result:
        with self._lock:
            def run() -> _Result:
                cursor = self._conn.execute(sql, params)
                return _Result(cursor.fetchall(), cursor.rowcount)
            return self._timed(sql, run)

    def executemany(self, sql: str, params) -> _Result:
        with self._lock:
            def run() -> _Result:
                cursor = self._conn.executemany(sql, params)
                return _Result(cursor.fetchall(), cursor.rowcount)
            return self._timed(sql, run)

    def executescript(self, script: str) -> None:
        with self._lock:
            self._timed(script, lambda: self._conn.executescript(script))

    def commit(self) -> None:
        with self._lock:
            self._conn.commit()
            self._after_commit()

    def backup(self, target: sqlite3.Connection) -> None:
        with self._lock:
            self._lock.label("sqlite backup")
            self._conn.backup(target)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class Store:
    # Set by `_enforce_size_cap` when the cap cannot be met safely (reported by `maintain`).
    _size_cap_stalled: dict[str, Any] | None = None

    def __init__(self, path: Path | None = None, *, recover_corrupt: bool = False,
                 # Mac dinh KHONG migrate: chi agent duoc doi schema, va mot mac
                 # dinh "duoc phep" nghia la moi cho goi moi tu dong co quyen do.
                 allow_migration: bool = False,
                 # Task 081 (U2): NO full integrity scan at open. An open-time
                 # quick_check read the whole file (289 s cold on the host,
                 # 2026-10-08), held a WAL snapshot for that time and blocked
                 # start-up. Every ordinary `Store(path)` - agent, UI, Guardian,
                 # CLI - now only reads the header and schema. A deep check at
                 # open must be requested explicitly and is meant for OFFLINE files.
                 defer_integrity: bool = True,
                 # Task 082-C-R2: absolute `time.monotonic()` end of the shared start-up
                 # storage budget, set by the agent from its own process start. Without it,
                 # a Store that may migrate or recover starts the budget at construction.
                 startup_deadline: float | None = None,
                 # S-19: the desktop UI. No write is possible on this connection, no file or
                 # directory is created, and no permission is changed.
                 read_only: bool = False) -> None:
        """`recover_corrupt=True` là chế độ của agent nền (mục B3 kế hoạch 1.1).

        Mặc định vẫn là TỪ CHỐI mở DB hỏng và giữ nguyên file — công cụ dòng
        lệnh, UI hay script điều tra không được phép tự ý dịch chuyển database
        của người dùng. Chỉ agent — thứ buộc phải sống sót, nếu không sẽ
        crash-loop và máy mất hẳn giám sát — mới bật cờ này.
        """
        self.path = path or default_db_path()
        self.read_only = read_only
        if read_only and (recover_corrupt or allow_migration):
            raise ValueError("a read-only Store can neither recover nor migrate")
        self._audit_key = os.environ.get("SHIELD_AUDIT_HMAC_KEY", "").encode()
        self._health_touch: dict[str, float] = {}
        self._size_cap_node_skip_bytes: int | None = None
        self.recovery: dict | None = None
        # Task 082-C: backups are serialised per Store, cancellable at shutdown, and
        # disabled after an interrupt that did not return (its reader may still be held).
        self._backup_lock = threading.Lock()
        self._backup_cancel = threading.Event()
        self._backup_disabled: str | None = None
        self._stuck_workers: list = []          # Task 082-C-R1: unreaped workers are KEPT
        # Task 082-C-R2: backups published without a timely durability confirmation.
        self._indeterminate_publications: dict[str, tuple[int, int]] = {}
        self._opened_at = time.time()
        self.last_backup_report: dict[str, Any] = {}
        self.last_recovery_workers: list[dict[str, Any]] = []
        if startup_deadline is None and (recover_corrupt or allow_migration):
            startup_deadline = time.monotonic() + startup_storage_budget_seconds()
        self.startup_deadline = startup_deadline
        self.startup_storage: dict[str, Any] = {
            "budget_s": startup_storage_budget_seconds(), "operations": [],
            "remaining_at_open_s": (round(startup_deadline - time.monotonic(), 3)
                                    if startup_deadline is not None else None)}
        if not read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(self.recovery_marker_path(self.path)):
            # Task 082-C-R1: an earlier start began a corruption recovery and did not
            # finish it. Checked BEFORE anything opens the path (that would create a new
            # empty database where the recovery has to publish). Only the agent resumes it.
            if not recover_corrupt:
                raise DatabaseUnavailableError(
                    f"a database recovery is pending for {self.path} "
                    f"({self.recovery_marker_path(self.path).name}); only the Shield agent resumes it")
            self.recovery = self._resume_recovery()
            existed = False
        else:
            existed = self._database_has_content(self.path)
        if not existed and self.recovery is None:
            # Task 082-B-R1: an empty main file next to a non-empty WAL / rollback
            # journal is not "new": it is a database whose state is unknown. Refused
            # before SQLite opens it (opening could replay or reset the sidecar).
            self._refuse_orphaned_sidecars()
        if read_only:
            if not existed:
                raise DatabaseUnavailableError(f"no Shield database at {self.path} yet")
            self.conn = _ThreadSafeConnection(sqlite3.connect(
                f"{self.path.absolute().as_uri()}?mode=ro", uri=True, check_same_thread=False,
                timeout=STARTUP_BUSY_TIMEOUT_S))
        else:
            self.conn = _ThreadSafeConnection(
                sqlite3.connect(self.path, check_same_thread=False, timeout=STARTUP_BUSY_TIMEOUT_S))
        if existed:
            try:
                ok, message = self._startup_integrity(deep=not defer_integrity)
                incomplete = self._incomplete_initialization() if ok else None
            except BaseException:
                self.conn.close()
                raise
            if incomplete:
                # Task 082-B-R1: a first initialisation that never completed. Refused on
                # EVERY start (nothing is written here, so a restart cannot turn it into an
                # accepted database), never repaired, renamed or treated as corruption.
                self.conn.close()
                raise DatabaseUnavailableError(
                    f"database at {self.path} is an incomplete Shield initialisation ({incomplete}); "
                    "it was left in place (not repaired, renamed or deleted). It holds no completed "
                    "Shield schema. After confirming the path, an operator may move it aside so that "
                    "a new database is initialised and verified.")
            if not ok:
                self.conn.close()
                if not recover_corrupt:
                    raise DatabaseIntegrityError(
                        f"database integrity check failed; original preserved at {self.path}: {message}"
                    )
                self.recovery = self._recover_corrupt_database(message)
                self.conn = _ThreadSafeConnection(
                    sqlite3.connect(self.path, check_same_thread=False)
                )
                existed = False
        # Task 082-B: "a brand-new file" (initialise and verify auto_vacuum) is a
        # separate question from "create the schema without a migration" (`existed`).
        # After corruption recovery `existed` is False, but the file at the path is
        # the RESCUED database (or a restored backup), not a new one: it keeps the
        # existing-file settings. Recovery that leaves no content gets a fresh init.
        new_file = not self._database_has_content(self.path)
        if not new_file:
            self.conn.execute("PRAGMA foreign_keys=ON;")
            self.conn.execute("PRAGMA busy_timeout=5000;")
            if not read_only:
                self.conn.execute("PRAGMA journal_mode=WAL;")
                self.conn.execute(f"PRAGMA journal_size_limit={WAL_SIZE_LIMIT_BYTES};")
            # NORMAL, không FULL: với WAL, database vẫn luôn nhất quán; thứ đổi là
            # mất điện có thể làm mất vài giao dịch CUỐI. Đo trên máy thật
            # (30/09/2026): FULL fsync ở mọi commit, 3,7 ms/commit, ~2,4 commit
            # mỗi event -> 9 ms CPU/event, agent 36 % một lõi ở 38 event/giây.
            # NORMAL: 0,014 ms/commit. Forensic ledger vẫn fsync từng lần ghi —
            # xem `_append_forensic_record` và `_ThreadSafeConnection`.
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            # Task 082-B: an EXISTING file keeps whatever auto_vacuum mode it has.
            # Changing it needs a full VACUUM (an exclusive rewrite of the whole
            # file), which is never done automatically; the mode is only reported.
        else:
            self._initialize_new_database()
        self.auto_vacuum_mode = AUTO_VACUUM_MODES.get(
            int(self.conn.execute("PRAGMA auto_vacuum").fetchone()[0]), "unknown")
        previous_version = int(self.conn.execute("PRAGMA user_version").fetchone()[0])
        self.schema_outdated = bool(existed and previous_version < SCHEMA_VERSION)
        if existed and not allow_migration:
            # CHỈ agent được đổi schema của một database đã có. Mọi tiến trình
            # khác — giao diện, guardian, công cụ dòng lệnh — chỉ được dùng
            # schema đang có sẵn.
            #
            # Hai tiến trình cùng migrate một database nghĩa là hai lần sao lưu
            # 204 MB và hai lượt đổi schema chồng lên nhau. Guardian đã sập vì
            # đúng chuyện này khi lên 1.1; giao diện sập vì đúng chuyện này khi
            # lên 2.0 (`sqlite3.OperationalError: database is locked` ngay lúc
            # mở app, trong khi agent đang migrate v4 -> v5).
            #
            # Điều kiện là `existed`, không phải `not allow_migration` một
            # mình: một database CHƯA tồn tại thì không có ai để đua, và trả về
            # sớm ở đó sẽ để lại một file rỗng không có bảng nào.
            return
        premigration_copy: str | None = None
        if existed and previous_version < SCHEMA_VERSION:
            reusable = self._fresh_pre_upgrade_backup(previous_version)
            if reusable is not None:
                logger.info("Dùng lại bản sao lưu trước nâng cấp %s làm bản sao lưu trước "
                            "migration v%d (database không đổi kể từ lúc chép)",
                            reusable, previous_version)
                premigration_copy = reusable.name
            else:
                # Task 082-C: the same bounded, verified, budgeted copy as every other
                # backup. No audit record can be written before the migration, so no
                # pre-migration file is pruned here. A copy that cannot be made safely
                # stops the start (typed, exit 75) BEFORE the schema changes.
                # Task 082-C-R2: it draws on the SHARED start-up budget (its own
                # SHIELD_BACKUP_MAX_SECONDS is only a ceiling); without time for it the
                # start stops here - a mandatory backup is never skipped.
                limits = BackupLimits.from_env()
                not_after = self._startup_operation_deadline("pre_migration_backup", limits)
                try:
                    if not_after is None:
                        raise BackupError("aborted_deadline", "the shared start-up storage budget is exhausted; "
                                                              "the copy was not started")
                    premigration_copy = self.backup_database(
                        self.path.parent / "backups" /
                        f"shield-pre-migration-v{previous_version}-{int(time.time())}.db",
                        limits=limits, prune=True, allow_premigration_prune=False, not_after=not_after,
                        manifest_expected=self._manifest_expected_at_start()).name
                except BackupError as exc:
                    self.conn.close()
                    raise DatabaseUnavailableError(
                        f"pre-migration backup of {self.path} was not made ({exc.outcome}: {exc.detail}); "
                        "the schema was NOT changed") from exc
                except (PublicationIndeterminateError, PublicationUnregisteredError) as exc:
                    # Kept (never deleted), but not a confirmed, registered copy: no migration.
                    self.conn.close()
                    raise DatabaseUnavailableError(
                        f"pre-migration backup of {self.path} is not confirmed ({exc}); the possibly "
                        "published copy is kept; the schema was NOT changed") from exc
                self._startup_storage_record("pre_migration_backup", "completed")
        if (existed and previous_version < SCHEMA_VERSION) or self.recovery:
            # Task 082-C-R2: the migration / the recovered database's schema completion is
            # not started once the shared budget is spent. Nothing has changed yet: the
            # pre-migration copy and the recovery record (resumed at the next start) stay.
            if self.startup_deadline is not None and time.monotonic() >= self.startup_deadline:
                self.conn.close()
                what = ("the recovery stays pending (record kept)" if self.recovery else
                        "the schema was NOT changed")
                raise DatabaseUnavailableError(
                    f"the shared start-up storage budget ({self.startup_storage['budget_s']:g} s) is "
                    f"exhausted before the {'recovered database schema' if self.recovery else 'migration'} "
                    f"step for {self.path}; {what}")
        if new_file:
            # Task 082-B-R1: a failure while creating the schema of a NEW database is a
            # typed start-up failure (agent: exit 75). DDL commits statement by statement,
            # so the file may keep part of the schema; `user_version` stays 0, which
            # `_incomplete_initialization` refuses on every later start.
            try:
                self._create_schema()
            except sqlite3.DatabaseError as exc:
                self.conn.close()
                kind = sqlite_errors.classify(exc)
                raise DatabaseUnavailableError(
                    f"new database initialisation failed while creating the schema at {self.path}: "
                    f"{sqlite_errors.describe(exc)}; the incomplete file was left in place (not renamed, "
                    "not deleted) and will be refused at the next start",
                    kind=sqlite_errors.UNAVAILABLE if kind == sqlite_errors.CORRUPT else kind) from exc
        else:
            self._create_schema()
        if premigration_copy is not None:
            # Kept (never pruned) until a healthy post-migration maintenance pass (P-04).
            self.set_baseline(PREMIGRATION_PENDING_KEY, premigration_copy)
            self._note_manifest_state(self.last_backup_report)
        self._backfill_device_identities()
        self._fix_group_permissions()
        if self.recovery:
            self.recovery["auto_vacuum_mode"] = self.auto_vacuum_mode
            # Task 082-C-R1: the schema is complete - only now is the recovery finished.
            self._delete_recovery_record()
            self.set_baseline("recovered_from_corruption_ts", str(self.recovery["ts"]))
            self.set_baseline("recovered_from_corruption_detail", json.dumps(self.recovery))

    def _create_schema(self) -> None:
        """Schema, additive migrations, indexes, then `user_version` LAST: the version is
        the completion indicator every Shield release has written only after the rest."""
        self.conn.executescript(SCHEMA)
        self._migrate_schema()
        self.conn.executescript(SCHEMA_INDEXES)
        self.conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        self.conn.commit()

    @staticmethod
    def _database_has_content(path: Path) -> bool:
        """Decided BEFORE the file is opened: a missing or zero-length file is NEW."""
        return path.exists() and path.stat().st_size > 0

    def _refuse_orphaned_sidecars(self) -> None:
        for suffix in ("-wal", "-journal"):
            sidecar = Path(str(self.path) + suffix)
            try:
                size = sidecar.stat().st_size
            except FileNotFoundError:
                continue
            if size > 0:
                raise DatabaseUnavailableError(
                    f"database file {self.path} is missing or empty but {sidecar.name} holds {size} bytes; "
                    "the state is unknown, so nothing was opened, initialised, renamed or deleted")

    def _incomplete_initialization(self) -> str | None:
        """Why an EXISTING file is a first initialisation that never completed, or None.

        Read-only. Every Shield release writes `user_version` only after the schema,
        migrations and indexes (`_create_schema`), so:
        - `user_version = 0` and an empty `sqlite_master`: no Shield schema at all - a
          start that failed after SQLite wrote the header (e.g. the settings were not
          verified). It holds no data, whatever its auto_vacuum mode;
        - `user_version = 0`, schema objects present, `auto_vacuum = INCREMENTAL`: a
          Task 082-B fresh initialisation (verified settings) that failed while creating
          the schema. Before 082-B no Shield file had INCREMENTAL, so this cannot be a
          legacy database.
        A file with `user_version = 0`, objects and `auto_vacuum = NONE` (a database from
        before schema versioning, or an interrupted pre-082-B start) keeps the existing
        migration path, with its pre-migration backup.
        """
        if int(self.conn.execute("PRAGMA user_version").fetchone()[0]) != 0:
            return None
        objects = int(self.conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0])
        if objects == 0:
            return "no schema, user_version=0"
        if int(self.conn.execute("PRAGMA auto_vacuum").fetchone()[0]) == AUTO_VACUUM_INCREMENTAL:
            return f"partial schema ({objects} objects), user_version=0, auto_vacuum=INCREMENTAL"
        return None

    def _initialize_new_database(self) -> None:
        """Task 082-B: settings of a brand-new database file, verified before any schema.

        `auto_vacuum` can only be chosen before page 1 is written, and switching to
        WAL writes page 1. The 082-A order (WAL first) therefore left every new
        database at `auto_vacuum=NONE`, silently: deletions refilled the freelist
        but the file never shrank. The order is now page size, auto_vacuum, WAL,
        then the connection settings, and the result is read back. A new file
        whose settings cannot be verified is refused with a typed error - it is
        never renamed, deleted or overwritten to make initialisation pass.
        """
        try:
            self.conn.execute(f"PRAGMA page_size={NEW_DATABASE_PAGE_SIZE};")
            self.conn.execute("PRAGMA auto_vacuum=INCREMENTAL;")
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute(f"PRAGMA journal_size_limit={WAL_SIZE_LIMIT_BYTES};")
            self.conn.execute("PRAGMA foreign_keys=ON;")
            self.conn.execute("PRAGMA busy_timeout=5000;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")    # see the existing-file branch
            auto_vacuum = int(self.conn.execute("PRAGMA auto_vacuum").fetchone()[0])
            journal_mode = str(self.conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        except sqlite3.DatabaseError as exc:
            self.conn.close()
            kind = sqlite_errors.classify(exc)
            raise DatabaseUnavailableError(
                f"new database initialisation failed at {self.path}: {sqlite_errors.describe(exc)}; "
                "the file was left in place (not renamed, not deleted)",
                kind=sqlite_errors.UNAVAILABLE if kind == sqlite_errors.CORRUPT else kind) from exc
        if auto_vacuum != AUTO_VACUUM_INCREMENTAL or journal_mode != "wal":
            self.conn.close()
            raise DatabaseUnavailableError(
                f"new database initialisation not verified at {self.path}: auto_vacuum={auto_vacuum} "
                f"(expected {AUTO_VACUUM_INCREMENTAL} INCREMENTAL), journal_mode={journal_mode} "
                "(expected wal); no schema was written and the file was left in place "
                "(not renamed, not deleted)")

    PRE_UPGRADE_REUSE_S = 3600.0

    def _fresh_pre_upgrade_backup(self, previous_version: int) -> Path | None:
        """Bản `shield-pre-upgrade-*.db` dùng thay được bản sao lưu trước migration.

        Máy thật 29/09/2026: preinst chép DB 2,9 GB lúc 18:22:04, rồi 36 giây sau
        agent chép lại CÙNG trạng thái đó trước migration v10 -> v11 — 6 GB và
        ~90 giây khởi động cho một bản sao trùng. Chỉ dùng lại khi CHỨNG MINH
        được là cùng trạng thái: bản sao mới (< 1 giờ), database và WAL không
        bị sửa sau lúc chép, cùng user_version, và bản sao qua quick_check.
        Thiếu điều nào thì sao lưu như cũ — đây là đường lui của migration.
        """
        directory = self.path.parent / "backups"
        if not directory.is_dir():
            return None
        candidates = sorted(
            (p for p in directory.glob("shield-pre-upgrade-*.db") if p.is_file() and not p.is_symlink()),
            key=lambda p: p.stat().st_mtime, reverse=True)
        if not candidates:
            return None
        backup = candidates[0]
        taken = backup.stat().st_mtime
        if time.time() - taken > self.PRE_UPGRADE_REUSE_S:
            return None
        for suffix in ("", "-wal"):
            live = Path(str(self.path) + suffix)
            if not live.exists():
                continue
            info = live.stat()
            # WAL rỗng vừa được chính lần mở này tạo ra không phải là thay đổi.
            if suffix == "-wal" and info.st_size == 0:
                continue
            if info.st_mtime > taken + 1.0:
                return None
        try:
            probe = sqlite3.connect(f"file:{backup}?mode=ro", uri=True, timeout=5)
            try:
                if int(probe.execute("PRAGMA user_version").fetchone()[0]) != previous_version:
                    return None
                if [r[0] for r in probe.execute("PRAGMA quick_check(1)").fetchall()] != ["ok"]:
                    return None
            finally:
                probe.close()
        except sqlite3.DatabaseError:
            return None
        return backup

    # Task 082-C-R1: the salvage/restore helpers run inside the supervised recovery worker
    # and therefore live in `shield.agent.backup`; these names are kept as aliases.
    _row_total = staticmethod(backup_mod.row_total)
    _salvage_schema = staticmethod(backup_mod.salvage_schema)
    _salvage_bounds = staticmethod(backup_mod.salvage_bounds)
    _salvage_table = staticmethod(backup_mod.salvage_table)

    def _restore_from_backup(self, rescued: int, quarantined_name: str, root_fd: int,
                             outcome: dict[str, Any], deadline: float) -> Path | None:
        """Lấy bản sao lưu mới nhất còn lành lặn nếu nó giữ được nhiều hơn.

        Duyệt từ mới tới cũ và kiểm tra integrity từng bản: một bản sao lưu
        chép từ DB đã hỏng sẵn thì phục hồi vào chỉ đổi kiểu hỏng, không sửa
        được gì.

        Phần đã cứu được KHÔNG bị vứt — nó được giữ cạnh bản hỏng dưới đuôi
        `.salvaged`, vì nó chứa những dòng mới hơn bản sao lưu.

        Task 082-C/R1: every candidate check and the copy run in a supervised worker
        under the recovery deadline (killed at the deadline, reserve re-checked while
        copying). The copy goes to a temporary name; the salvaged database is moved to
        `.salvaged` and the copy to the live path only with no-replace renames. A restore
        that cannot finish leaves the salvaged database live and is reported
        (`restore_skipped`). The restored database keeps the backup's own auto_vacuum
        mode (a NONE backup is never converted or presented as fresh).
        """
        try:
            bfd = _open_trusted_directory(self.state_root, self.state_root / "backups", create=False)
        except FileNotFoundError:
            return None
        except (UnsafePathError, OSError) as exc:
            outcome["restore_skipped"] = f"backup directory not usable: {exc!r}"
            return None
        lock_fd = None
        try:
            lock_fd = backup_mod.acquire_directory_lock(bfd)
            if lock_fd is None:
                outcome["restore_skipped"] = "backup directory lock held by another operation"
                return None
            candidates = []
            for name in os.listdir(bfd):
                st = os.stat(name, dir_fd=bfd, follow_symlinks=False)
                if name.endswith(".db") and stat.S_ISREG(st.st_mode):
                    candidates.append((st.st_mtime, name, st.st_size))
            limits = BackupLimits.from_env()
            for _mtime, name, size in sorted(candidates, reverse=True):
                inspect, proc = self._recovery_worker(
                    {"op": "inspect", "src_dirfd": bfd, "src_name": name}, (bfd, lock_fd), deadline, limits)
                if inspect.outcome != "completed":
                    outcome["restore_skipped"] = f"{name}: {inspect.outcome}: {inspect.detail}"
                    return None
                found: dict[str, Any] = next((m for m in inspect.messages if m.get("phase") == "inspected"), {})
                if not found.get("ok"):
                    continue
                if int(found.get("rows") or 0) <= rescued:
                    # Bản cứu được đã bằng hoặc hơn — không lùi về bản cũ.
                    return None
                refusal = self._new_bytes_refusal(size, root_fd)
                if refusal:
                    outcome["restore_skipped"] = f"{name}: {refusal}"
                    return None
                temp, tfd = self._create_recovery_temp(root_fd, "restore")
                try:
                    copy, proc = self._recovery_worker(
                        {"op": "restore_copy", "src_dirfd": bfd, "src_name": name, "dst_dirfd": root_fd,
                         "dst_name": temp}, (bfd, root_fd, lock_fd), deadline, limits,
                        reserve_fd=root_fd, reserve_phases=("restoring",))
                    if copy.outcome != "completed":
                        outcome["restore_skipped"] = f"{name}: {copy.outcome}: {copy.detail}"
                        self._remove_recovery_temp(root_fd, temp, tfd)
                        return None
                    salvaged = backup_mod.rename_noreplace_unique(
                        root_fd, self.path.name, root_fd, quarantined_name + ".salvaged")
                    try:
                        backup_mod.rename_noreplace(root_fd, temp, root_fd, self.path.name)
                    except OSError as exc:
                        raise DatabaseUnavailableError(
                            f"recovery could not publish the restored copy ({exc!r}): the salvaged database is "
                            f"at {self.state_root / salvaged}, the restored copy at {self.state_root / temp}; "
                            "nothing was deleted (operator runbook)") from exc
                    os.fsync(root_fd)
                    outcome["salvaged_path"] = str(self.state_root / salvaged)
                    outcome["restored_auto_vacuum"] = found.get("auto_vacuum")
                    return self.state_root / "backups" / name
                finally:
                    os.close(tfd)
            return None
        finally:
            backup_mod.release_directory_lock(lock_fd)
            os.close(bfd)

    def _migrate_schema(self) -> None:
        """Small additive migrations for databases created by older Shield versions."""
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(alerts)")}
        for name, ddl in (
            ("risk_score", "INTEGER NOT NULL DEFAULT 0"),
            ("confidence", "REAL NOT NULL DEFAULT 0.5"),
            # Tên mới cho cùng con số. Additive: cột cũ ở lại và vẫn được ghi,
            # nên hạ cấp về bản trước vẫn đọc đúng. Sẽ bỏ khi không còn bản nào
            # đọc tên cũ.
            ("evidence_strength", "REAL NOT NULL DEFAULT 0.5"),
            ("policy_action", "TEXT NOT NULL DEFAULT 'alert'"),
            ("first_seen", "REAL NOT NULL DEFAULT 0"),
            ("last_seen", "REAL NOT NULL DEFAULT 0"),
            ("sources", "TEXT NOT NULL DEFAULT '[]'"),
            # v11: Evidence Confidence tách khỏi Behavior Risk. -1 trên dòng cũ
            # = chưa đánh giá; KHÔNG suy ngược từ `confidence`, vì con số đó đo
            # thứ khác (độ phong phú bằng chứng) và gán lại sẽ là bịa.
            ("evidence_confidence", "INTEGER NOT NULL DEFAULT -1"),
            ("evidence_assessment", "TEXT NOT NULL DEFAULT '{}'"),
        ):
            if name not in columns:
                self.conn.execute(f"ALTER TABLE alerts ADD COLUMN {name} {ddl}")
        # Schema v4 (kế hoạch 1.1 mục A3): log có thể đến từ máy khác.
        event_columns = {row[1] for row in self.conn.execute("PRAGMA table_info(events)")}
        for name, ddl in (
            ("origin", "TEXT NOT NULL DEFAULT 'local'"),
            ("trust", "TEXT NOT NULL DEFAULT 'authenticated'"),
            # Schema v5 (kế hoạch 2.0 mục 1.1). Tất cả đều additive và có mặc
            # định, nên 892 nghìn dòng sẵn có không phải viết lại — chỉ thêm cột.
            # `event_id` để rỗng trên dòng cũ: bịa ID cho dữ liệu lịch sử sẽ tạo
            # ra những tham chiếu trông hợp lệ mà không truy ngược được về đâu.
            ("event_id", "TEXT NOT NULL DEFAULT ''"),
            ("ts_ingested", "REAL NOT NULL DEFAULT 0"),
            ("content_hash", "TEXT NOT NULL DEFAULT ''"),
            ("signature_status", "TEXT NOT NULL DEFAULT 'unsigned'"),
            ("collector_version", "TEXT NOT NULL DEFAULT ''"),
            # v11: dòng log gốc (đã che bí mật). Rỗng trên dòng cũ = không lưu.
            ("raw", "TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in event_columns:
                self.conn.execute(f"ALTER TABLE events ADD COLUMN {name} {ddl}")
        # Dữ liệu cũ: chép sang tên mới đúng MỘT lần. Không ghi đè dòng đã có
        # giá trị — chạy migration hai lần không được làm hỏng gì.
        self.conn.execute(
            "UPDATE alerts SET evidence_strength=confidence "
            "WHERE evidence_strength=0.5 AND confidence<>0.5")
        self.conn.execute("UPDATE alerts SET first_seen=ts WHERE first_seen=0")
        self.conn.execute("UPDATE alerts SET last_seen=ts WHERE last_seen=0")
        # Cùng cách xử lý như `alerts.confidence`: thêm tên mới, giữ tên cũ làm
        # gương cho bản trước, chép dữ liệu cũ sang đúng một lần.
        incident_columns = {row[1] for row in self.conn.execute("PRAGMA table_info(incidents)")}
        if "evidence_strength" not in incident_columns:
            self.conn.execute(
                "ALTER TABLE incidents ADD COLUMN evidence_strength REAL NOT NULL DEFAULT 0.5")
            self.conn.execute(
                "UPDATE incidents SET evidence_strength=confidence WHERE confidence<>0.5")

        # v10: tham chiếu alert chính danh + lý do gộp có cấu trúc + liên kết
        # sang evidence/asset. Toàn bộ là CỘNG THÊM: không cột nào bị xoá, không
        # khoá chính nào đổi, không dòng cũ nào bị viết lại. Một database v9 mở
        # bằng bản này đọc được nguyên vẹn; các cột mới nhận giá trị mặc định.
        #
        # Cố tình KHÔNG suy ngược `alert_id` cho dòng cũ: tra theo (rule_id, ts)
        # là đúng cái phỏng đoán mà cột này sinh ra để thay thế. Bịa tham chiếu
        # cho dữ liệu lịch sử còn tệ hơn để trống, vì để trống thì nhìn ra được.
        incident_alert_columns = {
            row[1] for row in self.conn.execute("PRAGMA table_info(incident_alerts)")}
        if "alert_id" not in incident_alert_columns:
            self.conn.execute(
                "ALTER TABLE incident_alerts ADD COLUMN alert_id INTEGER NOT NULL DEFAULT 0")

        health_columns = {row[1] for row in self.conn.execute("PRAGMA table_info(collector_health)")}
        for name, ddl in (
            ("state", "TEXT NOT NULL DEFAULT 'running'"),
            ("started_ts", "REAL NOT NULL DEFAULT 0"),
            ("last_heartbeat", "REAL NOT NULL DEFAULT 0"),
            ("last_event", "REAL NOT NULL DEFAULT 0"),
            ("restart_count", "INTEGER NOT NULL DEFAULT 0"),
            ("dropped_events", "INTEGER NOT NULL DEFAULT 0"),
            ("error_message", "TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in health_columns:
                self.conn.execute(f"ALTER TABLE collector_health ADD COLUMN {name} {ddl}")
        # Ba giai đoạn của một lượt điều tra AI (Phase 3A). Additive: DB cũ
        # chỉ có bản đã kiểm, và ba cột này rỗng cho tới lượt điều tra kế tiếp.
        tool_call_columns = {row[1] for row in self.conn.execute(
            "PRAGMA table_info(ai_tool_calls)")}
        if tool_call_columns:
            for name, ddl in (
                ("round_index", "INTEGER NOT NULL DEFAULT -1"),
                ("executed", "INTEGER NOT NULL DEFAULT 1"),
                ("outcome", "TEXT NOT NULL DEFAULT ''"),
            ):
                if name not in tool_call_columns:
                    self.conn.execute(
                        f"ALTER TABLE ai_tool_calls ADD COLUMN {name} {ddl}")
        investigation_columns = {row[1] for row in self.conn.execute(
            "PRAGMA table_info(investigations)")}
        if investigation_columns:
            for name, ddl in (
                ("original_summary", "TEXT NOT NULL DEFAULT ''"),
                ("final_summary", "TEXT NOT NULL DEFAULT ''"),
                ("output_metrics", "TEXT NOT NULL DEFAULT '{}'"),
            ):
                if name not in investigation_columns:
                    self.conn.execute(
                        f"ALTER TABLE investigations ADD COLUMN {name} {ddl}")
        self.conn.execute(
            "INSERT OR IGNORE INTO baseline(key,value,set_ts) VALUES('config_schema_version',?,?)",
            (str(CONFIG_SCHEMA_VERSION), time.time()),
        )
        self.conn.commit()

    def _backfill_device_identities(self) -> None:
        """Give devices discovered by pre-1.0 releases an explainable identity/profile."""
        rows = self.conn.execute(
            "SELECT d.mac,d.ip,d.vendor,d.hostname,d.first_seen,d.last_seen FROM devices d "
            "LEFT JOIN device_links l ON l.mac=d.mac WHERE l.mac IS NULL"
        ).fetchall()
        for mac, ip, vendor, hostname, first_seen, last_seen in rows:
            # Mốc thời gian THẬT của thiết bị, không phải lúc chạy backfill.
            self.observe_device_identity(mac, ip, vendor, hostname, {},
                                         first_seen=first_seen, last_seen=last_seen)
        self._repair_backfilled_timestamps()

    def _repair_backfilled_timestamps(self) -> None:
        """Sửa lại mốc thời gian đã bị các bản trước đóng dấu sai.

        Bản trước gán `time.time()` cho mọi thiết bị được dựng lại danh tính,
        nên máy tắt từ tuần trước hiện lên như đang online. Chỉ sửa những dòng
        có dấu hiệu rõ ràng của lượt dựng lại đó: quan sát đúng một lần, first
        và last bằng nhau, mà bảng `devices` lại ghi một mốc cũ hơn hẳn.
        """
        self.conn.execute(
            "UPDATE device_observations AS o SET "
            "  first_seen=(SELECT d.first_seen FROM devices d WHERE d.mac=o.mac), "
            "  last_seen =(SELECT d.last_seen  FROM devices d WHERE d.mac=o.mac) "
            # `first_seen=last_seen` so bằng số thực thì quá mong manh: chỉ cần
            # hai lời gọi time.time() lệch một phần triệu giây là trượt. Điều
            # kiện thật cần diễn đạt là "cả hai được đóng dấu cùng một khoảnh
            # khắc", nên so trong vòng một giây.
            "WHERE o.observation_count<=1 AND o.last_seen - o.first_seen < 1 "
            "  AND EXISTS (SELECT 1 FROM devices d WHERE d.mac=o.mac "
            "              AND d.last_seen < o.last_seen - 300)"
        )
        self.conn.commit()

    @staticmethod
    def recovery_marker_path(db_path: Path) -> Path:
        return Path(str(db_path) + RECOVERY_MARKER_SUFFIX)

    def _recover_corrupt_database(self, reason: str) -> dict:
        """Dời DB hỏng sang một bên, cứu được gì thì cứu, rồi chạy tiếp.

        Ba ràng buộc, theo đúng thứ tự quan trọng:

        1. KHÔNG BAO GIỜ xoá file hỏng. Nó là bằng chứng — có thể chính việc
           hỏng mới là dấu vết của cuộc tấn công. Đổi tên, không unlink.
        2. Agent phải chạy tiếp. Một Shield chết vì DB hỏng nghĩa là máy mất
           giám sát hoàn toàn, tệ hơn nhiều so với mất vài ngày lịch sử.
        3. Việc phục hồi phải nhìn thấy được, không được im lặng. Mốc thời
           gian ghi vào `baseline`, và agent phát alert từ đó.

        Task 082-C (design §4, P-05/P-06) and R1:
        * free space below the reserve -> STOP before anything changes (exit 75);
        * a RECOVERY RECORD (`<db>.recovery-pending.json`, private writer) lists the planned
          renames with the inode of each file BEFORE any rename. The renames (main file,
          then sidecars) are separate, non-atomic operations, each a no-replace rename;
          a failure part-way reports exactly what moved and what did not, deletes nothing,
          and the next agent start resumes from the record (identity-checked, idempotent);
        * salvage and restore write NEW bytes: only within the quarantine budget and the
          reserve, in supervised workers under the recovery deadline, into temporary files
          published with no-replace renames. A salvage that cannot finish leaves the record
          (recovery pending: the next start retries); nothing incomplete is published;
        * otherwise the path is left empty and the standard verified fresh initialisation
          creates the replacement. The record is removed only once the schema is complete.
        """
        ts = time.time()
        root_fd = self._open_state_root_for_recovery()
        try:
            vfs = os.fstatvfs(root_fd)
            free, total = vfs.f_bavail * vfs.f_frsize, vfs.f_blocks * vfs.f_frsize
            reserve = storage_health.backup_reserve_bytes(total)
            if reserve is None or free < reserve:
                raise DatabaseUnavailableError(
                    f"corrupt database {self.path} left in place: free space {free} B is below the "
                    f"reserve {reserve} B, so no replacement database is created", sqlite_errors.FULL)
            base = f"{self.path.name}.corrupt.{int(ts)}"
            index = 0
            while any(_lexists(root_fd, (base if not index else f"{base}-{index}") + sfx)
                      for sfx in ("", "-wal", "-shm")):
                index += 1                     # planning only; every rename below is no-replace
            base = base if not index else f"{base}-{index}"
            moves = []
            for suffix in ("", "-wal", "-shm"):
                try:
                    st = os.stat(self.path.name + suffix, dir_fd=root_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                moves.append({"from": self.path.name + suffix, "to": base + suffix,
                              "dev": st.st_dev, "ino": st.st_ino})
            record = {"version": 1, "ts": ts, "reason": reason, "quarantined": base, "moves": moves,
                      "phase": "renaming", "live": None}
            self._write_recovery_record(record)
            self._apply_quarantine_moves(root_fd, record)
            return self._complete_recovery(root_fd, record)
        finally:
            os.close(root_fd)

    def _resume_recovery(self) -> dict:
        """Continue a recovery recorded by an earlier start (Task 082-C-R1)."""
        root_fd = self._open_state_root_for_recovery()
        try:
            record = self._read_recovery_record(root_fd)
            logger.critical(event("recovery_resumed", phase=record.get("phase"),
                                  quarantined=record.get("quarantined")))
            self._apply_quarantine_moves(root_fd, record)
            return self._complete_recovery(root_fd, record)
        finally:
            os.close(root_fd)

    def _open_state_root_for_recovery(self) -> int:
        try:
            return _open_trusted_directory(self.state_root, self.state_root, create=False)
        except (UnsafePathError, OSError) as exc:
            raise DatabaseUnavailableError(
                f"corrupt database {self.path} could not be preserved safely ({exc!r}); "
                "nothing was renamed or deleted") from exc

    def _write_recovery_record(self, record: dict) -> None:
        try:
            _write_private_file(self.recovery_marker_path(self.path),
                                json.dumps(record, sort_keys=True).encode("utf-8"), root=self.state_root)
        except OSError as exc:
            raise DatabaseUnavailableError(
                f"recovery state for {self.path} could not be recorded durably ({exc!r}); "
                f"phase {record.get('phase')}; nothing further was changed") from exc

    def _read_recovery_record(self, root_fd: int) -> dict:
        name = self.recovery_marker_path(self.path).name
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
        except OSError as exc:
            raise DatabaseUnavailableError(f"recovery record {name} unreadable: {exc!r}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_size > 1 << 20:
                raise DatabaseUnavailableError(f"recovery record {name} is not a private regular file")
            data = b""
            while chunk := os.read(fd, 65536):
                data += chunk
        finally:
            os.close(fd)
        try:
            record = json.loads(data.decode("utf-8"))
            assert isinstance(record, dict) and isinstance(record.get("moves"), list)
            return record
        except (ValueError, AssertionError) as exc:
            raise DatabaseUnavailableError(f"recovery record {name} is not valid; nothing was changed "
                                           "(operator runbook)") from exc

    def _delete_recovery_record(self) -> None:
        try:
            os.unlink(self.recovery_marker_path(self.path))
        except FileNotFoundError:
            pass

    def _apply_quarantine_moves(self, root_fd: int, record: dict) -> None:
        """Perform the recorded renames that are still pending; idempotent and identity-checked.

        A move is done when its destination holds the recorded inode; pending when its source
        still holds the recorded inode and the destination is free.
        Anything else, or a failing rename, stops with an exact account of what moved."""
        moved: list[str] = []
        problem = None
        for move in record["moves"]:
            identity = (move["dev"], move["ino"])
            src = _lstat(root_fd, move["from"])
            dst = _lstat(root_fd, move["to"])
            if dst is not None and (dst.st_dev, dst.st_ino) == identity:
                # Done. The source NAME may hold a newer file by now (the published salvage
                # or restore at the live path); `_complete_recovery` checks that identity.
                moved.append(move["from"])
                continue
            if src is not None and (src.st_dev, src.st_ino) == identity and dst is None:
                try:
                    backup_mod.rename_noreplace(root_fd, move["from"], root_fd, move["to"])
                except OSError as exc:
                    problem = f"{move['from']} -> {move['to']}: {exc!r}"
                    break
                moved.append(move["from"])
                continue
            problem = f"{move['from']} / {move['to']}: neither the recorded file nor its preserved copy"
            break
        try:
            os.fsync(root_fd)
        except OSError:
            pass
        if problem is not None:
            not_moved = [m["from"] for m in record["moves"] if m["from"] not in moved]
            raise DatabaseUnavailableError(
                f"corrupt database {self.path} could not be preserved by rename "
                f"({'partially: ' if moved else ''}moved {moved or 'nothing'}; NOT moved {not_moved}; {problem}). "
                f"Nothing was deleted or overwritten. The recovery record "
                f"{self.recovery_marker_path(self.path).name} lets the next agent start resume "
                "(identity-checked), or see the operator runbook.", sqlite_errors.UNAVAILABLE)
        if record.get("phase") == "renaming":
            record["phase"] = "renamed"
            self._write_recovery_record(record)

    def _manifest_expected_at_start(self) -> bool:
        """The established-record flag of an existing (pre-migration) database; a schema too
        old to have baselines, or an unreadable one, means unknown -> not expected (legacy)."""
        try:
            row = self.conn.execute("SELECT value FROM baseline WHERE key=?", (MANIFEST_ESTABLISHED_KEY,)).fetchone()
        except sqlite3.Error:
            return False
        return bool(row) and str(row[0]) == "1"

    def _startup_operation_deadline(self, operation: str, limits: BackupLimits,
                                    ceiling_s: float | None = None) -> float | None:
        """Task 082-C-R2: the absolute deadline of one start-up storage operation - its own
        ceiling (`ceiling_s`, else `limits.max_seconds`) capped by the SHARED start-up budget
        minus the cleanup margin. None: no time is left; the operation must not start."""
        now = time.monotonic()
        own = now + (limits.max_seconds if ceiling_s is None else ceiling_s)
        if self.startup_deadline is None:
            deadline = own
        else:
            deadline = min(own, self.startup_deadline - startup_cleanup_margin(limits))
        offered = round(deadline - now, 3)
        self.startup_storage["operations"].append(
            {"operation": operation, "offered_s": offered, "ceiling_s": round(own - now, 3),
             "shared_remaining_s": (round(self.startup_deadline - now, 3)
                                    if self.startup_deadline is not None else None),
             "status": "started" if offered > 0 else "refused_no_budget"})
        return deadline if offered > 0 else None

    def _startup_storage_record(self, operation: str, status: str) -> None:
        for entry in reversed(self.startup_storage["operations"]):
            if entry["operation"] == operation:
                entry["status"] = status
                if self.startup_deadline is not None:
                    entry["shared_remaining_after_s"] = round(self.startup_deadline - time.monotonic(), 3)
                return

    def _complete_recovery(self, root_fd: int, record: dict) -> dict:
        limits = BackupLimits.from_env()
        # Task 082-C-R2: salvage and restore share ONE deadline (R1), now also capped by the
        # shared start-up budget; with no time left nothing starts and the record is kept.
        budgeted = self._startup_operation_deadline("recovery", limits, recovery_max_seconds())
        if budgeted is None:
            raise DatabaseUnavailableError(
                f"recovery pending: the shared start-up storage budget is exhausted before salvage/restore "
                f"of {self.path}; the corrupt original stays quarantined and the next agent start retries")
        deadline = budgeted
        quarantined_name = str(record["quarantined"])
        outcome: dict[str, Any] = {"salvage_skipped": None, "restore_skipped": None}
        rescued, failed = int(record.get("rescued") or 0), int(record.get("lost") or 0)
        live = _lstat(root_fd, self.path.name)
        if live is not None:
            if record.get("live") != [live.st_dev, live.st_ino]:
                raise DatabaseUnavailableError(
                    f"a file appeared at {self.path} while a recovery is pending (record phase "
                    f"{record.get('phase')}); nothing was changed - operator runbook")
        else:
            projected = sum(_lsize(root_fd, quarantined_name + sfx) for sfx in ("", "-wal"))
            refusal = self._new_bytes_refusal(projected, root_fd)
            if refusal:
                # No salvage, no restore: the path stays empty, so the caller's standard
                # verified fresh initialisation creates the replacement. Final decision.
                outcome["salvage_skipped"] = refusal
                self._delete_recovery_record()
                return self._recovery_info(record, rescued, failed, None, outcome)
            rescued, failed = self._salvage_bounded(root_fd, quarantined_name, deadline, limits, record)
        # Dùng bản sao lưu khi nó chứa NHIỀU hơn số dòng cứu được. Hai trường
        # hợp thường gặp: hỏng trúng trang schema (SQLite không đọc nổi
        # sqlite_master thì không prepare được câu lệnh nào — đường SQL hết
        # cách), và hỏng nát b-tree khiến chỉ còn vài dòng lẻ. Bỏ trắng lịch sử
        # trong khi một bản sao lưu lành lặn nằm ngay thư mục bên cạnh là điều
        # không có lý do gì để xảy ra.
        restored_from = self._restore_from_backup(rescued, quarantined_name, root_fd, outcome, deadline)
        live = _lstat(root_fd, self.path.name)
        if live is not None:
            record.update(phase="restored" if restored_from else record.get("phase"),
                          live=[live.st_dev, live.st_ino])
            self._write_recovery_record(record)
        os.chmod(self.path, 0o660)
        self._startup_storage_record("recovery", "restored" if restored_from else
                                     "salvaged" + ("; restore skipped" if outcome.get("restore_skipped") else ""))
        return self._recovery_info(record, rescued, failed, restored_from, outcome)

    def _recovery_info(self, record: dict, rescued: int, failed: int, restored_from: Path | None,
                       outcome: dict[str, Any]) -> dict:
        quarantine = self.quarantine_status()
        return {
            "ts": record["ts"],
            "reason": record.get("reason"),
            "quarantined_path": str(self.state_root / str(record["quarantined"])),
            "rows_recovered": rescued,
            "rows_lost": failed,
            "restored_from_backup": str(restored_from) if restored_from else None,
            "outcome": ("restored_from_backup" if restored_from else
                        "fresh_empty" if outcome.get("salvage_skipped") else "salvaged"),
            **outcome,
            "quarantine": {k: quarantine[k] for k in ("bytes", "budget_bytes", "over_budget")},
        }

    def _create_recovery_temp(self, root_fd: int, kind: str) -> tuple[str, int]:
        name = f".{self.path.name}.{kind}.{secrets.token_hex(8)}"
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root_fd)
        return name, fd

    def _remove_recovery_temp(self, root_fd: int, name: str, fd: int) -> None:
        """Our own temporary (created O_EXCL, its worker reaped): removed with its SQLite
        sidecars, each only if it is a regular file - never followed."""
        if backup_mod.same_file(root_fd, name, fd):
            os.unlink(name, dir_fd=root_fd)
        for suffix in ("-wal", "-shm", "-journal"):
            st = _lstat(root_fd, name + suffix)
            if st is not None and stat.S_ISREG(st.st_mode):
                os.unlink(name + suffix, dir_fd=root_fd)

    def _recovery_worker(self, spec: dict, pass_fds: tuple, deadline: float, limits: BackupLimits, *,
                         reserve_fd: int | None = None, reserve_phases: tuple[str, ...] = ()) -> tuple[Any, Any]:
        """A supervised recovery worker; pings the systemd watchdog while it runs. Task
        082-C-R2: none is started once its (budget-capped) deadline has already passed."""
        if deadline <= time.monotonic():
            skipped = backup_mod.WorkerResult(outcome="aborted_deadline", reaped=True, process_gone=True,
                                              detail=f"not started: the deadline (shared start-up budget) has "
                                                     f"passed before {spec['op']}")
            self.last_recovery_workers.append({"op": spec["op"], "outcome": skipped.outcome, "pid": None,
                                               "took_s": 0.0, "killed": False, "reaped": True,
                                               "cancel_to_exit_s": None, "not_started": True})
            return skipped, None
        reserve = 0
        free_bytes = None
        if reserve_fd is not None:
            vfs = os.fstatvfs(reserve_fd)
            reserve = storage_health.backup_reserve_bytes(vfs.f_blocks * vfs.f_frsize) or 0

            def free_bytes() -> int | None:
                try:
                    st = os.fstatvfs(reserve_fd)
                except OSError:
                    return None
                return st.f_bavail * st.f_frsize
        result, proc = backup_mod.run_worker(
            spec, pass_fds=pass_fds, deadline=deadline, cancel=self._backup_cancel,
            grace_seconds=limits.grace_seconds, poll_seconds=limits.poll_seconds,
            free_bytes=free_bytes, reserve_bytes=reserve, reserve_phases=reserve_phases,
            reserve_check_seconds=limits.reserve_check_seconds, on_tick=_watchdog_ping)
        self.last_recovery_workers.append({"op": spec["op"], "outcome": result.outcome, "pid": result.pid,
                                           "took_s": result.took_s, "killed": result.killed,
                                           "reaped": result.reaped, "cancel_to_exit_s": result.cancel_to_exit_s})
        if result.outcome == "worker_unkillable":
            self._stuck_workers.append(proc)
            raise DatabaseUnavailableError(
                f"recovery worker {result.pid} ({spec['op']}) could not be stopped: {result.detail}; "
                "the recovery record is kept for the next start")
        return result, proc

    def _salvage_bounded(self, root_fd: int, quarantined_name: str, deadline: float, limits: BackupLimits,
                         record: dict) -> tuple[int, int]:
        """Salvage into a temporary verified INCREMENTAL database in a supervised worker, then
        publish it at the live path with a no-replace rename. Anything short of a complete
        salvage leaves the recovery record (pending) and publishes nothing."""
        temp, tfd = self._create_recovery_temp(root_fd, "salvage")
        try:
            result, _proc = self._recovery_worker(
                {"op": "salvage", "src_dirfd": root_fd, "src_name": quarantined_name, "dst_dirfd": root_fd,
                 "dst_name": temp}, (root_fd,), deadline, limits,
                reserve_fd=root_fd, reserve_phases=("salvaging",))
            if result.outcome != "completed":
                self._remove_recovery_temp(root_fd, temp, tfd)
                raise DatabaseUnavailableError(
                    f"recovery pending: salvage {result.outcome} ({result.detail}); the corrupt original is "
                    f"preserved at {self.state_root / quarantined_name}; nothing incomplete was published; the "
                    f"next agent start retries (record {self.recovery_marker_path(self.path).name})")
            done: dict[str, Any] = next((m for m in result.messages if m.get("phase") == "salvaged"), {})
            try:
                backup_mod.rename_noreplace(root_fd, temp, root_fd, self.path.name)
            except OSError as exc:
                raise DatabaseUnavailableError(
                    f"recovery could not publish the salvaged database ({exc!r}); it is kept at "
                    f"{self.state_root / temp}; nothing was replaced (operator runbook)") from exc
            os.fsync(root_fd)
            live = os.stat(self.path.name, dir_fd=root_fd, follow_symlinks=False)
            rescued, lost = int(done.get("rescued") or 0), int(done.get("lost") or 0)
            record.update(phase="salvaged", live=[live.st_dev, live.st_ino], rescued=rescued, lost=lost)
            self._write_recovery_record(record)
            return rescued, lost
        finally:
            os.close(tfd)

    def _new_bytes_refusal(self, projected: int, root_fd: int) -> str | None:
        """Why a salvage/restore of `projected` NEW bytes is not allowed, or None (P-05/P-06)."""
        quarantine = self.quarantine_status()
        if quarantine["bytes"] + projected > quarantine["budget_bytes"]:
            return (f"quarantine budget: {quarantine['bytes']} B quarantined + {projected} B projected "
                    f"> {quarantine['budget_bytes']} B")
        vfs = os.fstatvfs(root_fd)
        free = vfs.f_bavail * vfs.f_frsize
        reserve = storage_health.backup_reserve_bytes(vfs.f_blocks * vfs.f_frsize)
        if reserve is None or free < projected + reserve:
            return f"free space: {free} B < {projected} B projected + reserve {reserve} B"
        return None

    def _side_connection(self) -> sqlite3.Connection:
        """Một kết nối CHỈ ĐỌC, riêng, không đi qua `_ThreadSafeConnection`.

        Dành cho việc đọc toàn bộ file (integrity_check, backup). Chạy chúng
        trên `self.conn` nghĩa là giữ khoá chung suốt thời gian đọc — và lời
        ping watchdog phải chờ đúng khoá đó. Đo trên database 2,5 GB của máy
        thật: integrity_check giữ khoá 18,6 giây với cache nóng; backup dưới
        `MemoryMax=1G` còn lâu hơn nhiều. Đó là nguyên nhân các lần SIGABRT
        lặp lại sau bản sửa watchdog lúc khởi động (tháng 9/2026): agent khởi
        động xong, lượt bảo trì đầu tiên chạy backup hằng ngày, watchdog giết,
        khởi động lại, backup vẫn tới hạn — lặp tới khi systemd bỏ cuộc.

        Database ở chế độ WAL nên một kết nối đọc riêng thấy một ảnh chụp nhất
        quán mà không chặn ghi của agent.
        """
        return sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=30)

    @property
    def state_root(self) -> Path:
        """Trusted state root for private files (Task 081-R1): the database directory.

        In production this is `/var/lib/shield`, provisioned by systemd
        `StateDirectory=`; private writes are confined beneath it."""
        return Path(os.path.abspath(self.path)).parent

    @staticmethod
    def corruption_marker_path(db_path: Path) -> Path:
        return Path(str(db_path) + CORRUPTION_MARKER_SUFFIX)

    @classmethod
    def corruption_suspected(cls, db_path: Path) -> bool:
        return cls.corruption_marker_path(db_path).exists()

    def mark_corruption_suspected(self, reason: str) -> None:
        """Record a SQLite-reported corruption for a deep check at the next agent start.

        Written through the no-follow private writer; never touches the database."""
        marker = self.corruption_marker_path(self.path)
        _write_private_file(marker, json.dumps({"ts": time.time(), "reason": str(reason)[:1000]},
                                               sort_keys=True).encode("utf-8"), root=self.state_root)

    def clear_corruption_marker(self) -> None:
        try:
            os.unlink(self.corruption_marker_path(self.path))
        except FileNotFoundError:
            pass

    def _startup_integrity(self, *, deep: bool) -> tuple[bool, str]:
        """(ok, reason) at open. `ok=False` ONLY for a genuinely corrupt file.

        Busy / locked / I/O / full are retried a bounded number of times and then
        raised as `DatabaseUnavailableError`: no path from here quarantines a
        database that is not corrupt. `deep=False` reads only the header and schema.
        """
        last: BaseException | None = None
        for attempt in range(STARTUP_BUSY_RETRIES):
            try:
                if deep:
                    rows = [str(r[0]) for r in self.conn.execute("PRAGMA quick_check(1)").fetchall()]
                    return rows == ["ok"], ("ok" if rows == ["ok"] else "; ".join(rows[:10]))
                self.conn.execute("PRAGMA schema_version").fetchone()
                self.conn.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
                return True, "ok (header/schema only; full verification deferred)"
            except (sqlite3.DatabaseError, UnicodeDecodeError, ValueError) as exc:
                if sqlite_errors.classify(exc) == sqlite_errors.CORRUPT:
                    return False, sqlite_errors.describe(exc)
                last = exc
                logger.warning(event("startup_db_unavailable", attempt=attempt + 1,
                                     reason=sqlite_errors.describe(exc)[:200]))
                if attempt + 1 < STARTUP_BUSY_RETRIES:
                    time.sleep(min(2.0 * (attempt + 1), 10.0))
        kind = sqlite_errors.classify(last) if last is not None else sqlite_errors.UNAVAILABLE
        raise DatabaseUnavailableError(
            f"database temporarily unavailable ({sqlite_errors.describe(last) if last else '?'}); "
            f"original kept in place at {self.path}", kind)

    def integrity_status(self, *, quick: bool = True) -> tuple[str, str]:
        """('ok' | 'corrupt' | 'busy' | 'full' | 'unavailable', detail) on a side connection.

        Unlike `check_integrity` (kept for existing callers), a busy or unavailable
        database is reported as such and never as corrupt."""
        pragma = "quick_check(1)" if quick else "integrity_check"
        side = None
        try:
            side = self._side_connection()
            rows = [str(row[0]) for row in side.execute(f"PRAGMA {pragma}").fetchall()]
        except (sqlite3.DatabaseError, UnicodeDecodeError, ValueError) as exc:
            return sqlite_errors.classify(exc), sqlite_errors.describe(exc)
        finally:
            if side is not None:
                side.close()
        return ("ok", "ok") if rows == ["ok"] else ("corrupt", "; ".join(rows[:10]))

    def check_integrity(self, *, quick: bool = False,
                        separate_connection: bool = False) -> tuple[bool, str]:
        """Database này còn đọc được không. KHÔNG BAO GIỜ ném ra ngoài.

        `UnicodeDecodeError` nằm trong danh sách bắt vì một lý do rất cụ thể:
        một database hỏng có thể làm SQLite trả về byte rác trong chính kết quả
        của PRAGMA, và sqlite3 cố giải mã chúng thành UTF-8. Lỗi đó KHÔNG phải
        `DatabaseError`, nên nó thoát ra ngoài và giết agent ngay ở dòng kiểm
        tra — tức là cơ chế phát hiện hỏng hóc tự sập vì đúng thứ nó sinh ra để
        phát hiện, và đường phục hồi không bao giờ chạy.

        `separate_connection=True` chạy phép kiểm trên `_side_connection()` để
        không giữ khoá chung; vòng bảo trì dùng cách này.
        """
        pragma = "quick_check(1)" if quick else "integrity_check"
        side = None
        try:
            if separate_connection:
                side = self._side_connection()
                rows = [str(row[0]) for row in side.execute(f"PRAGMA {pragma}").fetchall()]
            else:
                rows = [str(row[0]) for row in self.conn.execute(f"PRAGMA {pragma}").fetchall()]
        except sqlite3.DatabaseError as exc:
            # Task 081: the reason carries the classification, so no caller can
            # mistake "database is locked" for corruption by reading the text.
            return False, sqlite_errors.describe(exc)
        except (UnicodeDecodeError, ValueError) as exc:
            return False, f"kết quả kiểm tra không đọc được (database hỏng nặng): {sqlite_errors.describe(exc)}"
        finally:
            if side is not None:
                side.close()
        ok = rows == ["ok"]
        return ok, "ok" if ok else "; ".join(rows[:10])

    def _share_directory_with_group(self, directory: Path) -> None:
        """`backups/`: same group as the state directory, but private to the agent.

        S-19: the desktop session (group `shield`) must not be able to replace,
        rename or add backups - they are what a recovery trusts. Only the agent
        (root) changes the schema and therefore only the agent needs this
        directory; a member of the group reads history through the read-only
        database connection. Only the owner succeeds here; others are ignored.
        """
        try:
            parent_gid = self.path.parent.stat().st_gid
            if directory.stat().st_gid != parent_gid:
                os.chown(directory, -1, parent_gid)
        except OSError:
            pass
        try:
            os.chmod(directory, BACKUP_DIRECTORY_MODE)
        except OSError:
            pass

    def backup_database(self, destination: Path, *, cancel: threading.Event | None = None,
                        limits: BackupLimits | None = None, prune: bool = False,
                        allow_premigration_prune: bool = False,
                        protected: frozenset[str] = frozenset(), not_after: float | None = None,
                        manifest_expected: bool = False) -> Path:
        """A bounded, verified, atomically published copy of the live database (Task 082-C).

        `VACUUM INTO` on a dedicated read-only side connection (never `self.conn`, never its
        lock) under a hard deadline, a WAL ceiling, the free-space reserve and shutdown
        cancellation; `integrity_check` on the completed copy only; publication by rename
        inside the trusted backup directory, then fsync of that directory. `destination`
        must lie under the state root. Raises `PermissionError` (unwritable directory),
        `BackupError` (not published: skipped, aborted, failed), or
        `PublicationIndeterminateError` (published, durability unconfirmed).

        Task 082-C-R2: `not_after` (absolute `time.monotonic()`) caps the operation's deadline
        - the start-up storage budget; the per-operation `max_seconds` stays an upper bound.
        Success means the copy was verified, published AND confirmed durable before it.

        Task 082-C-R3: admission first - under the backup-directory lock the verification
        record must be readable (or legitimately absent: `manifest_expected` False) BEFORE any
        stale cleanup, prune, live-database read, partial or worker; else `refused_unsafe`.
        """
        destination = Path(destination).expanduser().absolute()
        if destination.is_symlink():
            raise ValueError("backup destination must not be a symlink")
        # Hỏi TRƯỚC khi mở, để lỗi nói ra chuyện gì đã xảy ra. `sqlite3.connect`
        # vào một thư mục không ghi được chỉ trả về "unable to open database
        # file", và người đọc sẽ đi tìm database hỏng thay vì đi xem quyền.
        #
        # Fail closed, KHÔNG đổi sang chỗ khác: sao lưu ở một nơi mà lượt phục
        # hồi sẽ không tìm tới thì tệ hơn không sao lưu, vì nó trông như đã có.
        if destination.parent.is_dir() and not os.access(destination.parent, os.W_OK):
            raise PermissionError(
                f"không ghi được vào thư mục sao lưu {destination.parent}: "
                f"{_describe_path(destination.parent)}. Database đang dùng là "
                f"{self.path} ({_describe_path(self.path)}). "
                "Sao lưu trước khi đổi schema là bắt buộc nên tiến trình dừng ở "
                "đây. Sửa quyền cho đúng mô hình nhóm, ví dụ: "
                f"sudo chgrp shield {destination.parent} && "
                f"sudo chmod 770 {destination.parent}"
            )
        report: dict[str, Any] = {"destination": str(destination), "started": time.time()}
        self.last_backup_report = report
        if self._backup_disabled:
            raise BackupError("skipped_disabled", self._backup_disabled)
        if not self._backup_lock.acquire(blocking=False):
            raise BackupError("skipped_busy", "another backup of this database is running")
        try:
            return self._bounded_backup(destination, report, cancel or self._backup_cancel,
                                        limits or BackupLimits.from_env(), prune,
                                        allow_premigration_prune, protected, not_after, manifest_expected)
        finally:
            report["finished"] = time.time()
            self._backup_lock.release()

    def _bounded_backup(self, destination: Path, report: dict[str, Any], cancel: threading.Event,
                        limits: BackupLimits, prune: bool, allow_premigration_prune: bool,
                        protected: frozenset[str], not_after: float | None = None,
                        manifest_expected: bool = False) -> Path:
        # Task 082-C-R1: ONE deadline origin for the whole operation - worker start-up,
        # copy, verification of the copy and the completion handoff. The grace period is
        # only for cancelling and reaping; it never extends the time a copy may succeed in.
        # Task 082-C-R2: the publication (fsyncs, no-replace rename, verification record)
        # is inside it too, and it is capped by `not_after` (the start-up budget).
        origin = time.monotonic()
        deadline = origin + limits.max_seconds
        if not_after is not None:
            deadline = min(deadline, not_after)
        report["deadline_s"] = round(deadline - origin, 3)
        if cancel.is_set():
            raise BackupError("aborted_shutdown", "shutdown in progress; no copy started")
        try:
            dfd = _open_trusted_directory(self.state_root, destination.parent)
            root_fd = _open_trusted_directory(self.state_root, self.state_root, create=False)
        except UnsafePathError as exc:
            raise BackupError("refused_unsafe", str(exc)) from exc
        lock_fd: int | None = None
        partial: str | None = None
        pfd: int | None = None
        try:
            lock_fd = backup_mod.acquire_directory_lock(dfd)
            if lock_fd is None:
                raise BackupError("skipped_busy", "another backup or recovery operation holds the backup "
                                                  "directory lock (this or another process)")
            # Task 082-C-R3: ADMISSION, under the directory lock that every writer of the record
            # holds (the worker inherits it, and re-reads the record strictly before writing).
            manifest = self._admission_manifest(dfd, manifest_expected)
            report["manifest_state"] = ("unreadable" if manifest.get("unreadable") else
                                        "absent" if manifest.get("absent") else "readable")
            if manifest.get("provenance") == "undetermined":
                raise BackupError("refused_provenance_undetermined",
                                  f"backup not admitted: {manifest.get('reason')}; no verification record or "
                                  "management baseline survives, so these files may have been managed. Nothing "
                                  "was started, cleaned, pruned, recorded or replaced; an operator must establish "
                                  "provenance (operator runbook)", manifest=manifest.get("reason"))
            if manifest.get("unreadable"):
                raise BackupError("refused_unsafe", f"backup not admitted: the verification record "
                                  f"{backup_mod.MANIFEST_NAME} is {manifest.get('reason')}; no copy was "
                                  "started and nothing was cleaned, pruned or replaced (operator runbook)",
                                  manifest=manifest.get("reason"))
            final = destination.name
            if _lexists(dfd, final):
                raise BackupError("failed_destination_exists", f"{final} already exists; it is never replaced")
            entries = backup_mod.inventory(dfd, manifest)
            gaps = backup_mod.provenance_gaps(entries)
            if gaps:
                # Task 082-C-R5: a readable record that does not account for every recognized
                # backup is not provenance for them. Before any cleanup, read, prune, partial or
                # worker: refused; no copy is published into (and recorded over) that gap.
                report["provenance_gaps"] = gaps
                raise BackupError("refused_provenance_incomplete",
                                  f"backup not admitted: backup_provenance_incomplete: {len(gaps)} recognized "
                                  f"backup(s) have no matching verification record ({', '.join(sorted(gaps)[:5])}); "
                                  "nothing was started, cleaned, pruned, recorded or replaced; an operator must "
                                  "establish their provenance (operator runbook)", provenance_gaps=gaps)
            report["stale_partials_removed"] = self._remove_stale_partials(dfd, entries)
            unresolved = {e.name: e.unresolved for e in entries if e.unresolved}
            if unresolved:
                report["unresolved"] = unresolved            # Task 082-C-R2F: protected, counted
            indeterminate = self._indeterminate_names(dfd)
            if indeterminate:
                report["indeterminate_protected"] = sorted(indeterminate)
            protected = protected | indeterminate
            # The estimate is read on a side connection too: the backup never waits for,
            # or holds, the shared Store lock. VACUUM INTO omits free pages.
            estimate = self._live_page_bytes_side()
            vfs = os.fstatvfs(dfd)
            free, total = vfs.f_bavail * vfs.f_frsize, vfs.f_blocks * vfs.f_frsize
            reserve = storage_health.backup_reserve_bytes(total)
            report.update(estimate_bytes=estimate, free_bytes=free, reserve_bytes=reserve)
            if reserve is None or free < estimate + reserve:
                raise BackupError("skipped_low_space",
                                  f"free {free} B < estimated copy {estimate} B + reserve {reserve} B")
            # BEFORE the copy only the GLOBAL BUDGET may delete (oldest daily, manual,
            # pre-upgrade, pre-migration; newest and newest-verified copies protected). The
            # per-family count prune runs only AFTER a successful publication, so a failed
            # copy never costs an existing backup that the count rule would have kept.
            unlimited = 1 << 30
            plan = backup_mod.plan_prune(
                entries, keep=unlimited, premigration_keep=unlimited,
                budget_bytes=limits.budget_bytes, incoming_bytes=estimate, protected_names=protected,
                allow_premigration=allow_premigration_prune)
            report["projected_backup_bytes"] = plan.projected_total
            if plan.suspended:
                report["pruning_suspended"] = plan.suspended
            if not plan.budget_ok:
                raise BackupError("skipped_budget", f"projected {plan.projected_total} B > budget "
                                  f"{limits.budget_bytes} B after every permitted deletion"
                                  + (f" ({plan.suspended})" if plan.suspended else ""))
            if plan.deletions and not prune:
                raise BackupError("skipped_budget", "making room would need deletions, which were not allowed")
            report["pruned"] = self._execute_prune(dfd, plan)
            partial, pfd = backup_mod.create_partial(dfd, final)
            report["partial"] = partial
            held = os.fstat(pfd)
            if time.monotonic() >= deadline:
                raise BackupError("aborted_deadline", "the deadline passed before the copy started")

            def free_now() -> int | None:
                try:
                    st = os.fstatvfs(dfd)
                except OSError:
                    return None
                return st.f_bavail * st.f_frsize

            # Task 082-C-R2: the worker also fsyncs, publishes (no-replace), fsyncs the
            # directory and records the verification - under THIS deadline, which it is
            # given as an absolute CLOCK_MONOTONIC value. Nothing that can block on the
            # filesystem after the copy runs in this process any more.
            worker, proc = backup_mod.run_worker(
                {"op": "backup", "src_dirfd": root_fd, "src_name": self.path.name, "dst_dirfd": dfd,
                 "partial": partial, "final": final, "partial_id": [held.st_dev, held.st_ino],
                 "deadline": deadline, "manifest_required": report["manifest_state"] == "readable"},
                pass_fds=(root_fd, dfd, lock_fd), deadline=deadline, cancel=cancel,
                grace_seconds=limits.grace_seconds, poll_seconds=limits.poll_seconds,
                wal_path=self.path, wal_ceiling_bytes=limits.wal_ceiling_bytes,
                free_bytes=free_now, reserve_bytes=reserve or 0,
                reserve_check_seconds=limits.reserve_check_seconds)
            report["worker"] = {"pid": worker.pid, "returncode": worker.returncode, "reaped": worker.reaped,
                                "killed": worker.killed, "cancel_to_exit_s": worker.cancel_to_exit_s,
                                "spawn_to_first_message_s": worker.spawn_to_first_message_s,
                                "phase_times": worker.phase_times, "stderr_tail": worker.stderr_tail[-300:]}
            report["copy"] = {"outcome": worker.outcome, "detail": worker.detail, "took_s": worker.took_s,
                              "phase": worker.phase, "reader_released": worker.reader_released,
                              "interrupt_latency_s": worker.cancel_to_exit_s,
                              "wal_peak_bytes": worker.wal_peak_bytes, "wal_samples": worker.wal_samples[-50:],
                              "reserve_checks": worker.reserve_checks, "free_bytes_min": worker.free_bytes_min}
            verified = next((m for m in reversed(worker.messages) if m.get("phase") == "verified"), None)
            rows = list(verified.get("rows", [])) if verified else None
            if verified:
                report["verify"] = {"rows": rows[:5] if rows else rows,
                                    "took_s": round(worker.phase_times.get("verified", 0)
                                                    - worker.phase_times.get("verifying", 0), 4),
                                    "user_version": verified.get("user_version"),
                                    "auto_vacuum": verified.get("auto_vacuum")}
            # The PHYSICAL state decides what happened to our copy - not the last message.
            if backup_mod.same_file(dfd, final, pfd):
                where = "published"
            elif backup_mod.same_file(dfd, partial, pfd):
                where = "partial"
            else:
                where = "elsewhere"
            durable_at = worker.message_at.get("durable")
            report["manifest_written"] = "pending_recorded" in worker.message_at
            report["publication_timeline"] = {
                phase: round(at - origin, 4) for phase, at in worker.message_at.items()}
            if worker.outcome == "worker_unkillable":
                # Its source reader may still exist: keep the handle, keep every file, and
                # start no further backup until the agent restarts. The worker itself never
                # renames once the deadline has passed.
                self._stuck_workers.append(proc)
                self._backup_disabled = f"worker_unkillable since {time.time():.0f}: {worker.detail}"
                partial = None
                if where == "published":
                    self._protect_indeterminate(dfd, final, report)
                report["publication"] = {"published": "indeterminate (worker not reaped)",
                                         "partial": "not published (worker not reaped)"}.get(where, "unknown")
                raise BackupError("worker_unkillable", worker.detail, reader_released=False,
                                  publication=report["publication"])
            if where == "published":
                partial = None                         # never removed from here on
                report["published"] = True
                if durable_at is not None and durable_at <= deadline:
                    report["durable"] = True
                    report["publication"] = "durable"
                    recorded_at = worker.message_at.get("recorded")
                    # Task 082-C-R2F: SUCCESS needs the verification record (identity) inside
                    # the deadline too. Durable but registered late or never: the file is
                    # kept (its durable pending record keeps it unresolved and protected
                    # across restarts) and the attempt is reported degraded, not healthy.
                    if recorded_at is not None and recorded_at <= deadline:
                        report["manifest"] = report["registration"] = "recorded"
                        return destination
                    if recorded_at is not None:
                        report["manifest"] = report["registration"] = "recorded after the deadline"
                        raise PublicationUnregisteredError(
                            destination, "published_late_registration",
                            "durable within the deadline, but its verification record completed only "
                            f"{recorded_at - deadline:.3f} s after the deadline")
                    why = next((str(m.get("detail", m.get("phase"))) for m in worker.messages
                                if m.get("phase") in ("record_failed", "record_skipped")),
                               f"worker ended ({worker.outcome}: {worker.detail})")
                    report["manifest"] = report["registration"] = f"not recorded: {why}"
                    raise PublicationUnregisteredError(
                        destination, "published_unregistered",
                        f"durable within the deadline, but not registered ({why}); kept as unresolved")
                late = durable_at is not None
                report["durable"] = False
                report["publication"] = "indeterminate"
                self._protect_indeterminate(dfd, final, report)
                why = ("its durability was confirmed only after the deadline" if late else
                       f"its durability was not confirmed ({worker.outcome}: {worker.detail})")
                raise PublicationIndeterminateError(destination, OSError(errno.ETIMEDOUT, why), reason=why)
            quarantined = next((m.get("name") for m in worker.messages if m.get("phase") == "quarantined"), None)
            if quarantined is not None:                # the worker moved OUR failed copy aside
                partial = None
                raise BackupError("failed_integrity", "; ".join((rows or [])[:5]), quarantined=quarantined)
            if where != "partial":
                partial = None                         # not ours any more: never removed
                raise BackupError("refused_unsafe", "the partial copy was replaced or moved during the backup")
            if rows is not None and rows != ["ok"]:
                # The worker did not get to move it aside: the failed copy is evidence and is
                # never deleted, so it is moved here (a rename; no fsync in this process).
                quarantined = backup_mod.rename_noreplace_unique(dfd, partial, dfd, f"{final}.failed-integrity")
                partial = None
                raise BackupError("failed_integrity", "; ".join(rows[:5]), quarantined=quarantined)
            if worker.outcome == "completed":
                raise BackupError("failed_worker", "the worker ended without publishing")
            report["publication"] = "not published"
            raise BackupError(worker.outcome, worker.detail)
        except OSError as exc:
            if isinstance(exc, (PublicationIndeterminateError, PublicationUnregisteredError)):
                raise
            if exc.errno == errno.ENOSPC:
                raise BackupError("failed_enospc", repr(exc)) from exc
            raise BackupError("failed_io", repr(exc)) from exc
        finally:
            if partial is not None:
                # Our worker has been reaped and the lock is held: the partial (identity
                # checked) and its journal can only be ours.
                report["partial_removed"] = backup_mod.remove_partial(dfd, partial, pfd)
            if pfd is not None:
                os.close(pfd)
            if lock_fd is not None:
                backup_mod.release_directory_lock(lock_fd)
            os.close(root_fd)
            os.close(dfd)

    def _live_page_bytes_side(self) -> int:
        side = self._side_connection()
        try:
            page_size = int(side.execute("PRAGMA page_size").fetchone()[0])
            pages = int(side.execute("PRAGMA page_count").fetchone()[0])
            free = int(side.execute("PRAGMA freelist_count").fetchone()[0])
        finally:
            side.close()
        return max(0, pages - free) * page_size

    def _protect_indeterminate(self, dfd: int, final: str, report: dict[str, Any]) -> None:
        """Task 082-C-R2: a backup that may be published but is not confirmed durable in time
        is never deleted and never counted as verified. Until this agent restarts it is also
        protected from every retention/budget prune (by inode identity, so a later different
        file of that name gets no protection)."""
        try:
            st = os.stat(final, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            return
        self._indeterminate_publications[final] = (st.st_dev, st.st_ino)
        report["indeterminate_protected"] = sorted(self._indeterminate_publications)

    def _indeterminate_names(self, dfd: int) -> frozenset[str]:
        """Reconcile the remembered indeterminate publications with the directory: one that
        no longer exists as that same file (an operator moved it) is no longer protected."""
        for name, identity in list(self._indeterminate_publications.items()):
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                still = (st.st_dev, st.st_ino) == identity
            except OSError:
                still = False
            if not still:
                del self._indeterminate_publications[name]
        return frozenset(self._indeterminate_publications)

    def _remove_stale_partials(self, dfd: int, entries: list) -> list[str]:
        """Leftovers of an interrupted copy (legacy fixed-name `.tmp` files of the pre-082-C
        writer; `.partial` files and their `-journal`). CALLER HOLDS THE DIRECTORY LOCK:
        every cooperating operation holds it while its partial exists (its worker inherits
        it), so a partial seen now has a dead owner. Only regular files with exactly these
        names are removed, each re-checked against the inspected identity at unlink."""
        removed = []
        for entry in entries:
            if (entry.kind in ("legacy_temp", "partial", "manifest_temp")
                    and backup_mod.unlink_if_unchanged(dfd, entry) == "deleted"):
                removed.append(entry.name)
        return removed

    def _execute_prune(self, dfd: int, plan: backup_mod.PrunePlan) -> list[dict[str, Any]]:
        done = []
        now = time.time()
        for entry, reason in plan.deletions:
            outcome = backup_mod.unlink_if_unchanged(dfd, entry)
            record = {"name": entry.name, "family": entry.family, "bytes": entry.size,
                      "age_s": round(now - entry.mtime_ns / 1e9, 1), "reason": reason,
                      "verified": entry.verified, "outcome": outcome}
            done.append(record)
            logger.warning(event("backup_pruned", **{("file" if k == "name" else k): v for k, v in record.items()}))
            if outcome == "deleted" and entry.family == "pre-migration":
                self.add_audit_log("backup_pruned_pre_migration", record, "deleted by retention policy P-04")
        return done

    def prune_backups(self, keep: int = 3, *, premigration_keep: int = 2,
                      budget_bytes: int | None = None, allow_premigration: bool = True) -> dict:
        """Per-family retention (P-03/P-04) and stale partial cleanup in `backups/` (Task 082-C).

        Keeps the newest `keep` copies of the daily, manual and pre-upgrade families and
        `premigration_keep` pre-migration copies; never deletes the newest file or the newest
        VERIFIED file of a family, nor the current schema-step pre-migration copy; with
        `budget_bytes`, also prunes for the global budget in the approved order. Unknown
        files and symlinks are never touched (reported as unmanaged); the quarantine family
        is never deleted. Every unlink goes through the trusted directory fd and re-checks
        the inspected file first."""
        result: dict[str, Any] = {"deleted": 0, "freed_bytes": 0, "temporary_deleted": 0,
                                  "deletions": [], "unmanaged": [], "budget_ok": True}
        try:
            dfd = _open_trusted_directory(self.state_root, self.state_root / "backups", create=False)
        except FileNotFoundError:
            return result
        lock_fd: int | None = None
        try:
            # Task 082-C-R1: nothing is deleted while another operation (this or another
            # process, or its worker) holds the directory lock; it is reported instead.
            lock_fd = backup_mod.acquire_directory_lock(dfd)
            if lock_fd is None:
                result.update(skipped="directory lock held by another backup/recovery operation",
                              uncertain=[n for n in os.listdir(dfd) if backup_mod.PARTIAL_PATTERN.match(n)])
                return result
            manifest = self._admission_manifest(dfd, self.get_baseline(MANIFEST_ESTABLISHED_KEY) == "1")
            entries = backup_mod.inventory(dfd, manifest)
            if manifest.get("unreadable"):
                # Task 082-C-R3: nothing can be proven about any file: no cleanup, no prune.
                result.update(skipped=(f"{manifest.get('reason')}; nothing deleted"
                                       if manifest.get("provenance") == "undetermined" else
                                       f"verification record {manifest.get('reason')}; nothing deleted"),
                              provenance=manifest.get("provenance"),
                              unresolved={e.name: e.unresolved for e in entries if e.unresolved},
                              managed_bytes=sum(e.size for e in entries if e.kind == "managed"),
                              unmanaged=[e.name for e in entries if e.kind == "unmanaged"])
                return result
            sizes = {e.name: e.size for e in entries}
            removed = self._remove_stale_partials(dfd, entries)
            result["temporary_deleted"] = len(removed)
            result["freed_bytes"] += sum(sizes[name] for name in removed)
            pending = self.get_baseline(PREMIGRATION_PENDING_KEY) or ""
            plan = backup_mod.plan_prune(
                entries, keep=max(1, int(keep)), premigration_keep=max(1, int(premigration_keep)),
                budget_bytes=budget_bytes,
                protected_names=frozenset({pending} - {""}) | self._indeterminate_names(dfd),
                allow_premigration=allow_premigration)
            done = self._execute_prune(dfd, plan)
            deleted = [d for d in done if d["outcome"] == "deleted"]
            if plan.suspended:
                result.update(pruning_suspended=plan.suspended, provenance_gaps=backup_mod.provenance_gaps(entries))
            result.update(deleted=len(deleted), deletions=done, budget_ok=plan.budget_ok,
                          managed_bytes=plan.managed_bytes_after, protected=plan.protected,
                          unmanaged=[e.name for e in entries if e.kind == "unmanaged"],
                          unresolved={e.name: e.unresolved for e in entries if e.unresolved})
            result["freed_bytes"] += sum(d["bytes"] for d in deleted)
            return result
        finally:
            backup_mod.release_directory_lock(lock_fd)
            os.close(dfd)

    def create_backup(self, family: str = "daily", *, cancel: threading.Event | None = None,
                      limits: BackupLimits | None = None) -> dict[str, Any]:
        """One daily or manual backup with retention; never raises for an expected outcome.

        Returns `status` in published | indeterminate | published_unregistered |
        published_late_registration | skipped_* | aborted_* | failed_* | interrupt_unresponsive |
        refused_unsafe, plus the measurements of the attempt."""
        names = {"daily": "shield-{ts}.db", "manual": "shield-manual-{ts}.db"}
        if family not in names:
            raise ValueError(f"unsupported backup family {family!r}")
        cancel = cancel or self._backup_cancel
        limits = limits or BackupLimits.from_env()
        destination = self.state_root / "backups" / names[family].format(ts=int(time.time()))
        pending = self.get_baseline(PREMIGRATION_PENDING_KEY) or ""
        manifest_expected = self.get_baseline(MANIFEST_ESTABLISHED_KEY) == "1"
        outcome: dict[str, Any] = {"family": family, "path": str(destination)}
        try:
            self.backup_database(destination, cancel=cancel, limits=limits, prune=True,
                                 allow_premigration_prune=True, protected=frozenset({pending} - {""}),
                                 manifest_expected=manifest_expected)
            outcome["status"] = "published"
        except PublicationIndeterminateError as exc:
            outcome.update(status="indeterminate", detail=str(exc))
        except PublicationUnregisteredError as exc:
            outcome.update(status=exc.status, detail=exc.detail)
        except BackupError as exc:
            outcome.update(status=exc.outcome, detail=exc.detail, **exc.info)
        except PermissionError as exc:
            outcome.update(status="refused_unsafe", detail=str(exc))
        outcome["report"] = self.last_backup_report
        if cancel.is_set():
            return outcome                        # shutting down: no further database writes
        self._note_manifest_state(self.last_backup_report)
        now = time.time()
        # Task 082-C-R3 invariant: ONLY a completed successful attempt (`published`: verified,
        # durable and registered inside its deadline) advances the successful-backup time
        # (`database_last_backup`, which the daily schedule is computed from), clears the
        # unsuccessful-attempt streak and runs the post-publication count prune. A file that
        # exists after an incomplete attempt is recorded separately and the attempt counts as
        # unsuccessful, so the approved retry interval (not the 24 h cadence) applies.
        if outcome["status"] == "published":
            self.set_baseline("database_last_backup", str(now))
            self.set_baseline("database_last_verified_copy", str(now))
            outcome["retention"] = self.prune_backups(
                limits.keep, premigration_keep=limits.premigration_keep, budget_bytes=limits.budget_bytes)
            self.set_baseline("backup_consecutive_failures", "0")
        elif outcome["status"] in INCOMPLETE_PUBLICATION_STATUSES:
            self.set_baseline("database_last_backup_copy", str(now))      # physical-copy telemetry only
            failures = int(self.get_baseline("backup_consecutive_failures") or 0) + 1
            self.set_baseline("backup_consecutive_failures", str(failures))
            outcome["consecutive_failures"] = failures
        elif outcome["status"].startswith(("aborted_", "failed_", "interrupt_", "refused_")):
            failures = int(self.get_baseline("backup_consecutive_failures") or 0) + 1
            self.set_baseline("backup_consecutive_failures", str(failures))
            outcome["consecutive_failures"] = failures
            if outcome["status"] == "failed_integrity":
                self.set_baseline("database_last_copy_integrity_failed", str(now))
        return outcome

    def _admission_manifest(self, dfd: int, manifest_expected: bool) -> dict[str, Any]:
        """Task 082-C-R3: the verification record as admission sees it (caller holds the
        directory lock). Unreadable, malformed, truncated, untrusted, a symlink or another
        object - or MISSING although one existed before - is `unreadable`: no backup is
        admitted, nothing is pruned, and the record is never replaced or repaired.
        Task 082-C-R4: so is a missing record with no baseline when recognized backup state
        exists (`provenance: undetermined`); only fresh storage is initialised."""
        manifest = backup_mod.read_manifest(dfd)
        if manifest.get("absent") and manifest_expected:
            return {"entries": {}, "unreadable": True, "provenance": "lost",
                    "reason": "missing, although a verification record existed in this directory before"}
        if manifest.get("absent"):
            # Task 082-C-R4: no record and no baseline. Only an EMPTY (fresh) directory may
            # be initialised; recognized backup state means provenance is UNDETERMINED - the
            # files may have been managed (pending, unresolved, the only good copy): nothing
            # is deleted, published or recorded until an operator establishes provenance.
            state, why = backup_mod.storage_provenance(dfd)
            if state != "fresh":
                return {"entries": {}, "unreadable": True, "provenance": "undetermined",
                        "unresolved_reason": "provenance_undetermined", "reason": why}
            manifest["provenance"] = "fresh"
            return manifest
        manifest.setdefault("provenance", "damaged" if manifest.get("unreadable") else "managed")
        return manifest

    def _note_manifest_state(self, report: dict[str, Any]) -> None:
        """Remember (outside the backup path, which never touches the shared lock) that a
        verification record exists, so that its later disappearance is detected."""
        if report.get("manifest_state") == "readable" or report.get("manifest_written"):
            if self.get_baseline(MANIFEST_ESTABLISHED_KEY) != "1":
                self.set_baseline(MANIFEST_ESTABLISHED_KEY, "1")

    def cancel_backups(self) -> None:
        """Shutdown: a running copy is interrupted (bounded by the grace period); no new one starts."""
        self._backup_cancel.set()

    def quarantine_status(self) -> dict[str, Any]:
        return backup_mod.quarantine_inventory(self.state_root, self.state_root / "backups")

    def integrity_health(self, now: float | None = None) -> tuple[str, str, float]:
        """`database_integrity` from verified COPIES (Task 082-C): (state, detail, value)."""
        now = time.time() if now is None else now
        verified = float(self.get_baseline("database_last_verified_copy") or 0)
        failed = float(self.get_baseline("database_last_copy_integrity_failed") or 0)
        if failed and failed >= verified:
            return "failed", f"backup copy failed integrity_check at {failed:.0f}", 0.0
        if verified and now - verified <= VERIFIED_COPY_MAX_AGE_S:
            return "healthy", f"verified_on_copy {verified:.0f}", 1.0
        if verified:
            return "unknown", f"no verified copy for {(now - verified) / 3600:.1f} h (limit 48 h)", -1.0
        return "unknown", "no verified backup copy yet", -1.0

    def database_stats(self) -> dict:
        page_count = int(self.conn.execute("PRAGMA page_count").fetchone()[0])
        page_size = int(self.conn.execute("PRAGMA page_size").fetchone()[0])
        reclamation = self.storage_reclamation_status()
        return {
            "schema_version": int(self.conn.execute("PRAGMA user_version").fetchone()[0]),
            "database_bytes": page_count * page_size,
            "wal_bytes": Path(str(self.path) + "-wal").stat().st_size if Path(str(self.path) + "-wal").exists() else 0,
            # Task 082-B (additive): logical vs physical, never one reported as the other.
            "live_data_bytes": reclamation["live_data_bytes"],
            "freelist_bytes": reclamation["freelist_bytes"],
            "file_bytes": reclamation["file_bytes"],
            "auto_vacuum_mode": reclamation["auto_vacuum_mode"],
        }

    def _fix_group_permissions(self) -> None:
        """S-19: group `shield` may READ the evidence database and nothing more.

        Earlier releases made the directory, the database, `-wal` and `-shm`
        group-writable because "a WAL reader must write -shm". It does not have
        to: SQLite maps an existing `-shm` read-only for a `mode=ro` connection
        (`Store(read_only=True)`), while the agent keeps the database open. A
        group-writable database let any process of the desktop user rewrite
        alerts, the audit log and the forensic ledger without the agent.

        Only the owner (the agent) succeeds; other processes are ignored."""
        try:
            os.chmod(self.path.parent, STATE_DIRECTORY_MODE)
        except OSError:
            pass
        backups = self.path.parent / "backups"
        if backups.is_dir():
            self._share_directory_with_group(backups)
        # Quarantined and salvaged databases are evidence too: earlier releases left
        # them group-writable, and nothing else would ever tighten them.
        try:
            names = [n for n in os.listdir(self.path.parent) if n.startswith(f"{self.path.name}.") and (
                ".corrupt." in n or ".salvaged" in n or ".failed-integrity" in n)]
        except OSError:
            names = []
        for name in [self.path.name + suffix for suffix in ("", "-wal", "-shm")] + names:
            try:
                fd = os.open(self.path.parent / name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError:
                continue
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    os.chmod(f"/proc/self/fd/{fd}", DATABASE_MODE)
            except OSError:
                pass
            finally:
                os.close(fd)

    def _insert_event_row(self, ev: Event) -> None:
        import json

        # origin/trust do collector gắn vào Event.data — collector là nơi DUY
        # NHẤT biết dòng này đến từ đâu; detector phía sau không được sửa. Từ
        # schema v2 chúng cũng là trường của Event; data vẫn được ưu tiên để
        # collector cũ không đổi hành vi.
        origin = str(ev.data.get("origin") or ev.origin or "local")
        trust = "unauthenticated" if ev.data.get("trust") == "unauthenticated" else "authenticated"
        # INSERT OR IGNORE + unique index một phần trên event_id = chống ingest
        # trùng (mục 1.1). Quan trọng với probe: mất kết nối rồi phát lại spool
        # sẽ gửi lại những dòng đã gửi, và không có bước này thì mỗi lần mạng
        # chập là một lần timeline điều tra nhân đôi.
        self.conn.execute(
            "INSERT OR IGNORE INTO events (ts, source, kind, data, origin, trust, "
            "event_id, ts_ingested, content_hash, signature_status, collector_version, raw) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (ev.ts, ev.source, ev.kind, json.dumps(ev.data), origin, trust,
             ev.event_id, ev.ts_ingested, ev.content_hash_, ev.signature_status,
             ev.collector_version, ev.raw),
        )

    def insert_event(self, ev: Event) -> None:
        self._insert_event_row(ev)
        self.conn.commit()
        self.touch_collector_event(ev.source, ev.ts)

    def ingest_event(self, ev: Event) -> tuple[int, int]:
        """Ghi event VÀ dựng graph của nó trong MỘT commit.

        Đo trên bản sao DB thật với 6.000 event thật (30/09/2026): sau khi bỏ
        fsync từng commit, commit vẫn chiếm ~5,4/8,5 giây vì mỗi event tốn
        ~2,4 commit (event, graph, hành vi). Gộp event + graph làm một.

        Dựng graph lỗi thì graph quay lui nhưng event VẪN được lưu: giao dịch
        chung bị huỷ, rồi event được ghi lại một mình. Lỗi graph được ném lại
        SAU commit để chỗ gọi ghi nhận.

        KHÔNG dùng SAVEPOINT ở đây. SQLite đổ nhật ký của SAVEPOINT ra một file
        `/var/tmp/etilqs_*` cho gần như mỗi event; eBPF thấy file đó, ghi thành
        một event `file_write` mới, và vòng lặp tự nuôi nó. Đo ngày 26/12/2026
        trên máy thật: 51.448 trong 60.000 event gần nhất là của chính Shield.
        """
        from shield.evidence.resolver import resolve

        graph_error: Exception | None = None
        written = (0, 0)
        try:
            with self.conn:
                # Another thread may be between its UPDATE and its commit: keep that
                # write even if this transaction is rolled back below.
                if self.conn.in_transaction:
                    self.conn.commit()
                self._insert_event_row(ev)
                entities, edges = resolve(ev)
                if entities or edges:
                    try:
                        written = EvidenceGraph(self.conn).ingest(entities, edges)
                    except (sqlite3.DatabaseError, ValueError) as exc:
                        graph_error = exc
                        raise
        except (sqlite3.DatabaseError, ValueError):
            if graph_error is None:
                raise
            with self.conn:
                self._insert_event_row(ev)
        self.touch_collector_event(ev.source, ev.ts)
        if graph_error is not None:
            raise GraphIngestError(str(graph_error)) from graph_error
        return written

    def ingest_events(self, events: list[Event]) -> None:
        """Many events and their graph in ONE commit: all of them, or none (raises).

        Every commit writes each touched B-tree page to the WAL again. Measured on the
        workstation (27/12/2026): 94 KB written per event of about 1 KB, ~96 GB a day.
        On any error the caller stores the events one by one with `ingest_event`,
        which knows which event failed and keeps an event whose graph is refused."""
        from shield.evidence.resolver import resolve

        with self.conn:
            if self.conn.in_transaction:         # see ingest_event
                self.conn.commit()
            graph = EvidenceGraph(self.conn)
            for ev in events:
                self._insert_event_row(ev)
                entities, edges = resolve(ev)
                if entities or edges:
                    graph.ingest(entities, edges)
        # Committed: a failure from here on must not look like "nothing was stored".
        try:
            for source, ts in {ev.source: ev.ts for ev in events}.items():
                self.touch_collector_event(source, ts)
        except sqlite3.DatabaseError as exc:
            logger.warning(event("collector_touch_failed", reason=sqlite_errors.describe(exc)[:200]))

    # --- cấu hình xuất log (do người dùng chọn trong Cài đặt) ---

    LOG_EXPORT_KEY = "log_export_config"

    def get_log_export_config(self) -> dict:
        """Cấu hình đã lưu, hoặc mặc định TẮT.

        Mọi đường hỏng đều trả về "tắt". Cấu hình hỏng mà vẫn cố dùng một nửa
        nghĩa là Shield ghi dữ liệu ra một chỗ không ai chủ ý chọn.
        """
        raw = self.get_baseline(self.LOG_EXPORT_KEY)
        if not raw:
            return {}
        try:
            value = json.loads(raw)
        except (TypeError, ValueError):
            logger.warning("Cấu hình xuất log hỏng — coi như tắt")
            return {}
        return value if isinstance(value, dict) else {}

    def set_log_export_config(self, config: dict) -> None:
        self.set_baseline(self.LOG_EXPORT_KEY, json.dumps(config, sort_keys=True))

    def graph_ingest_event(self, ev: Event) -> tuple[int, int]:
        """Ghi bằng chứng rồi dựng node/edge từ một event (mục 1.3).

        Bằng chứng được ghi TRƯỚC cạnh, luôn luôn. `upsert_edge` từ chối mọi
        evidence_ref chưa tồn tại, nên đảo thứ tự sẽ làm mọi cạnh bị từ chối —
        và đó là hành vi đúng: gate Phase 1 cấm orphan evidence reference, nên
        thà không có cạnh còn hơn có một cạnh không truy ngược được.
        """
        from shield.evidence.resolver import resolve

        entities, edges = resolve(ev)
        if not entities and not edges:
            return 0, 0
        # KHÔNG ghi evidence_objects cho event: bảng `events` đã là nguồn sự
        # thật, và `EvidenceGraph._resolves` tra thẳng vào đó. Nhờ vậy khi hạn
        # lưu trữ cắt event, cạnh dựa vào nó thành mồ côi ngay và bị `prune()`
        # gỡ — thay vì sống sót sau khi bằng chứng đã biến mất.
        graph = EvidenceGraph(self.conn)
        with self.conn:
            written = graph.ingest(entities, edges)
        return written

    @property
    def graph(self) -> EvidenceGraph:
        return EvidenceGraph(self.conn)

    def record_probe_health(
        self, probe_id: str, *, display_name: str = "", remote_addr: str = "",
        lines: int = 0, dropped: int = 0, last_event_ts: float = 0.0, error: str = "",
    ) -> None:
        """Sức khoẻ từng probe. Đếm cộng dồn để UI thấy được probe nào im lặng."""
        now_ts = time.time()
        self.conn.execute(
            "INSERT INTO probe_health(probe_id,display_name,remote_addr,last_seen,"
            "last_event_ts,lines_total,lines_dropped,last_error) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(probe_id) DO UPDATE SET "
            "display_name=CASE WHEN excluded.display_name<>'' THEN excluded.display_name ELSE display_name END,"
            "remote_addr=CASE WHEN excluded.remote_addr<>'' THEN excluded.remote_addr ELSE remote_addr END,"
            "last_seen=excluded.last_seen,"
            "last_event_ts=MAX(last_event_ts,excluded.last_event_ts),"
            "lines_total=lines_total+excluded.lines_total,"
            "lines_dropped=lines_dropped+excluded.lines_dropped,"
            "last_error=excluded.last_error",
            (probe_id, display_name, remote_addr, now_ts, last_event_ts, lines, dropped, error),
        )
        self.conn.commit()

    def list_probe_health(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT probe_id,display_name,remote_addr,last_seen,last_event_ts,"
            "lines_total,lines_dropped,last_error FROM probe_health "
            "ORDER BY last_seen DESC LIMIT ?", (int(limit),),
        ).fetchall()
        return [
            {"probe_id": r[0], "display_name": r[1], "remote_addr": r[2], "last_seen": r[3],
             "last_event_ts": r[4], "lines_total": r[5], "lines_dropped": r[6],
             "last_error": r[7], "lag_s": max(0.0, time.time() - r[3]) if r[3] else None}
            for r in rows
        ]

    def recent_events(self, source: str | None = None, limit: int = 100) -> list[dict]:
        """Đọc lại event thô — dùng cho tab Log máy hiện lịch sử lúc mở UI."""
        import json

        if source:
            rows = self.conn.execute(
                "SELECT ts, source, kind, data FROM events WHERE source=? ORDER BY ts DESC LIMIT ?",
                (source, limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT ts, source, kind, data FROM events ORDER BY ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            {"ts": ts, "source": src, "kind": kind, "data": json.loads(data)}
            for ts, src, kind, data in rows
        ]

    def insert_alert(self, alert: Alert, dedupe_window_s: float = 300.0) -> Alert:
        """Chống spam: subject+rule_id trùng trong dedupe_window_s chỉ tăng count."""
        import json

        source = str(alert.evidence.get("source") or alert.evidence.get("collector") or "unknown")
        row = self.conn.execute(
            "SELECT id, count, sources FROM alerts WHERE subject=? AND rule_id=? AND ts > ? "
            "ORDER BY ts DESC LIMIT 1",
            (alert.subject, alert.rule_id, alert.ts - dedupe_window_s),
        ).fetchone()
        if row:
            alert_id, count, sources_raw = row
            try:
                sources = set(json.loads(sources_raw))
            except (TypeError, ValueError):
                sources = set()
            sources.add(source)
            self.conn.execute(
                # Ghi CẢ HAI cột cùng một giá trị: cột cũ là gương để bản
                # trước đọc được, không phải một con số độc lập có thể lệch.
                "UPDATE alerts SET count=?,ts=?,last_seen=?,sources=?,evidence=?,"
                "risk_score=MAX(risk_score,?),confidence=MAX(confidence,?),"
                "evidence_strength=MAX(evidence_strength,?),"
                # Confidence lấy lần đánh giá MỚI NHẤT, không MAX: nó phản ánh
                # những gì DB biết lúc này, và một lượt sau có thể biết nhiều hơn.
                "evidence_confidence=?,evidence_assessment=? WHERE id=?",
                (count + 1, alert.ts, alert.ts, json.dumps(sorted(sources)),
                 json.dumps(alert.evidence), alert.risk_score,
                 alert.evidence_strength, alert.evidence_strength,
                 alert.evidence_confidence, json.dumps(alert.evidence_assessment), alert_id),
            )
            self.conn.commit()
            # Mang theo khoá chính của dòng đã có. Không có bước này thì bên
            # gọi không có cách nào trỏ tới alert vừa gộp ngoài phỏng đoán.
            return dataclasses.replace(alert, alert_id=int(alert_id))

        self.conn.execute(
            "INSERT INTO alerts (ts, rule_id, severity, title, detail, subject, evidence, playbook, "
            "risk_score,confidence,evidence_strength,policy_action,first_seen,last_seen,sources,"
            "evidence_confidence,evidence_assessment) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                alert.ts,
                alert.rule_id,
                alert.severity,
                alert.title,
                alert.detail,
                alert.subject,
                json.dumps(alert.evidence),
                json.dumps(alert.playbook),
                alert.risk_score,
                alert.evidence_strength,
                alert.evidence_strength,
                alert.policy_action,
                alert.ts,
                alert.ts,
                json.dumps([source]),
                alert.evidence_confidence,
                json.dumps(alert.evidence_assessment),
            ),
        )
        # `last_insert_rowid()` thay cho `cursor.lastrowid`: kết nối ở đây đi qua
        # một lớp bọc không có thuộc tính đó, và nó chạy trên cùng kết nối nên
        # vẫn là dòng vừa chèn.
        row_id = int(self.conn.execute("SELECT last_insert_rowid()").fetchone()[0])
        self.conn.commit()
        return dataclasses.replace(alert, alert_id=row_id)

    def recent_alerts(self, limit: int = 50) -> list[dict]:
        import json

        rows = self.conn.execute(
            "SELECT ts, rule_id, severity, title, detail, subject, evidence, playbook, count, "
            "risk_score,confidence,policy_action,first_seen,last_seen,sources,"
            "evidence_confidence,evidence_assessment "
            "FROM alerts ORDER BY ts DESC LIMIT ?",
            (limit,),
        ).fetchall()
        out = []
        for (ts, rule_id, severity, title, detail, subject, evidence, playbook, count, risk_score,
             confidence, policy_action, first_seen, last_seen, sources, evidence_confidence,
             evidence_assessment) in rows:
            out.append(
                {
                    "ts": ts,
                    "rule_id": rule_id,
                    "severity": severity,
                    "title": title,
                    "detail": detail,
                    "subject": subject,
                    "evidence": json.loads(evidence),
                    "playbook": json.loads(playbook),
                    "count": count,
                    "risk_score": risk_score,
                    "confidence": confidence,
                    "policy_action": policy_action,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "source_count": len(json.loads(sources or "[]")),
                    "evidence_confidence": int(evidence_confidence),
                    "evidence_assessment": json.loads(evidence_assessment or "{}"),
                }
            )
        return out

    # --- Thiết bị (giai đoạn 1, xem KE-HOACH-SHIELD.md mục 2.2) ---

    def upsert_device(
        self, mac: str, ip: str | None, vendor_hint: str | None = None,
        observation: dict | None = None,
    ) -> tuple[bool, str | None]:
        """Ghi nhận một MAC vừa thấy. Trả về (is_new, vendor)."""
        from shield.agent.oui import lookup_vendor

        ts = time.time()
        mac = mac.lower()
        observation = dict(observation or {})
        hostname = str(observation.get("hostname") or "")[:255] or None
        row = self.conn.execute("SELECT vendor FROM devices WHERE mac=?", (mac,)).fetchone()
        vendor = lookup_vendor(mac) or vendor_hint

        if row is not None:
            self.conn.execute(
                "UPDATE devices SET ip=?,last_seen=?,vendor=COALESCE(vendor,?),"
                "hostname=COALESCE(?,hostname) WHERE mac=?",
                (ip, ts, vendor, hostname, mac),
            )
            self.conn.commit()
            self.observe_device_identity(mac, ip, row[0] or vendor, hostname, observation)
            return False, row[0] or vendor

        self.conn.execute(
            "INSERT INTO devices (mac, ip, vendor, hostname, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (mac, ip, vendor, hostname, ts, ts),
        )
        self.conn.commit()
        self.observe_device_identity(mac, ip, vendor, hostname, observation)
        return True, vendor

    def touch_device(self, mac: str, ip: str | None) -> None:
        """Cập nhật last_seen cho thiết bị đã biết (không sinh alert) — dùng cho MAC tin cậy."""
        ts = time.time()
        cur = self.conn.execute(
            "UPDATE devices SET ip=COALESCE(?, ip), last_seen=? WHERE mac=?", (ip, ts, mac)
        )
        if cur.rowcount == 0:
            self.conn.execute(
                "INSERT INTO devices (mac, ip, vendor, hostname, first_seen, last_seen) "
                "VALUES (?, ?, NULL, NULL, ?, ?)",
                (mac, ip, ts, ts),
            )
        self.conn.commit()
        self.observe_device_identity(mac, ip, None, None, {})

    def _new_device_id(self) -> str:
        while True:
            device_id = f"DEVICE-{secrets.token_hex(4).upper()}"
            if not self.conn.execute(
                "SELECT 1 FROM device_identities WHERE device_id=?", (device_id,)
            ).fetchone():
                return device_id

    def observe_device_identity(
        self, mac: str, ip: str | None, vendor: str | None,
        hostname: str | None, signals: dict,
        first_seen: float | None = None, last_seen: float | None = None,
    ) -> str:
        """Link one stable MAC observation; never auto-merges different MACs.

        `first_seen`/`last_seen` phải truyền vào khi dựng lại danh tính cho dữ
        liệu CŨ. Đóng dấu `time.time()` cho một thiết bị thấy lần cuối tám ngày
        trước sẽ biến nó thành "vừa thấy ngay bây giờ" — và với công cụ điều
        tra thì "thấy lần đầu / lần cuối" chính là dữ kiện người ta dựa vào.
        """
        mac = mac.lower()
        ts = time.time()
        observed_first = float(first_seen) if first_seen else ts
        observed_last = float(last_seen) if last_seen else ts
        row = self.conn.execute("SELECT device_id FROM device_links WHERE mac=?", (mac,)).fetchone()
        if row:
            device_id = row[0]
        else:
            device_id = self._new_device_id()
            display_name = (hostname or vendor or device_id)[:120]
            with self.conn:
                self.conn.execute(
                    "INSERT INTO device_identities(device_id,display_name,created_ts,updated_ts) VALUES(?,?,?,?)",
                    (device_id, display_name, ts, ts),
                )
                self.conn.execute(
                    "INSERT INTO device_links(mac,device_id,confidence,reason,user_confirmed) VALUES(?,?,?,?,0)",
                    (mac, device_id, 1.0, "stable MAC observation"),
                )
        with self.conn:
            self.conn.execute(
                "INSERT INTO device_observations(device_id,mac,ip,hostname,vendor,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(device_id,mac,ip,hostname) DO UPDATE SET "
                # max(): last_seen không bao giờ được lùi lại. Một lượt dựng
                # lại danh tính chạy sau đó không được xoá mất lần thấy mới hơn.
                "last_seen=max(last_seen,excluded.last_seen),"
                "first_seen=min(first_seen,excluded.first_seen),"
                "observation_count=observation_count+1,"
                "vendor=CASE WHEN excluded.vendor<>'' THEN excluded.vendor ELSE vendor END",
                (device_id, mac, ip or "", hostname or "", vendor or "",
                 observed_first, observed_last),
            )
            self.conn.execute("UPDATE device_identities SET updated_ts=? WHERE device_id=?", (ts, device_id))
        merged_signals = self._device_profile_signals(device_id)
        merged_signals.update({key: value for key, value in signals.items() if value not in (None, "", [])})
        try:
            merged_signals["randomized_mac"] = bool(int(mac.split(":")[0], 16) & 2)
        except (ValueError, IndexError):
            merged_signals["randomized_mac"] = False
        merged_signals.update({"vendor": vendor or merged_signals.get("vendor", ""),
                               "hostname": hostname or merged_signals.get("hostname", "")})
        self._save_inferred_profile(device_id, merged_signals)
        return device_id

    def _device_profile_signals(self, device_id: str) -> dict:
        row = self.conn.execute("SELECT signals FROM device_profiles WHERE device_id=?", (device_id,)).fetchone()
        if not row:
            return {}
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            return {}

    def _save_inferred_profile(self, device_id: str, signals: dict) -> dict:
        from shield.security.device_intelligence import infer_device_profile

        profile = infer_device_profile(signals).to_dict()
        self.conn.execute(
            "INSERT INTO device_profiles(device_id,device_type,label,confidence,evidence,signals,updated_ts) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET "
            "device_type=excluded.device_type,label=excluded.label,confidence=excluded.confidence,"
            "evidence=excluded.evidence,signals=excluded.signals,updated_ts=excluded.updated_ts",
            (device_id, profile["device_type"], profile["label"], profile["confidence"],
             json.dumps(profile["evidence"], ensure_ascii=False),
             json.dumps(signals, ensure_ascii=False, sort_keys=True), time.time()),
        )
        self.conn.commit()
        return profile

    def update_device_service_signals(self, ip: str, ports: list[dict]) -> None:
        row = self.conn.execute(
            "SELECT l.device_id FROM devices d JOIN device_links l ON l.mac=d.mac WHERE d.ip=? "
            "ORDER BY d.last_seen DESC LIMIT 1", (ip,)
        ).fetchone()
        if not row:
            return
        device_id = row[0]
        signals = self._device_profile_signals(device_id)
        signals["open_ports"] = sorted({int(item["port"]) for item in ports if "port" in item})
        signals["services"] = sorted({str(item.get("service", "")) for item in ports if item.get("service")})
        self._save_inferred_profile(device_id, signals)

    def reset_scan_session(self, older_than_days: float | None = None) -> dict:
        """Quên các thiết bị đã phát hiện và quét lại từ đầu.

        Vì sao cần: danh sách thiết bị chỉ tích thêm, không bao giờ tự bớt. Máy
        này đang có 101 thiết bị trong khi 9 cái online — phần còn lại là mạng
        cũ, khách vãng lai, và MAC ngẫu nhiên của điện thoại người qua đường.
        Một danh sách như vậy làm chính nó vô dụng: không ai soi 101 dòng để
        tìm cái lạ.

        Hai ranh giới cứng:

        1. **Không đụng vào `events`, `alerts`, `forensic_ledger`.** Đó là bằng
           chứng. Quên một thiết bị nghĩa là quên phần MÔ TẢ nó, không phải xoá
           lịch sử những gì nó đã làm.
        2. **Ghi lại đã quên những gì**, vào audit log. Một thao tác xoá không
           để lại dấu vết là thứ kẻ tấn công sẽ dùng.

        `older_than_days=None` nghĩa là quên tất cả.
        """
        cutoff = time.time() - float(older_than_days) * 86400 if older_than_days else None
        if cutoff is None:
            macs = [row[0] for row in self.conn.execute("SELECT mac FROM devices")]
        else:
            macs = [row[0] for row in self.conn.execute(
                "SELECT mac FROM devices WHERE last_seen < ?", (cutoff,))]
        if not macs:
            return {"devices_removed": 0, "identities_removed": 0, "macs": []}

        placeholders = ",".join("?" for _ in macs)
        with self.conn:
            device_ids = [row[0] for row in self.conn.execute(
                f"SELECT DISTINCT device_id FROM device_links WHERE mac IN ({placeholders})",
                tuple(macs))]
            self.conn.execute(f"DELETE FROM devices WHERE mac IN ({placeholders})", tuple(macs))
            self.conn.execute(f"DELETE FROM device_links WHERE mac IN ({placeholders})", tuple(macs))
            self.conn.execute(
                f"DELETE FROM device_observations WHERE mac IN ({placeholders})", tuple(macs))
            removed_identities = 0
            for device_id in device_ids:
                # Chỉ xoá danh tính khi nó KHÔNG còn MAC nào — một danh tính
                # gộp nhiều MAC mà mới quên một cái thì phải giữ lại.
                remaining = self.conn.execute(
                    "SELECT count(*) FROM device_links WHERE device_id=?", (device_id,)
                ).fetchone()[0]
                if remaining == 0:
                    # Bảng con TRƯỚC: device_profiles tham chiếu device_identities.
                    self.conn.execute("DELETE FROM device_profiles WHERE device_id=?", (device_id,))
                    self.conn.execute("DELETE FROM device_identities WHERE device_id=?", (device_id,))
                    removed_identities += 1
        self.add_audit_log(
            "reset_scan_session",
            {"older_than_days": older_than_days, "devices_removed": len(macs),
             "identities_removed": removed_identities, "macs": macs[:200]},
            f"quên {len(macs)} thiết bị, quét lại từ đầu",
        )
        return {"devices_removed": len(macs), "identities_removed": removed_identities,
                "macs": macs}

    def device_dossier(self, device_id: str, online_window_s: float = 300.0) -> dict:
        """Mọi thứ đã biết về một thiết bị, gom vào một chỗ.

        Bảng thiết bị trả lời "máy này là gì"; hồ sơ này trả lời những câu hỏi
        người điều tra hỏi tiếp: nó đã dùng những IP nào, đổi MAC bao giờ, mở
        cổng gì, và đã dính vào cảnh báo nào. Trước đây phải tự ghép từ ba tab
        khác nhau mới ra được.
        """
        at = time.time()
        observations = [
            {"mac": row[0], "ip": row[1], "hostname": row[2], "vendor": row[3],
             "first_seen": row[4], "last_seen": row[5], "count": row[6]}
            for row in self.conn.execute(
                "SELECT mac,ip,hostname,vendor,first_seen,last_seen,observation_count "
                "FROM device_observations WHERE device_id=? ORDER BY last_seen DESC",
                (device_id,),
            )
        ]
        last_seen = max((item["last_seen"] for item in observations), default=0.0)
        subjects = {item["mac"] for item in observations}
        subjects |= {item["ip"] for item in observations if item["ip"]}

        alerts = []
        if subjects:
            placeholders = ",".join("?" for _ in subjects)
            alerts = [
                {"ts": row[0], "rule_id": row[1], "severity": row[2], "title": row[3],
                 "subject": row[4], "risk_score": row[5]}
                for row in self.conn.execute(
                    f"SELECT ts,rule_id,severity,title,subject,risk_score FROM alerts "
                    f"WHERE subject IN ({placeholders}) ORDER BY ts DESC LIMIT 20",
                    tuple(subjects),
                )
            ]

        signals = self._device_profile_signals(device_id)
        ports = signals.get("open_ports") or signals.get("ports") or []
        return {
            "device_id": device_id,
            "online": bool(last_seen and at - last_seen <= online_window_s),
            "last_seen": last_seen,
            "seen_ago_s": (at - last_seen) if last_seen else 0.0,
            "observations": observations,
            "ip_addresses": sorted({item["ip"] for item in observations if item["ip"]}),
            "macs": sorted(subjects & {item["mac"] for item in observations}),
            "observation_count": sum(int(item["count"] or 0) for item in observations),
            "open_ports": ports if isinstance(ports, list) else [],
            "alerts": alerts,
            "alert_count": len(alerts),
            "worst_severity": next(
                (level for level in ("critical", "warning", "info")
                 if any(item["severity"] == level for item in alerts)),
                "",
            ),
        }

    def list_device_identities(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT i.device_id,i.display_name,i.owner_label,i.location,i.purpose,i.criticality,"
            "i.created_ts,i.updated_ts,p.device_type,p.label,p.confidence,p.evidence,p.signals "
            "FROM device_identities i LEFT JOIN device_profiles p ON p.device_id=i.device_id "
            "ORDER BY i.updated_ts DESC LIMIT ?", (limit,)
        ).fetchall()
        output = []
        for row in rows:
            observations = self.conn.execute(
                "SELECT mac,ip,hostname,vendor,first_seen,last_seen,observation_count "
                "FROM device_observations WHERE device_id=? ORDER BY last_seen DESC", (row[0],)
            ).fetchall()
            macs = [item[0] for item in observations]
            current = observations[0] if observations else ("", "", "", "", 0, 0, 0)
            subjects = {item[0] for item in observations} | {item[1] for item in observations if item[1]}
            risk_score = 0
            if subjects:
                placeholders = ",".join("?" for _ in subjects)
                risk_row = self.conn.execute(
                    f"SELECT COALESCE(MAX(risk_score),0) FROM alerts WHERE subject IN ({placeholders})",
                    tuple(subjects),
                ).fetchone()
                risk_score = int(risk_row[0] or 0)
            risk_score = max(0, min(100, risk_score + {
                "Critical": 15, "Important": 8, "Normal": 0, "Low priority": -5,
            }.get(row[5], 0)))
            output.append({
                "device_id": row[0], "display_name": row[1], "owner_label": row[2],
                "location": row[3], "purpose": row[4], "criticality": row[5],
                "first_seen": min((item[4] for item in observations), default=row[6]),
                "last_seen": max((item[5] for item in observations), default=row[7]),
                "device_type": row[8] or "Unknown", "profile_label": row[9] or "Unknown device",
                "confidence": row[10] or 0.2, "profile_evidence": json.loads(row[11] or "[]"),
                "profile_signals": json.loads(row[12] or "{}"), "macs": macs,
                "current_mac": current[0], "current_ip": current[1], "hostname": current[2],
                "vendor": current[3], "trusted": any(self.is_trusted(mac) for mac in macs),
                "risk_score": risk_score,
            })
        return output

    def update_device_metadata(
        self, device_id: str, *, display_name: str, owner_label: str = "",
        location: str = "", purpose: str = "", criticality: str = "Normal",
    ) -> None:
        if criticality not in {"Critical", "Important", "Normal", "Low priority"}:
            raise ValueError("invalid asset criticality")
        fields = [display_name.strip(), owner_label.strip(), location.strip(), purpose.strip()]
        if not fields[0] or any(len(value) > 200 for value in fields):
            raise ValueError("invalid device metadata")
        changed = self.conn.execute(
            "UPDATE device_identities SET display_name=?,owner_label=?,location=?,purpose=?,"
            "criticality=?,updated_ts=? WHERE device_id=?",
            (*fields, criticality, time.time(), device_id),
        ).rowcount
        if not changed:
            raise ValueError("device identity not found")
        self.conn.commit()

    def merge_device_identities(self, primary_id: str, secondary_id: str) -> None:
        if primary_id == secondary_id:
            raise ValueError("cannot merge a device with itself")
        primary_signals = self._device_profile_signals(primary_id)
        secondary_signals = self._device_profile_signals(secondary_id)
        with self.conn:
            if not self.conn.execute("SELECT 1 FROM device_identities WHERE device_id=?", (primary_id,)).fetchone():
                raise ValueError("primary device not found")
            if not self.conn.execute("SELECT 1 FROM device_identities WHERE device_id=?", (secondary_id,)).fetchone():
                raise ValueError("secondary device not found")
            for mac, ip, hostname, vendor, first_seen, last_seen, count in self.conn.execute(
                "SELECT mac,ip,hostname,vendor,first_seen,last_seen,observation_count "
                "FROM device_observations WHERE device_id=?", (secondary_id,)
            ).fetchall():
                self.conn.execute(
                    "INSERT INTO device_observations(device_id,mac,ip,hostname,vendor,first_seen,last_seen,observation_count) "
                    "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(device_id,mac,ip,hostname) DO UPDATE SET "
                    "first_seen=MIN(first_seen,excluded.first_seen),last_seen=MAX(last_seen,excluded.last_seen),"
                    "observation_count=observation_count+excluded.observation_count",
                    (primary_id, mac, ip, hostname, vendor, first_seen, last_seen, count),
                )
            self.conn.execute("UPDATE device_links SET device_id=?,user_confirmed=1,reason='user merge' WHERE device_id=?", (primary_id, secondary_id))
            self.conn.execute("DELETE FROM device_observations WHERE device_id=?", (secondary_id,))
            self.conn.execute("DELETE FROM device_profiles WHERE device_id=?", (secondary_id,))
            self.conn.execute("DELETE FROM device_identities WHERE device_id=?", (secondary_id,))
            self._append_forensic_record(time.time(), "device_merge", {"primary": primary_id, "secondary": secondary_id})
        merged_signals = {**primary_signals, **secondary_signals}
        for key in ("open_ports", "services", "protocols"):
            merged_signals[key] = sorted(set(primary_signals.get(key, [])) | set(secondary_signals.get(key, [])))
        self._save_inferred_profile(primary_id, merged_signals)

    def split_device_identity(self, device_id: str, mac: str) -> str:
        mac = mac.lower()
        row = self.conn.execute(
            "SELECT 1 FROM device_links WHERE device_id=? AND mac=?", (device_id, mac)
        ).fetchone()
        count = self.conn.execute("SELECT COUNT(*) FROM device_links WHERE device_id=?", (device_id,)).fetchone()[0]
        if not row or count < 2:
            raise ValueError("split requires a linked MAC and at least two MACs")
        new_id = self._new_device_id()
        ts = time.time()
        with self.conn:
            self.conn.execute(
                "INSERT INTO device_identities(device_id,display_name,created_ts,updated_ts) VALUES(?,?,?,?)",
                (new_id, new_id, ts, ts),
            )
            self.conn.execute(
                "UPDATE device_links SET device_id=?,user_confirmed=1,reason='user split' WHERE mac=?",
                (new_id, mac),
            )
            self.conn.execute(
                "UPDATE device_observations SET device_id=? WHERE device_id=? AND mac=?",
                (new_id, device_id, mac),
            )
            self._append_forensic_record(ts, "device_split", {"source": device_id, "new": new_id, "mac": mac})
        self._save_inferred_profile(new_id, self._device_profile_signals(device_id))
        return new_id

    def is_trusted(self, mac: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM trusted WHERE mac=?", (mac,)).fetchone()
        return row is not None

    # Cửa sổ nhìn lại cho fact lịch sử, và trần số dòng mỗi truy vấn: fact là
    # "đã thấy hay chưa", không cần quét cả bảng để trả lời.
    EVIDENCE_LOOKBACK_S = 3600.0
    EVIDENCE_NEARBY_S = 600.0
    EVIDENCE_ROW_LIMIT = 2000

    def evidence_facts(self, alert: Alert) -> set[str]:
        """Fact lịch sử cho mô hình Evidence Confidence (security/evidence_model).

        Chỉ đọc, có cửa sổ thời gian và trần dòng, đi qua index (source, ts) /
        (subject, rule_id). Một fact CHƯA THẤY không có nghĩa là "không xảy
        ra" — nó hiện trong danh sách còn thiếu, đúng như vậy.
        """
        from shield.agent.detectors.mitm import BASELINE_GW_IP

        facts: set[str] = set()
        ev = alert.evidence or {}
        since = alert.ts - self.EVIDENCE_LOOKBACK_S
        source_ip = str(ev.get("src_ip") or "")

        def journal_rows(kind: str) -> list[dict]:
            rows = self.conn.execute(
                "SELECT data FROM events WHERE source='journal' AND ts>=? AND kind=? "
                "ORDER BY ts DESC LIMIT ?", (since, kind, self.EVIDENCE_ROW_LIMIT)).fetchall()
            out = []
            for (raw,) in rows:
                try:
                    data = json.loads(raw)
                except (TypeError, ValueError):
                    continue
                if isinstance(data, dict):
                    out.append(data)
            return out

        if alert.rule_id == "LOCAL_SSH_BRUTEFORCE" and source_ip:
            logins = [d for d in journal_rows("ssh_login") if d.get("src_ip") == source_ip]
            if logins:
                facts.add("login_succeeded_from_source")
            if any(d.get("user") == "root" for d in logins):
                facts.add("privileged_session_from_source")
        elif alert.rule_id == "SCAN_PORTSCAN" and source_ip:
            if any(d.get("src_ip") == source_ip for d in journal_rows("ssh_failed_password")):
                facts.add("followed_by_auth_attempts")
        elif alert.rule_id in ("MITM_GATEWAY_MAC_CHANGED", "MITM_ARP_CONFLICT"):
            observed = str(ev.get("observed_mac") or "").lower()
            gateway = self.get_baseline(BASELINE_GW_IP)
            if observed:
                row = self.conn.execute(
                    "SELECT ip FROM devices WHERE mac=?", (observed,)).fetchone()
                if row and row[0] and row[0] != (gateway or ev.get("gateway_ip")):
                    facts.add("mac_belongs_to_other_host")
            if gateway and alert.subject == gateway:
                facts.add("gateway_involved")
            nearby = self.conn.execute(
                "SELECT 1 FROM alerts WHERE rule_id IN ('DNS_RESOLVER_CHANGED','DNS_UNEXPECTED_SERVER') "
                "AND ts BETWEEN ? AND ? LIMIT 1",
                (alert.ts - self.EVIDENCE_NEARBY_S, alert.ts + self.EVIDENCE_NEARBY_S)).fetchone()
            if nearby:
                facts.add("dns_changed_nearby")
        elif alert.rule_id in ("DNS_RESOLVER_CHANGED", "MITM_ROGUE_DHCP"):
            def near(*rules: str) -> bool:
                placeholders = ",".join("?" * len(rules))
                return self.conn.execute(
                    f"SELECT 1 FROM alerts WHERE rule_id IN ({placeholders}) AND ts BETWEEN ? AND ? LIMIT 1",
                    (*rules, alert.ts - self.EVIDENCE_NEARBY_S, alert.ts + self.EVIDENCE_NEARBY_S),
                ).fetchone() is not None

            if alert.rule_id == "DNS_RESOLVER_CHANGED":
                if near("MITM_ROGUE_DHCP"):
                    facts.add("rogue_dhcp_nearby")
                if near("MITM_GATEWAY_MAC_CHANGED", "MITM_ARP_CONFLICT"):
                    facts.add("gateway_tampering_nearby")
            else:
                if near("DNS_RESOLVER_CHANGED", "DNS_UNEXPECTED_SERVER"):
                    facts.add("dns_changed_nearby")
                server = str(ev.get("rogue_dhcp") or "")
                if server and self.conn.execute(
                        "SELECT 1 FROM devices WHERE ip=? LIMIT 1", (server,)).fetchone():
                    facts.add("rogue_server_on_lan")
        return facts

    def risk_context(self, subject: str) -> dict:
        """Ngữ cảnh ngoài alert dùng để chấm điểm rủi ro (KE-HOACH-SHIELD-1.1
        mục B1): giá trị tài sản, mức tin cậy, số lần lặp lại, và verdict
        threat intel.

        `subject` có thể là MAC, IP, hoặc một khoá bất kỳ do detector đặt
        (behavior_key chẳng hạn) — cái gì tra không ra thì rơi về mặc định
        trung tính, không bao giờ ném lỗi: chấm điểm không được phép làm
        đường ống alert đứt.
        """
        subject = (subject or "").strip()
        context = {
            "asset_criticality": "Normal",
            "trusted": False,
            "repetition": 1,
            "threat_verdict": "unknown",
            "threat_confidence": 0.0,
        }
        if not subject:
            return context

        lowered = subject.lower()
        # Giá trị tài sản + tin cậy: subject có thể là MAC hoặc IP, thử cả hai.
        row = self.conn.execute(
            "SELECT i.criticality, d.mac FROM devices d "
            "JOIN device_links l ON l.mac = d.mac "
            "JOIN device_identities i ON i.device_id = l.device_id "
            "WHERE d.mac = ? OR d.ip = ? ORDER BY d.last_seen DESC LIMIT 1",
            (lowered, subject),
        ).fetchone()
        if row:
            context["asset_criticality"] = row[0]
            context["trusted"] = self.is_trusted(row[1])
        elif self.is_trusted(lowered):
            context["trusted"] = True

        # Lặp lại: dùng thẳng bộ đếm dedupe đã có trên bảng alerts.
        repetition = self.conn.execute(
            "SELECT MAX(count) FROM alerts WHERE subject = ?", (subject,)
        ).fetchone()
        if repetition and repetition[0]:
            context["repetition"] = int(repetition[0])

        # Threat intel: chỉ lấy bản ghi còn hạn, ưu tiên verdict nặng nhất.
        rows = self.conn.execute(
            "SELECT verdict, payload FROM threat_intel_cache "
            "WHERE indicator = ? AND expires_ts > ?", (subject, time.time()),
        ).fetchall()
        severity_rank = {"malicious": 3, "suspicious": 2, "unknown": 1, "clean": 0}
        best_rank = -1
        for verdict, payload_raw in rows:
            rank = severity_rank.get(verdict, 1)
            if rank <= best_rank:
                continue
            best_rank = rank
            context["threat_verdict"] = verdict
            try:
                context["threat_confidence"] = float(json.loads(payload_raw).get("confidence", 0.0))
            except (TypeError, ValueError, AttributeError):
                context["threat_confidence"] = 0.0
        return context

    def add_trusted(self, mac: str, note: str = "") -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO trusted (mac, note, added_ts) VALUES (?, ?, ?)",
            (mac, note, time.time()),
        )
        self.conn.commit()

    def remove_trusted(self, mac: str) -> None:
        self.conn.execute("DELETE FROM trusted WHERE mac=?", (mac.lower(),))
        self.conn.commit()

    def mark_gateway_device(self, gateway_ip: str) -> None:
        row = self.conn.execute(
            "SELECT l.device_id FROM devices d JOIN device_links l ON l.mac=d.mac "
            "WHERE d.ip=? ORDER BY d.last_seen DESC LIMIT 1", (gateway_ip,),
        ).fetchone()
        if row:
            signals = self._device_profile_signals(row[0])
            signals["is_gateway"] = True
            self._save_inferred_profile(row[0], signals)

    def list_devices(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT d.mac, d.ip, d.vendor, d.hostname, d.first_seen, d.last_seen, "
            "       (t.mac IS NOT NULL) AS trusted "
            "FROM devices d LEFT JOIN trusted t ON t.mac = d.mac "
            "ORDER BY d.last_seen DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "mac": mac,
                "ip": ip,
                "vendor": vendor,
                "hostname": hostname,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "trusted": bool(trusted),
            }
            for mac, ip, vendor, hostname, first_seen, last_seen, trusted in rows
        ]

    # --- Baseline chống MITM (giai đoạn 2, xem KE-HOACH-SHIELD.md mục 2.1) ---

    def get_baseline(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM baseline WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_baseline(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO baseline (key, value, set_ts) VALUES (?, ?, ?)",
            (key, value, time.time()),
        )
        self.conn.commit()

    def load_fim_baseline(self) -> dict[str, dict]:
        import json
        rows = self.conn.execute("SELECT path, metadata FROM fim_baselines").fetchall()
        return {path: json.loads(metadata) for path, metadata in rows}

    def replace_fim_baseline(self, snapshot: dict[str, dict]) -> None:
        """Atomically replace FIM state so offline changes are visible next boot."""
        import json
        ts = time.time()
        with self.conn:
            self.conn.execute("DELETE FROM fim_baselines")
            self.conn.executemany(
                "INSERT INTO fim_baselines(path, metadata, updated_ts) VALUES (?, ?, ?)",
                [(path, json.dumps(metadata, sort_keys=True), ts) for path, metadata in snapshot.items()],
            )

    def record_block(self, kind: str, value: str, ttl_hours: float = 24.0) -> None:
        now_ts = time.time()
        self.conn.execute(
            "INSERT INTO blocks (kind, value, blocked_ts, expires_ts) VALUES (?, ?, ?, ?)",
            (kind, value, now_ts, now_ts + ttl_hours * 3600),
        )
        self.conn.commit()

    def remove_block(self, kind: str, value: str) -> None:
        self.conn.execute("DELETE FROM blocks WHERE kind=? AND value=?", (kind, value))
        self.conn.commit()

    def list_active_blocks(self) -> list[dict]:
        now_ts = time.time()
        rows = self.conn.execute(
            "SELECT kind, value, blocked_ts, expires_ts FROM blocks WHERE expires_ts > ? "
            "ORDER BY blocked_ts DESC",
            (now_ts,),
        ).fetchall()
        return [
            {"kind": kind, "value": value, "blocked_ts": blocked_ts, "expires_ts": expires_ts}
            for kind, value, blocked_ts, expires_ts in rows
        ]

    # --- Dải mạng được cấp phép (quét ngoài mạng nhà) ---

    def add_authorized_range(self, cidr: str, note: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO authorized_ranges (cidr, note, added_ts) VALUES (?, ?, ?)",
            (cidr, note, time.time()),
        )
        self.conn.commit()

    def remove_authorized_range(self, cidr: str) -> None:
        self.conn.execute("DELETE FROM authorized_ranges WHERE cidr=?", (cidr,))
        self.conn.commit()

    def list_authorized_ranges(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT cidr, note, added_ts FROM authorized_ranges ORDER BY added_ts DESC"
        ).fetchall()
        return [{"cidr": cidr, "note": note, "added_ts": ts} for cidr, note, ts in rows]

    # --- Lưu lượng theo thiết bị đọc từ router ---

    def upsert_router_traffic(self, ip: str, mac: str | None, rx_bytes: int, tx_bytes: int) -> None:
        self.conn.execute(
            "INSERT INTO router_traffic (ip, mac, rx_bytes, tx_bytes, updated_ts) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(ip) DO UPDATE SET mac=excluded.mac, rx_bytes=excluded.rx_bytes, "
            "tx_bytes=excluded.tx_bytes, updated_ts=excluded.updated_ts",
            (ip, mac, rx_bytes, tx_bytes, time.time()),
        )
        self.conn.commit()

    def list_router_traffic(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT ip, mac, rx_bytes, tx_bytes, updated_ts FROM router_traffic "
            "ORDER BY (rx_bytes + tx_bytes) DESC"
        ).fetchall()
        return [
            {"ip": ip, "mac": mac, "rx_bytes": rx, "tx_bytes": tx, "updated_ts": ts}
            for ip, mac, rx, tx, ts in rows
        ]

    # --- Lịch sử self-audit theo host (so sánh 2 lần quét cách nhau) ---

    def save_audit_snapshot(self, host: str, ports: list[dict]) -> None:
        import json

        self.conn.execute(
            "INSERT INTO audit_snapshots (host, ts, ports) VALUES (?, ?, ?)",
            (host, time.time(), json.dumps(ports)),
        )
        self.conn.commit()

    def list_audit_snapshots(self, host: str, limit: int = 20) -> list[dict]:
        import json

        rows = self.conn.execute(
            "SELECT ts, ports FROM audit_snapshots WHERE host=? ORDER BY ts DESC LIMIT ?",
            (host, limit),
        ).fetchall()
        return [{"ts": ts, "ports": json.loads(ports)} for ts, ports in rows]

    def diff_latest_audit_snapshots(self, host: str) -> dict | None:
        """So 2 snapshot gần nhất của `host`. Trả None nếu chưa đủ 2 lần quét
        (chưa có gì để so sánh). Diff theo (port, proto) — đổi version/service
        cùng port không tính là "thêm/bớt", chỉ tính cổng mở/đóng thật sự."""
        snapshots = self.list_audit_snapshots(host, limit=2)
        if len(snapshots) < 2:
            return None

        newest, previous = snapshots[0], snapshots[1]
        newest_keys = {(p["port"], p["proto"]): p for p in newest["ports"]}
        previous_keys = {(p["port"], p["proto"]): p for p in previous["ports"]}

        added = [newest_keys[k] for k in newest_keys.keys() - previous_keys.keys()]
        removed = [previous_keys[k] for k in previous_keys.keys() - newest_keys.keys()]
        return {
            "host": host,
            "previous_ts": previous["ts"],
            "newest_ts": newest["ts"],
            "added": sorted(added, key=lambda p: p["port"]),
            "removed": sorted(removed, key=lambda p: p["port"]),
        }

    def add_audit_log(self, action_id: str, params: dict, result: str) -> None:
        with self.conn:
            self._insert_audit_log(action_id, params, result)

    def _insert_audit_log(self, action_id: str, params: dict, result: str) -> None:
        """The audit row and its ledger entry, in the CALLER's transaction (Task
        082-A-R2): never commits, so it can be part of the very write it audits; the
        caller's commit makes both durable (`durable_commit`) or its rollback removes
        both. Must run under the connection lock inside an open transaction."""
        ts = time.time()
        self.conn.execute(
            "INSERT INTO audit_log (ts, action_id, params, result) VALUES (?, ?, ?, ?)",
            (ts, action_id, json.dumps(params, sort_keys=True), result),
        )
        self._append_forensic_record(ts, "audit", {"action_id": action_id, "params": params, "result": result})

    def add_audit_log_within(self, timeout_s: float, action_id: str, params: dict, result: str,
                             *, on_locked=None) -> None:
        """`add_audit_log` nhưng CHỜ KHOÁ TIẾN TRÌNH CÓ HẠN (S5-R2).

        Không lấy được khoá trong `timeout_s` -> `StoreLockTimeout`, và KHÔNG ghi
        gì (cũng không ghi về sau). Lấy được -> gọi `on_locked()` (báo "đang
        ghi"), rồi ghi đúng như `add_audit_log` dưới cùng khoá đó (RLock: khối
        `with self.conn` bên trong lấy lại khoá theo kiểu đệ quy, nên giao dịch
        và kỷ luật khoá không đổi). Hạn chỉ áp cho việc CHỜ khoá; một lần ghi đã
        bắt đầu chạy tới hết (chờ khoá SQLite theo `busy_timeout`, fsync)."""
        if not self.conn.acquire_lock(timeout_s):
            raise StoreLockTimeout(f"store lock not acquired within {timeout_s:.3f}s")
        try:
            if on_locked is not None:
                on_locked()
            self.add_audit_log(action_id, params, result)
        finally:
            self.conn.release_lock()

    def _append_forensic_record(self, ts: float, category: str, payload: dict) -> str:
        # Chuỗi chống giả mạo phải BỀN: ngay sau commit chứa bản ghi này, một
        # commit nhỏ ở synchronous=FULL fsync file WAL (_ThreadSafeConnection).
        self.conn.durable_commit()
        payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        row = self.conn.execute("SELECT entry_hash FROM forensic_ledger ORDER BY id DESC LIMIT 1").fetchone()
        prev_hash = row[0] if row else "0" * 64
        canonical = f"{ts:.6f}\n{category}\n{payload_json}\n{prev_hash}".encode()
        entry_hash = hashlib.sha256(canonical).hexdigest()
        auth_tag = hmac.new(self._audit_key, canonical, hashlib.sha256).hexdigest() if self._audit_key else ""
        self.conn.execute(
            "INSERT INTO forensic_ledger(ts, category, payload, prev_hash, entry_hash, auth_tag) VALUES (?, ?, ?, ?, ?, ?)",
            (ts, category, payload_json, prev_hash, entry_hash, auth_tag),
        )
        return entry_hash

    def add_forensic_record(self, category: str, payload: dict) -> str:
        with self.conn:
            return self._append_forensic_record(time.time(), category, payload)

    def verify_forensic_ledger(self) -> tuple[bool, int | None, str]:
        previous = "0" * 64
        rows = self.conn.execute(
            "SELECT id, ts, category, payload, prev_hash, entry_hash, auth_tag FROM forensic_ledger ORDER BY id"
        ).fetchall()
        for row_id, ts, category, payload, prev_hash, entry_hash, auth_tag in rows:
            canonical = f"{ts:.6f}\n{category}\n{payload}\n{prev_hash}".encode()
            expected = hashlib.sha256(canonical).hexdigest()
            if prev_hash != previous or not hmac.compare_digest(entry_hash, expected):
                return False, row_id, "hash chain mismatch"
            if self._audit_key:
                expected_tag = hmac.new(self._audit_key, canonical, hashlib.sha256).hexdigest()
                if not auth_tag or not hmac.compare_digest(auth_tag, expected_tag):
                    return False, row_id, "HMAC mismatch"
            previous = entry_hash
        return True, None, f"verified {len(rows)} records"

    def create_forensic_checkpoint(self, path: Path) -> dict:
        row = self.conn.execute("SELECT id, entry_hash FROM forensic_ledger ORDER BY id DESC LIMIT 1").fetchone()
        checkpoint = {"schema_version": 1, "record_id": row[0] if row else 0, "entry_hash": row[1] if row else "0" * 64, "ts": time.time()}
        canonical = json.dumps(checkpoint, sort_keys=True, separators=(",", ":")).encode()
        checkpoint["hmac"] = hmac.new(self._audit_key, canonical, hashlib.sha256).hexdigest() if self._audit_key else ""
        # Task 081-R1 (P2-02): no `mkdir(parents=True)` through unvalidated ancestors.
        # The checkpoint must live under the trusted state root (the database
        # directory); missing sub-directories below it are created by the writer
        # after each parent is validated. A directory-fsync failure raises
        # `PublicationIndeterminateError` - never a silent "durable" success.
        _write_private_file(path, json.dumps(checkpoint, sort_keys=True).encode("utf-8"),
                            root=self.state_root)
        return checkpoint

    def verify_forensic_checkpoint(self, path: Path) -> tuple[bool, str]:
        try:
            checkpoint = json.loads(path.read_text(encoding="utf-8"))
            tag = checkpoint.pop("hmac")
        except (OSError, json.JSONDecodeError, KeyError):
            return False, "checkpoint missing or invalid"
        canonical = json.dumps(checkpoint, sort_keys=True, separators=(",", ":")).encode()
        if self._audit_key:
            expected = hmac.new(self._audit_key, canonical, hashlib.sha256).hexdigest()
            if not tag or not hmac.compare_digest(tag, expected):
                return False, "checkpoint HMAC mismatch"
        row = self.conn.execute("SELECT entry_hash FROM forensic_ledger WHERE id=?", (checkpoint["record_id"],)).fetchone()
        if checkpoint["record_id"] and (not row or row[0] != checkpoint["entry_hash"]):
            return False, "ledger was truncated or diverged from checkpoint"
        latest = self.conn.execute("SELECT MAX(id) FROM forensic_ledger").fetchone()[0] or 0
        if latest < checkpoint["record_id"]:
            return False, "ledger tail was truncated"
        return True, f"checkpoint verified at record {checkpoint['record_id']}"

    def get_threat_intel_cache(self, indicator_type: str, indicator: str, provider: str) -> dict | None:
        row = self.conn.execute(
            "SELECT verdict, payload, expires_ts FROM threat_intel_cache WHERE indicator_type=? AND indicator=? AND provider=?",
            (indicator_type, indicator, provider),
        ).fetchone()
        if not row or row[2] <= time.time():
            return None
        return {"verdict": row[0], "payload": json.loads(row[1]), "expires_ts": row[2]}

    def put_threat_intel_cache(self, indicator_type: str, indicator: str, provider: str, verdict: str, payload: dict, ttl_s: float) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO threat_intel_cache(indicator_type, indicator, provider, verdict, payload, expires_ts) VALUES (?, ?, ?, ?, ?, ?)",
            (indicator_type, indicator, provider, verdict, json.dumps(payload, sort_keys=True), time.time() + max(1.0, ttl_s)),
        )
        self.conn.commit()

    def maintain(
        self, event_days: int = 30, alert_days: int = 90,
        snapshot_days: int = 30, database_max_bytes: int = 0,
        *, reclaim: bool = True, wal_warning_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Bound DB growth; forensic ledger is deliberately never pruned here.

        `database_max_bytes` là trần THẬT SỰ được thi hành. Trước đây tham số
        đó chỉ dùng để tô màu "degraded" trong tab Sức khoẻ trong khi database
        cứ lớn mãi — một con số trông như giới hạn nhưng không giới hạn gì là
        cái bẫy, vì người đọc tin rằng đã có ai đó lo phần này.
        """
        now_ts = time.time()
        event_cutoff = now_ts - event_days * 86400
        alert_cutoff = now_ts - alert_days * 86400
        # Task 082-A: linkage that cannot be verified fails CLOSED. A reference kind
        # outside the closed set `_REF_SOURCES` could point at anything, so nothing a
        # reference might protect is deleted automatically; a contributing-alert row
        # with `alert_id = 0` cannot say WHICH alert it means, so alert retention
        # pauses. Re-checked inside EVERY deleting transaction below.
        unverifiable: dict[str, int] = {}
        # `LIMIT` trên câu xoá theo hạn lưu trữ: một database bỏ quên nhiều
        # ngày có thể có hàng triệu dòng quá hạn, và xoá tất cả trong MỘT
        # câu giữ khoá đúng bằng thời gian đó. Phần còn lại đi tiếp ở lượt
        # sau — `more_work` dưới đây nói cho vòng bảo trì biết là còn.
        #
        # Task 082-A (R-B1/R-B2): a referenced event / alert is retained security
        # evidence, never expired telemetry. The exclusion is in the SAME single
        # DELETE statement (SQLite takes the write lock before the subquery reads the
        # newest snapshot), so there is no read-then-delete window and a reference
        # committed by any connection is honoured; new references are validated
        # under a write reservation and refused when the row is already gone.
        # At most RETENTION_DELETE_LIMIT rows per table per pass, in chunks of
        # RETENTION_DELETE_CHUNK, each its own short transaction, releasing the
        # connection lock between chunks (as the Task 081 size cap does).
        retention_sql = {
            "events": ("DELETE FROM events WHERE id IN (SELECT e.id FROM events e WHERE e.ts < ? "
                       "AND NOT EXISTS (SELECT 1 FROM incident_refs r WHERE r.ref_kind = 'evidence' "
                       "AND r.ref_id = e.event_id) ORDER BY e.ts LIMIT ?)", event_cutoff),
            "alerts": ("DELETE FROM alerts WHERE id IN (SELECT a.id FROM alerts a WHERE a.ts < ? "
                       "AND NOT EXISTS (SELECT 1 FROM incident_alerts ia WHERE ia.alert_id = a.id) "
                       "ORDER BY a.ts LIMIT ?)", alert_cutoff),
        }
        deleted = {"events": 0, "alerts": 0}
        for table, (sql, cutoff) in retention_sql.items():
            while deleted[table] < RETENTION_DELETE_LIMIT:
                want = min(RETENTION_DELETE_CHUNK, RETENTION_DELETE_LIMIT - deleted[table])
                with self.conn:
                    found = self._retention_unverifiable_linkage()
                    unverifiable.update(found)
                    blocked = ("unknown_ref_kinds" in found) if table == "events" else bool(found)
                    step = 0 if blocked else int(self.conn.execute(sql, (cutoff, want)).rowcount or 0)
                deleted[table] += step
                if step < want:
                    break
        events, alerts = deleted["events"], deleted["alerts"]
        with self.conn:
            unverifiable.update(self._retention_unverifiable_linkage())
            snapshots = self.conn.execute(
                "DELETE FROM audit_snapshots WHERE ts < ?", (now_ts - snapshot_days * 86400,)
            ).rowcount
            intel = self.conn.execute("DELETE FROM threat_intel_cache WHERE expires_ts <= ?", (now_ts,)).rowcount
            # Expired but kept because referenced: the protected backlog (bounded by
            # the number of references, not by the size of `events`/`alerts`).
            events_protected = int(self.conn.execute(
                "SELECT COUNT(DISTINCT e.id) FROM incident_refs r JOIN events e "
                "ON e.event_id = r.ref_id AND e.event_id != '' "
                "WHERE r.ref_kind = 'evidence' AND e.ts < ?", (event_cutoff,)).fetchone()[0])
            alerts_protected = int(self.conn.execute(
                "SELECT COUNT(DISTINCT a.id) FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id "
                "WHERE ia.alert_id > 0 AND a.ts < ?", (alert_cutoff,)).fetchone()[0])
        self._compact("PASSIVE", vacuum=False)
        trimmed = 0
        self._size_cap_graph_pruned: dict = {}
        self._size_cap_stalled = None
        if database_max_bytes > 0 and "unknown_ref_kinds" in unverifiable:
            # The size cap would trim events an unknown reference kind may protect.
            self._size_cap_stalled = {
                "reason": "protection_unverifiable", "unverifiable": sorted(unverifiable),
                "page_bytes_after": self.database_page_bytes(), "cap_bytes": int(database_max_bytes)}
            logger.warning(event("size_cap_stalled", **self._size_cap_stalled))
        elif database_max_bytes > 0:
            trimmed = self._enforce_size_cap(int(database_max_bytes))
            events += trimmed
        # Dọn graph SAU khi đã cắt event. Thứ tự này bắt buộc: `prune` xác định
        # cạnh mồ côi bằng cách tra ngược bảng `events`, nên chạy trước thì nó
        # thấy mọi bằng chứng vẫn còn nguyên và không gỡ gì.
        #
        # Bỏ bước này nghĩa là graph chỉ lớn lên, không bao giờ nhỏ lại — và
        # tệ hơn dung lượng: nó sẽ đầy những cạnh trỏ tới event đã bị xoá, tức
        # những khẳng định không ai kiểm chứng lại được nữa.
        graph_pruned = {"edges_removed": 0, "entities_removed": 0, "evidence_removed": 0}
        # `database_used_bytes() > cap` sau khi cắt: `_enforce_size_cap` đã
        # chọn dọn graph thay vì xoá event, và vẫn còn phải dọn tiếp.
        over_cap = database_max_bytes > 0 and self.database_page_bytes() > int(database_max_bytes)
        # Unknown reference kinds may also name graph entities: no graph deletion then.
        if "unknown_ref_kinds" not in unverifiable and (events or trimmed or over_cap):
            graph_pruned = self._prune_graph_slice(
                older_than_ts=now_ts - alert_days * 86400)
        # Vết model và hồ sơ điều tra có hạn RIÊNG (mục 7): vết nhiều và nhanh
        # cũ, hồ sơ thì không. Một hạn chung sẽ hoặc giữ vết quá lâu, hoặc xoá
        # hồ sơ quá sớm.
        from shield.ai.audit import InvestigationAudit

        with self.conn:
            ai_pruned = InvestigationAudit(self.conn).prune()
        # Vùng xám: chỉ mục ĐÃ QUYẾT ĐỊNH quá hạn alert mới bị xoá.
        GrayZoneStore(self.conn).prune(now_ts - alert_days * 86400)
        # Task 082-B: physical reclamation runs LAST, after every deletion of this
        # pass, bounded and gated (`reclaim_free_pages`). The size cap above is
        # logical (data pages) and is reported separately: meeting it does not mean
        # the file shrank, and a larger file does not mean the cap failed.
        live_after = self.database_page_bytes()
        size_cap = {"cap_bytes": int(database_max_bytes), "live_data_bytes": live_after,
                    "met": (live_after <= int(database_max_bytes)) if database_max_bytes > 0 else None}
        if reclaim:
            reclamation = self.reclaim_free_pages(wal_warning_bytes=wal_warning_bytes)
        else:
            reclamation = {"status": "skipped", "pending_reason": "not_requested",
                           **self.storage_reclamation_status(),
                           "reclaimed_bytes": 0, "reclaimed_bytes_last_pass": 0, "calls": 0}
        # CÒN VIỆC KHÔNG. Mỗi lượt bị chặn trần, nên "đã chạy xong một lượt"
        # không còn đồng nghĩa với "đã dọn xong". Vòng bảo trì đọc cờ này để
        # quay lại sớm thay vì ngủ tiếp sáu tiếng trong lúc database vẫn ở trên
        # trần — nếu không, việc chặn trần chỉ đổi một lần treo dài thành một
        # đống rác không bao giờ được dọn.
        stalled = self._size_cap_stalled
        more_work = bool(
            events >= RETENTION_DELETE_LIMIT
            or alerts >= RETENTION_DELETE_LIMIT
            or not graph_pruned.get("complete", True)
            # A stalled cap must NOT bring the loop back for more deletion.
            or (database_max_bytes > 0 and stalled is None
                and self.database_page_bytes() > int(database_max_bytes))
            # Free pages remain only because this pass used its whole call budget:
            # come back soon. A BUSY reader, writer or WAL never brings it back early.
            or reclamation.get("pending_reason") == "call_budget_exhausted"
        )
        if unverifiable:
            retention_status = "protection_unverifiable"
        elif events_protected or alerts_protected:
            retention_status = "protected_backlog"
        else:
            retention_status = "ok"
        return {
            "events_deleted": events, "alerts_deleted": alerts,
            "snapshots_deleted": snapshots, "intel_deleted": intel,
            "events_retention_protected": events_protected,
            "alerts_retention_protected": alerts_protected,
            "retention_status": retention_status,
            "retention_unverifiable": unverifiable,
            "events_trimmed_for_size": trimmed,
            "size_cap_stalled": stalled is not None,
            "size_cap_stall_detail": stalled,
            # Cộng cả lát graph mà `_enforce_size_cap` đã dọn thay cho việc
            # xoá event — thiếu phần đó thì báo cáo sức khoẻ thấp hơn thực tế.
            "graph_edges_deleted": graph_pruned["edges_removed"]
            + self._size_cap_graph_pruned.get("edges_removed", 0),
            "graph_edges_scanned": graph_pruned.get("edges_scanned", 0)
            + self._size_cap_graph_pruned.get("edges_scanned", 0),
            "graph_entities_deleted": graph_pruned["entities_removed"]
            + self._size_cap_graph_pruned.get("entities_removed", 0),
            "ai_traces_deleted": ai_pruned["traces_removed"],
            "investigations_deleted": ai_pruned["investigations_removed"],
            "more_work": more_work,
            "size_cap": size_cap,
            "storage_reclamation": reclamation,
        }

    def _retention_unverifiable_linkage(self) -> dict[str, int]:
        """Linkage automatic retention cannot verify (Task 082-A, DEC-4). Empty = verifiable.

        `unknown_ref_kinds`: `incident_refs` rows whose kind is not in `_REF_SOURCES`.
        `zero_alert_ids`: `incident_alerts` rows with no persisted alert id - no
        heuristic re-linking by rule or timestamp is attempted."""
        known = tuple(self._REF_SOURCES)
        marks = ",".join("?" * len(known))
        found: dict[str, int] = {}
        unknown = int(self.conn.execute(
            f"SELECT COUNT(*) FROM incident_refs WHERE ref_kind NOT IN ({marks})", known).fetchone()[0])
        if unknown:
            found["unknown_ref_kinds"] = unknown
        zero = int(self.conn.execute(
            "SELECT COUNT(*) FROM incident_alerts WHERE alert_id <= 0").fetchone()[0])
        if zero:
            found["zero_alert_ids"] = zero
        return found

    def _prune_graph_slice(self, older_than_ts: float = 0.0,
                           max_edges: int = GRAPH_PRUNE_MAX_EDGES) -> dict:
        """Dọn MỘT lát graph, tiếp từ chỗ lượt trước dừng.

        Con trỏ nằm trong `baseline` nên nó sống qua khởi động lại. Hết bảng
        thì `prune` trả con trỏ rỗng và lượt sau bắt đầu lại từ đầu — graph
        luôn được quét vòng tròn, không có phần nào bị bỏ quên vĩnh viễn.
        """
        after = self.get_baseline(GRAPH_PRUNE_CURSOR_KEY) or ""
        entity_after = self.get_baseline(GRAPH_ENTITY_CURSOR_KEY) or ""
        total = {"evidence_removed": 0, "edges_removed": 0, "entities_removed": 0,
                 "edges_scanned": 0, "entities_scanned": 0, "orphan_entities_removed": 0, "complete": False}
        nodes_done = False
        # First the edges that deleting events has just orphaned, with at most half of the
        # budget: old edges that stay (incident evidence) can never use up the whole slice.
        expired: tuple[float, int] | None = (0.0, 0)
        expired_removed = 0
        while expired is not None and total["edges_scanned"] < max_edges // 2:
            with self.conn:
                step = EvidenceGraph(self.conn).prune_expired(
                    min(GRAPH_PRUNE_STEP, max_edges // 2 - total["edges_scanned"]), expired)
            for key in ("edges_removed", "entities_removed", "edges_scanned"):
                total[key] += step[key]
            expired_removed += step["edges_removed"]
            expired = step["next"]
        # Short transactions: the connection lock is free between them, and stopping
        # after any of them leaves a consistent graph and a valid cursor.
        while total["edges_scanned"] < max_edges and not total["complete"]:
            with self.conn:
                step = EvidenceGraph(self.conn).prune(
                    older_than_ts, max_edges=min(GRAPH_PRUNE_STEP, max_edges - total["edges_scanned"]),
                    after=after, entity_after=entity_after, scan_entities=not nodes_done)
            for key in ("evidence_removed", "edges_removed", "entities_removed", "edges_scanned",
                        "entities_scanned", "orphan_entities_removed"):
                total[key] += step[key]
            total["complete"] = step["complete"]
            after = step["next_cursor"]
            if not nodes_done:
                entity_after = step["next_entity_cursor"]
                nodes_done = not entity_after     # end of the table: at most one round per slice
            older_than_ts = 0.0
        self.set_baseline(GRAPH_PRUNE_CURSOR_KEY, after)
        self.set_baseline(GRAPH_ENTITY_CURSOR_KEY, entity_after)
        total["complete"] = total["complete"] and (expired is None or not expired_removed)
        return {**total, "next_cursor": after, "next_entity_cursor": entity_after}

    def _compact(self, checkpoint: str | None, *, vacuum: bool = False) -> None:
        """Checkpoint WAL và trả trang tự do — TỐI ƯU, không bao giờ làm hỏng lượt bảo trì.

        Máy thật, 29/09/2026, lượt bảo trì đầu tiên sau khi cài 3.0.0a4:
        `PRAGMA wal_checkpoint(TRUNCATE)` ném `database table is locked`
        (SQLITE_LOCKED: kết nối chung còn một câu lệnh dở dang) và cả lượt —
        cùng integrity check và backup phía sau — bị bỏ. SQLite vẫn tự
        checkpoint định kỳ, nên bỏ qua một lần là vô hại; hỏng cả lượt thì không.
        """
        if checkpoint:
            # Task 081 (U6): on a DEDICATED connection with a short busy timeout.
            # The old call ran on the shared connection, so a TRUNCATE waiting for a
            # reader held the process lock for the full 5 s busy timeout - the lock
            # the watchdog ping needs. A busy checkpoint is normal (a reader is
            # active) and simply retried on the next pass.
            result = self.checkpoint_wal(checkpoint)
            if result.get("error") or result.get("busy"):
                logger.info(event("wal_checkpoint_deferred", **result))
        if vacuum:
            # Task 082-B: ONE gated, bounded call (the same rules as a reclamation
            # pass). Maintenance itself reclaims through `reclaim_free_pages`.
            self.reclaim_free_pages(max_calls=1, checkpoint=False)

    def checkpoint_wal(self, mode: str = "PASSIVE") -> dict:
        """One WAL checkpoint on a dedicated, short-lived connection (Task 081, U6).

        Never acquires the shared `_ThreadSafeConnection` lock, waits at most
        CHECKPOINT_BUSY_TIMEOUT_MS for readers, and never raises: the result says
        whether the checkpoint completed (`busy == 0`) and how far it progressed.
        """
        mode = str(mode).upper()
        if mode not in ("PASSIVE", "FULL", "RESTART", "TRUNCATE"):
            raise ValueError(f"unsupported checkpoint mode {mode!r}")
        started = time.monotonic()
        conn = None
        try:
            conn = sqlite3.connect(self.path, timeout=CHECKPOINT_BUSY_TIMEOUT_MS / 1000.0,
                                   isolation_level=None, check_same_thread=False)
            conn.execute(f"PRAGMA busy_timeout={CHECKPOINT_BUSY_TIMEOUT_MS}")
            row = conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchone()
            busy, log_frames, checkpointed = (int(v) for v in row)
            return {"mode": mode, "busy": busy, "log_frames": log_frames,
                    "checkpointed_frames": checkpointed, "took_s": round(time.monotonic() - started, 4)}
        except sqlite3.DatabaseError as exc:
            return {"mode": mode, "error": sqlite_errors.describe(exc),
                    "kind": sqlite_errors.classify(exc), "took_s": round(time.monotonic() - started, 4)}
        finally:
            if conn is not None:
                conn.close()

    def _wal_file_bytes(self) -> int | None:
        """`stat()` length of the WAL; a missing WAL is 0, an unreadable one is None (unknown)."""
        try:
            return int(Path(str(self.path) + "-wal").stat().st_size)
        except FileNotFoundError:
            return 0
        except OSError:
            return None

    def storage_reclamation_status(self) -> dict[str, Any]:
        """Logical vs physical storage, measured now (Task 082-B, Reclamation Plan §1).

        - `live_data_bytes`: (page_count - freelist_count) x page_size, the size-cap metric;
        - `freelist_bytes`: free pages SQLite reuses; still allocated on disk;
        - `file_bytes` / `wal_bytes`: `stat()` lengths of the main file and the WAL
          (`None` when a length cannot be read: unknown, never 0);
        - `shrink_pending_bytes`: main file beyond the database's page count - an
          `incremental_vacuum` whose truncation waits for a checkpoint;
        - `reclamation_pending`: an incremental database that still holds free pages
          or an unapplied shrink. A NONE database reports `reclamation_supported`
          False: its free pages are reused, but the file never shrinks.
        """
        with self.conn.locked():
            mode = int(self.conn.execute("PRAGMA auto_vacuum").fetchone()[0])
            page_size = int(self.conn.execute("PRAGMA page_size").fetchone()[0])
            page_count = int(self.conn.execute("PRAGMA page_count").fetchone()[0])
            freelist = int(self.conn.execute("PRAGMA freelist_count").fetchone()[0])
        try:
            file_bytes: int | None = int(self.path.stat().st_size)
        except OSError:
            file_bytes = None
        logical_file = page_count * page_size
        shrink_pending = max(0, file_bytes - logical_file) if file_bytes is not None else 0
        supported = mode == AUTO_VACUUM_INCREMENTAL
        return {
            "live_data_bytes": max(0, page_count - freelist) * page_size,
            "freelist_bytes": freelist * page_size,
            "file_bytes": file_bytes,
            "wal_bytes": self._wal_file_bytes(),
            "auto_vacuum_mode": AUTO_VACUUM_MODES.get(mode, "unknown"),
            "reclamation_supported": supported,
            "reclamation_pending": supported and (freelist > 0 or shrink_pending > 0),
            "page_size": page_size, "page_count": page_count, "freelist_count": freelist,
            "shrink_pending_bytes": shrink_pending,
        }

    def reclaim_free_pages(self, *, wal_warning_bytes: int | None = None,
                           max_calls: int = RECLAIM_MAX_CALLS,
                           pages_per_call: int = RECLAIM_PAGES_PER_CALL,
                           checkpoint: bool = True) -> dict[str, Any]:
        """Return free pages to the filesystem in bounded steps (Task 082-B, Plan §3).

        Only on an `auto_vacuum=INCREMENTAL` database, outside any open transaction
        on the shared connection, and only while the WAL is measured and below the
        warning level. At most `max_calls` calls of `incremental_vacuum(pages)`, `pages`
        at most `pages_per_call` (itself capped at INCREMENTAL_VACUUM_PAGES) and halved
        for the rest of the pass after any call that held the lock longer than
        RECLAIM_LOCK_HOLD_TARGET_S; each call is its own short autocommit transaction
        under the connection lock, which is released between calls. A busy lock or a busy writer ends the pass - it is
        never waited out. The file only shrinks when a checkpoint copies the shorter
        database back, so one TRUNCATE checkpoint on the dedicated connection follows;
        a busy checkpoint is reported as pending, not retried. `reclaimed_bytes` is
        the measured decrease of the main file's `stat()` length, nothing else.
        Never a full VACUUM, never an integrity scan.
        """
        if wal_warning_bytes is None:
            wal_warning_bytes = storage_health.StorageThresholds.from_env().wal_warning_mib * storage_health.MIB
        pages = max(1, min(int(pages_per_call), INCREMENTAL_VACUUM_PAGES))
        before = self.storage_reclamation_status()
        result: dict[str, Any] = {
            "status": "complete", "pending_reason": None, "calls": 0, "pages_per_call": pages,
            "pages_per_call_final": pages, "calls_over_hold_target": 0,
            "max_calls": int(max_calls), "lock_hold_max_s": 0.0, "lock_hold_total_s": 0.0,
            "checkpoint": None, "error": None, "wal_warning_bytes": int(wal_warning_bytes),
            "before": before,
        }

        def finish(status: str, reason: str | None = None) -> dict[str, Any]:
            after = self.storage_reclamation_status()
            result["status"], result["pending_reason"] = status, reason
            result["after"] = after
            delta = (before["file_bytes"] - after["file_bytes"]
                     if before["file_bytes"] is not None and after["file_bytes"] is not None else None)
            result["file_bytes_delta"] = None if delta is None else -delta
            result["reclaimed_bytes"] = max(0, delta) if delta is not None else 0
            result["freelist_pages_released"] = before["freelist_count"] - after["freelist_count"]
            if status == "complete" and after["reclamation_pending"]:
                result["status"], result["pending_reason"] = "pending", reason or "free_pages_remain"
            for key in ("live_data_bytes", "freelist_bytes", "file_bytes", "wal_bytes", "auto_vacuum_mode",
                        "reclamation_supported", "reclamation_pending", "shrink_pending_bytes"):
                result[key] = after[key]
            result["reclaimed_bytes_last_pass"] = result["reclaimed_bytes"]
            return result

        if not before["reclamation_supported"]:
            return finish("unsupported", f"auto_vacuum={before['auto_vacuum_mode']}")
        if self.conn.in_transaction:
            # A caller-owned transaction: a vacuum here would join it (and could only
            # be undone with it). Never commit or roll back someone else's work.
            return finish("skipped", "caller_transaction_open")

        def wal_gate() -> str | None:
            wal = self._wal_file_bytes()
            if wal is None:
                return "wal_unknown"
            if wal >= wal_warning_bytes:
                return "wal_at_or_above_warning"
            return None

        blocked = wal_gate()
        if blocked:
            return finish("skipped", blocked)
        stop: str | None = None
        while result["calls"] < max_calls:
            if int(self.conn.execute("PRAGMA freelist_count").fetchone()[0]) == 0:
                break
            if result["calls"]:
                stop = wal_gate()
                if stop:
                    break
            if not self.conn.acquire_lock(RECLAIM_LOCK_WAIT_S):
                stop = "connection_lock_busy"
                break
            started = time.monotonic()
            try:
                if self.conn.in_transaction:
                    stop = "caller_transaction_open"
                    break
                previous_timeout = int(self.conn.execute("PRAGMA busy_timeout").fetchone()[0])
                self.conn.execute(f"PRAGMA busy_timeout={RECLAIM_BUSY_TIMEOUT_MS}")
                try:
                    self.conn.execute(f"PRAGMA incremental_vacuum({pages})")
                finally:
                    self.conn.execute(f"PRAGMA busy_timeout={previous_timeout}")
                result["calls"] += 1
            except sqlite3.DatabaseError as exc:
                kind = sqlite_errors.classify(exc)
                result["error"] = sqlite_errors.describe(exc)
                if kind == sqlite_errors.CORRUPT:
                    # SQLite itself reported corruption: record it for the next start's
                    # deep check (Task 081 U2) and fail the pass loudly.
                    try:
                        self.mark_corruption_suspected(f"incremental_vacuum: {result['error']}")
                    except OSError as marker_exc:     # never mask the corruption itself
                        logger.critical(event("corruption_marker_failed", reason=repr(marker_exc)[:200]))
                    raise
                stop = "writer_busy" if kind == sqlite_errors.BUSY else f"error_{kind}"
                break
            finally:
                held = time.monotonic() - started
                self.conn.release_lock()
                result["lock_hold_max_s"] = max(result["lock_hold_max_s"], round(held, 6))
                result["lock_hold_total_s"] = round(result["lock_hold_total_s"] + held, 6)
                if held > RECLAIM_LOCK_HOLD_TARGET_S:
                    # Slow storage (cold cache, busy disk): smaller calls for the rest of
                    # the pass. Reported, so an over-target call is never hidden.
                    result["calls_over_hold_target"] += 1
                    pages = max(min(RECLAIM_MIN_PAGES_PER_CALL, pages), pages // 2)
                    result["pages_per_call_final"] = pages
        freelist_left = int(self.conn.execute("PRAGMA freelist_count").fetchone()[0])
        if stop is None and freelist_left and result["calls"] >= max_calls:
            stop = "call_budget_exhausted"
        if stop and stop.startswith("error_"):
            return finish("error", stop)
        if checkpoint and (result["calls"] or before["shrink_pending_bytes"]):
            if self._wal_file_bytes() is None:
                return finish("pending", stop or "wal_unknown")
            ck = self.checkpoint_wal("TRUNCATE")
            result["checkpoint"] = ck
            if ck.get("error"):
                return finish("pending", stop or "checkpoint_error")
            if ck.get("busy"):
                return finish("pending", stop or "checkpoint_busy")
        elif result["calls"]:
            return finish("pending", stop or "checkpoint_not_attempted")
        return finish("pending" if stop else "complete", stop)

    def _enforce_size_cap(self, maximum_bytes: int, batch: int = 50_000,
                          max_batches: int = SIZE_CAP_MAX_BATCHES) -> int:
        """Xoá event CŨ NHẤT, TỐI ĐA `max_batches` lô mỗi lượt.

        Trước đây vòng lặp này chạy tới 40 lô, mỗi lô kèm một lượt dọn graph
        toàn bảng: đo được 9,6 giây một vòng trên database production, tức tới
        gần 400 giây một lượt bảo trì. Watchdog systemd là 45 giây ping / 90
        giây timeout, và lời gọi chứng minh store còn sống phải chờ cùng cái
        khoá mà vòng lặp này đang giữ — nên agent bị SIGABRT bốn lần rồi nằm ở
        trạng thái failed. Việc dọn không cần xong trong một lượt; nó chỉ cần
        tiến đều và không được giữ khoá quá lâu.

        Chỉ đụng vào `events` và phần graph phụ thuộc vào chúng.
        `forensic_ledger` và `alerts` không bao giờ bị cắt ở đây: bằng chứng và
        kết luận nhỏ hơn nhiều lần và là thứ người ta cần lại sau này.

        Graph được dọn NGAY TRONG vòng lặp, sau mỗi lô. Dọn sau vòng lặp là một
        cái bẫy đã đo được: từ schema v5, graph chiếm khoảng một phần ba
        database (29 MB trên 58 MB ở phép đo 50 nghìn event). Vòng lặp xoá
        event rồi đo lại tổng dung lượng, nhưng dung lượng đó vẫn bị phần graph
        mồ côi giữ nguyên — nên nó xoá tiếp, và tiếp, cho tới khi hết sạch
        event mà vẫn chưa dưới trần. Lần chạy bảo trì đầu tiên sau khi chạm
        trần sẽ xoá gần như toàn bộ lịch sử thay vì đúng phần cần cắt.
        """
        removed = 0
        self._size_cap_stalled = None
        for _ in range(max(1, int(max_batches))):
            if self.database_page_bytes() <= maximum_bytes:
                break
            # Graph còn cạnh mồ côi thì dọn chúng TRƯỚC, không cắt thêm event.
            #
            # Đo trên database của máy thật (tháng 9/2026): graph chiếm ~1,6 GB
            # còn `events` chỉ ~119 MB, và một lát dọn 20k cạnh gỡ được ~18k —
            # graph gần như toàn cạnh mồ côi. Vòng cũ luôn xoá 50k event rồi
            # mới dọn một lát graph, nên mỗi lượt mất 50k event THẬT mà dung
            # lượng hầu như không giảm; bảng events đã co từ 1,59 triệu xuống
            # còn ~0,38 triệu dòng. Bằng chứng gốc bị xoá để giữ lại những cạnh
            # không còn bằng chứng.
            #
            # Lát này có trần (GRAPH_PRUNE_MAX_EDGES) nên không làm lượt dài
            # thêm đáng kể; còn trên trần thì `maintain` báo `more_work` và
            # vòng bảo trì quay lại sau một phút.
            before_slice = self.database_page_bytes()
            graph = self._prune_graph_slice()
            self._size_cap_graph_pruned = graph
            # Chỉ ưu tiên graph khi graph CHỦ YẾU là rác. Bản trước bỏ qua cắt
            # event hễ lát dọn gỡ được BẤT KỲ cạnh nào; máy thật 29/09/2026
            # (sau khi cạnh giữ tham chiếu mới nhất) mỗi lát chỉ còn ~900/20.000
            # cạnh mồ côi (4,6 %), event không bao giờ bị cắt nữa, và dung lượng
            # dùng thật lên 2.515 MiB so với trần 2.048 MiB.
            scanned = int(graph.get("edges_scanned", 0) or 0)
            removed_edges = int(graph.get("edges_removed", 0) or 0)
            nodes = int(graph.get("entities_scanned", 0) or 0)
            removed_nodes = int(graph.get("orphan_entities_removed", 0) or 0)
            last_skip = self._size_cap_node_skip_bytes
            self._size_cap_node_skip_bytes = None
            mostly_dead_nodes = (
                nodes >= GRAPH_FIRST_MIN_NODES and removed_nodes / nodes >= GRAPH_FIRST_ORPHAN_ENTITY_RATIO
                and before_slice - self.database_page_bytes() >= SIZE_CAP_MIN_PROGRESS_BYTES
                and (last_skip is None or before_slice < last_skip))
            if mostly_dead_nodes:
                self._size_cap_node_skip_bytes = before_slice
            if (scanned and removed_edges / scanned >= GRAPH_FIRST_ORPHAN_RATIO) or mostly_dead_nodes:
                self._compact("TRUNCATE")
                break
            deleted = 0
            # Chia nhỏ: mỗi đợt một transaction riêng, nhả khoá kết nối chung
            # giữa các đợt để ping watchdog chen vào được. Đo trên DB thật: một
            # câu xoá 50.000 event giữ khoá 2,1 giây; chia đợt 1.000 dòng: 0,04.
            # Task 081 (U5) convergence guard: measure the DATA-PAGE metric after
            # every chunk. If deleting telemetry does not lower it, deletion is not
            # reclaiming anything and continuing would only destroy history (the
            # 2026-10-05 incident: 5,000,000 events deleted for nothing). Stop after
            # the first non-converging chunk and report it.
            measured = self.database_page_bytes()
            while deleted < batch:
                # Task 081-R1 (P2-01): an event referenced as INCIDENT EVIDENCE
                # (`incident_refs.ref_kind='evidence'`, `ref_id = events.event_id`) is
                # retained security evidence, never eligible telemetry. Selection and
                # deletion are ONE statement in one write transaction: SQLite takes the
                # write lock before the statement reads, and in WAL mode a writer always
                # works on the newest snapshot, so a reference committed by any other
                # connection is seen. The other direction is `_link_incident_refs`
                # (Task 081-R2): it validates and inserts in ONE conditional INSERT under
                # its own SQLite write reservation, so no connection - this Store or
                # another - can commit a reference to an event this DELETE removed.
                with self.conn:
                    step = self.conn.execute(
                        "DELETE FROM events WHERE id IN "
                        "(SELECT e.id FROM events e WHERE NOT EXISTS ("
                        "SELECT 1 FROM incident_refs r "
                        "WHERE r.ref_kind = 'evidence' AND r.ref_id = e.event_id) "
                        "ORDER BY e.ts LIMIT ?)",
                        (min(SIZE_CAP_DELETE_CHUNK, batch - deleted),)
                    ).rowcount
                if not step:
                    break
                deleted += int(step)
                now_bytes = self.database_page_bytes()
                if measured - now_bytes < SIZE_CAP_MIN_PROGRESS_BYTES:
                    self._size_cap_stalled = {
                        "reason": "no_progress", "deleted_in_probe": int(step), "page_bytes_before": measured,
                        "page_bytes_after": now_bytes, "cap_bytes": int(maximum_bytes)}
                    logger.warning(event("size_cap_stalled", **self._size_cap_stalled))
                    break
                measured = now_bytes
                if now_bytes <= maximum_bytes:
                    break                    # target reached: trim no further than the cap
            if not deleted:
                # Nothing ELIGIBLE is left (what remains is protected evidence, or the
                # table is empty) while still above the cap: report it truthfully
                # instead of claiming compliance or deleting protected evidence.
                # Not while the graph slice is still reclaiming orphans: then the
                # loop must come back (`more_work`) to finish that cleanup.
                graph_progress = int(graph.get("edges_removed", 0) or 0) + int(graph.get("entities_removed", 0) or 0)
                if (self._size_cap_stalled is None and not graph_progress
                        and self.database_page_bytes() > maximum_bytes):
                    protected = self.conn.execute(
                        "SELECT COUNT(DISTINCT ref_id) FROM incident_refs WHERE ref_kind = 'evidence'"
                    ).fetchone()[0]
                    self._size_cap_stalled = {
                        "reason": "no_eligible_telemetry", "deleted_in_probe": 0,
                        "page_bytes_before": measured, "page_bytes_after": self.database_page_bytes(),
                        "cap_bytes": int(maximum_bytes), "protected_evidence_refs": int(protected)}
                    logger.warning(event("size_cap_stalled", **self._size_cap_stalled))
                break
            removed += deleted
            # Graph slices that referenced the deleted events are pruned BEFORE any
            # stop decision: stopping must never leave orphaned evidence edges behind.
            again = self._prune_graph_slice()
            for key in ("edges_removed", "entities_removed", "edges_scanned"):
                self._size_cap_graph_pruned[key] = graph.get(key, 0) + again.get(key, 0)
            self._compact("TRUNCATE", vacuum=False)
            if self._size_cap_stalled is not None:
                break
            # Task 082-B: free pages are NOT returned here any more. The cap measures
            # data pages, which `incremental_vacuum` does not change; physical
            # reclamation runs once per pass at the end of `maintain`, under the
            # per-pass call budget and the WAL gate.
        if removed:
            logger.warning(
                "Cắt bớt %d event cũ nhất để giữ database dưới %d byte", removed, maximum_bytes)
        return removed

    def database_page_bytes(self) -> int:
        """DATA-PAGE bytes: (page_count - freelist_count) × page_size. Task 081 (U5).

        This is the size-cap ENFORCEMENT metric. It deliberately excludes the WAL:
        deleting rows cannot shrink a WAL pinned by a reader (and every deletion adds
        WAL frames), so a cap that counts the WAL deletes evidence for nothing. WAL
        growth is a separate health signal (`storage_health`), never paid for with
        telemetry."""
        page_size = int(self.conn.execute("PRAGMA page_size").fetchone()[0])
        page_count = int(self.conn.execute("PRAGMA page_count").fetchone()[0])
        free = int(self.conn.execute("PRAGMA freelist_count").fetchone()[0])
        return max(0, page_count - free) * page_size

    def database_used_bytes(self) -> int:
        """REPORTING ONLY since Task 081 (data pages + WAL). Never use it to enforce
        the size cap - see `database_page_bytes`.

        Dung lượng ĐANG DÙNG: trang đã cấp trừ trang tự do, cộng WAL.

        Đây mới là con số dùng để thi hành trần, không phải kích thước file.
        SQLite mặc định `auto_vacuum=NONE`: xoá dòng chỉ đưa trang vào danh
        sách tự do, file không bao giờ tự nhỏ lại. Đo kích thước file rồi xoá
        dòng và đo lại sẽ luôn thấy y nguyên — vòng lặp cắt bớt chạy đủ 40 lượt,
        xoá tới 2 triệu event, và kết thúc vẫn "trên trần". Một cái trần xoá
        sạch lịch sử mà không thu lại được byte nào.

        Đo dung lượng logic thì trần có nghĩa thật: trang tự do được tái sử
        dụng, nên file ngừng lớn ngay cả khi nó không co lại.
        """
        page_size = int(self.conn.execute("PRAGMA page_size").fetchone()[0])
        page_count = int(self.conn.execute("PRAGMA page_count").fetchone()[0])
        free = int(self.conn.execute("PRAGMA freelist_count").fetchone()[0])
        wal = 0
        try:
            wal = Path(str(self.path) + "-wal").stat().st_size
        except OSError:
            pass
        return max(0, page_count - free) * page_size + wal

    def database_bytes(self) -> int:
        """Kích thước file thật, gồm cả WAL. Dùng để BÁO CÁO, không để thi hành
        trần — xem `database_used_bytes`."""
        total = 0
        for suffix in ("", "-wal"):
            try:
                total += (Path(str(self.path) + suffix)).stat().st_size
            except OSError:
                continue
        return total

    def save_assessment_result(self, result: dict) -> None:
        payload = json.dumps(result, sort_keys=True, ensure_ascii=False)
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO assessment_sessions(session_id, profile_id, started_ts, finished_ts, result) VALUES (?, ?, ?, ?, ?)",
                (result["session_id"], result["profile_id"], result["started_ts"], result["finished_ts"], payload),
            )
            self.conn.execute("DELETE FROM assessment_ground_truth WHERE session_id=?", (result["session_id"],))
            self.conn.executemany(
                "INSERT INTO assessment_ground_truth(session_id, test_id, ts, record) VALUES (?, ?, ?, ?)",
                [(result["session_id"], item["test_id"], item["ts"], json.dumps(item, sort_keys=True)) for item in result.get("ground_truth", [])],
            )
            self._append_forensic_record(time.time(), "assessment", {"session_id": result["session_id"], "profile_id": result["profile_id"], "counts": {status: sum(r["status"] == status for r in result["results"]) for status in ("passed", "failed", "inconclusive", "skipped")}})

    def recent_assessments(self, limit: int = 20) -> list[dict]:
        rows = self.conn.execute("SELECT result FROM assessment_sessions ORDER BY finished_ts DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(row[0]) for row in rows]

    # --- Advanced investigation, anomaly, suppression and fleet state ---

    # --- phiên bản định dạng khoá baseline + học lại theo TỪNG loại ---
    #
    # Vì sao cần: `behavior_key()` dựng khoá từ các trường của event. Khi
    # telemetry giàu thêm một trường, khoá đổi, và MỌI thứ đã học trở thành
    # "chưa từng thấy".
    #
    # Đã xảy ra thật ở Phase 2: thêm `uid` vào ảnh chụp procfs làm khoá đi từ
    # `process_started|system|2|/usr/bin/sleep` thành `process_started|0|2|...`,
    # biến 640 khoá đã học thành vô dụng và mở đầu một trận ~640 cảnh báo
    # `warning`. Không mất dữ liệu, không sai kết luận — nhưng đúng thứ
    # `security/trust.py` cảnh báo: người dùng học được rằng cảnh báo của
    # Shield là nhiễu, rồi bỏ qua cả cảnh báo thật.
    #
    # Phiên bản đặt theo TỪNG LOẠI event, không phải một số chung: đổi cách
    # dựng khoá của `process_started` không có lý do gì bắt `host_seen` hay
    # `listener_opened` học lại.
    _FORMAT_KEY = "behavior_key_format:"
    _RELEARN_KEY = "anomaly_relearn_until:"

    def _relearn_until_for(self, kind: str) -> float:
        """Mốc hết hạn học lại của một loại. 0 nếu không học lại.

        Nhớ trong bộ nhớ vì hàm này chạy trên MỖI event — ở đỉnh là vài trăm
        lần mỗi giây. Nhớ một mốc thời gian là an toàn: nó không đổi giữa hai
        lần khởi động, và khi thời gian trôi qua mốc thì so sánh tự sai đi,
        nên không cần khởi động lại agent để thoát chế độ học lại.
        """
        cache = getattr(self, "_relearn_cache", None)
        if cache is None:
            cache = {}
            for key, value in self.conn.execute(
                    "SELECT key, value FROM baseline WHERE key LIKE ?",
                    (self._RELEARN_KEY + "%",)).fetchall():
                try:
                    cache[key[len(self._RELEARN_KEY):]] = float(value)
                except (TypeError, ValueError):
                    continue
            self._relearn_cache: dict | None = cache
        return cache.get(kind, 0.0)

    def behavior_key_formats(self) -> dict[str, int]:
        """Định dạng khoá đã ghi nhận cho từng loại."""
        out: dict[str, int] = {}
        for key, value in self.conn.execute(
                "SELECT key, value FROM baseline WHERE key LIKE ?",
                (self._FORMAT_KEY + "%",)).fetchall():
            try:
                out[key[len(self._FORMAT_KEY):]] = int(value)
            except (TypeError, ValueError):
                continue
        return out

    def relearning_kinds(self, at: float | None = None) -> dict[str, float]:
        """Loại nào đang học lại và tới khi nào. Dùng cho sức khoẻ và giao diện.

        Đọc thẳng từ database, không qua bộ nhớ đệm: hàm này chạy 30 giây một
        lần cho báo cáo sức khoẻ, và nó phải nói đúng cả khi một tiến trình
        khác vừa đổi trạng thái.
        """
        now_ts = time.time() if at is None else at
        out: dict[str, float] = {}
        for key, value in self.conn.execute(
                "SELECT key, value FROM baseline WHERE key LIKE ?",
                (self._RELEARN_KEY + "%",)).fetchall():
            try:
                until = float(value)
            except (TypeError, ValueError):
                continue
            if until > now_ts:
                out[key[len(self._RELEARN_KEY):]] = until
        return out

    def restart_behavior_learning(self, kind: str, learning_days: int = 7,
                                  old_format: int = 0, new_format: int = 0) -> dict:
        """Xoá baseline của ĐÚNG một loại và cho nó học lại trong im lặng.

        KHÔNG dùng `reset_behavior_baseline()`: hàm đó xoá sạch mọi loại, kể cả
        những loại mà cách dựng khoá không hề đổi — ở lần này là 3.397 khoá
        `process_exec` hoàn toàn còn đúng.

        Idempotent theo nghĩa: gọi lại với cùng cặp phiên bản cho ra cùng trạng
        thái. Việc chỉ gọi khi phiên bản ĐỔI là trách nhiệm của
        `reconcile_behavior_key_formats`.
        """
        ts = time.time()
        until = ts + max(1, int(learning_days)) * 86400
        with self.conn:
            deleted = self.conn.execute(
                "DELETE FROM behavior_baselines WHERE kind=?", (str(kind),)).rowcount
            self.conn.execute(
                "INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES(?,?,?)",
                (self._RELEARN_KEY + str(kind), str(until), ts))
            self.conn.execute(
                "INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES(?,?,?)",
                (self._FORMAT_KEY + str(kind), str(int(new_format)), ts))
        self._relearn_cache = None
        record = {"kind": str(kind), "deleted_keys": int(deleted or 0),
                  "old_format": int(old_format), "new_format": int(new_format),
                  "relearn_until": until, "learning_days": int(learning_days)}
        # Xoá baseline là một thay đổi trạng thái an ninh. Nó phải để lại dấu
        # vết nói RÕ vì sao, nếu không thì sáu tháng nữa "baseline biến mất"
        # là một bí ẩn.
        self.add_audit_log(
            "behavior_baseline_relearn", record,
            f"định dạng khoá {kind} đổi {old_format} -> {new_format}; "
            f"xoá {record['deleted_keys']} khoá, học lại {learning_days} ngày")
        return record

    def reconcile_behavior_key_formats(self, formats: dict[str, int],
                                       learning_days: int = 7) -> list[dict]:
        """So phiên bản trong mã với phiên bản đã lưu; loại nào đổi thì học lại.

        Chạy trong MỘT giao dịch cho mỗi loại, và chỉ tiến trình có quyền đổi
        schema mới gọi — nên hai lần khởi động chồng nhau không tạo được hai
        lượt xoá: lượt sau thấy phiên bản đã bằng nhau và không làm gì.

        Lần chạy đầu tiên (chưa có gì lưu) cần phân biệt hai trường hợp, và
        đây là chỗ dễ sai nhất:

        - Loại còn ở **phiên bản 1**: định dạng chưa từng đổi, nên baseline
          đang có chắc chắn cùng định dạng với mã hiện tại. Ghi nhận rồi đi
          tiếp — coi nó là "đã đổi" sẽ xoá sạch baseline của mọi máy đang chạy
          chỉ vì ta vừa thêm cơ chế đánh số.
        - Loại đã ở **phiên bản ≥ 2**: định dạng đã đổi ít nhất một lần, mà
          baseline này không ghi phiên bản nào — tức là nó có TRƯỚC cơ chế
          đánh số, và ta KHÔNG biết nó học bằng định dạng nào. Không biết thì
          phải học lại.

        Trường hợp thứ hai không phải giả thuyết: máy đang chạy có 657 khoá
        `process_started` học bằng định dạng cũ và đang bắn cảnh báo, còn cơ
        chế này thì vừa được thêm vào. Nếu lần chạy đầu chỉ ghi nhận rồi đi
        tiếp, trận cảnh báo đó vẫn tiếp diễn nguyên vẹn.
        """
        stored = self.behavior_key_formats()
        # Máy này đã từng ghi nhận định dạng cho ÍT NHẤT một loại chưa? Đó là
        # thứ phân biệt hai tình huống mà `known is None` một mình không phân
        # biệt được:
        #
        # - Bảng RỖNG: hoặc là cài mới, hoặc là bản cài có trước cơ chế đánh
        #   số. Cả hai đều không được đụng vào baseline đang có — cửa sổ học
        #   toàn cục lo phần còn lại.
        # - Bảng KHÔNG rỗng nhưng thiếu loại này: một loại MỚI vừa được thêm
        #   vào một máy đang chạy. Cửa sổ học toàn cục của máy đó có thể đã
        #   đóng từ lâu, nên nếu chỉ ghi nhận rồi đi tiếp thì mọi khoá đầu tiên
        #   của loại mới đều bắn cảnh báo — ba lần mỗi khoá, vì
        #   `minimum_observations = 3` đếm TRƯỚC khi tăng. Đo trên máy thật:
        #   cửa sổ toàn cục đã đóng 1,9 ngày, và một loại mới sẽ sinh 204 tới
        #   2.352 cảnh báo trong ngày đầu.
        da_ghi_nhan_dinh_dang = bool(stored)
        changed: list[dict] = []
        for kind, version in sorted(formats.items()):
            known = stored.get(kind)
            if known == int(version):
                # Phiên bản không đổi: KHÔNG gia hạn cửa sổ học lại. Đây là
                # thứ làm hàm này idempotent qua mỗi lần khởi động.
                continue
            if known is None and int(version) <= 1 and not da_ghi_nhan_dinh_dang:
                with self.conn:
                    self.conn.execute(
                        "INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES(?,?,?)",
                        (self._FORMAT_KEY + kind, str(int(version)), time.time()))
                continue
            changed.append(self.restart_behavior_learning(
                kind, learning_days, old_format=known or 0, new_format=int(version)))
        self._relearn_cache = None
        return changed

    _GRAPH_FORMAT_KEY = "graph_key_format:"

    def graph_key_formats(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for key, value in self.conn.execute(
                "SELECT key, value FROM baseline WHERE key LIKE ?",
                (self._GRAPH_FORMAT_KEY + "%",)).fetchall():
            try:
                out[key[len(self._GRAPH_FORMAT_KEY):]] = int(value)
            except (TypeError, ValueError):
                continue
        return out

    def reconcile_graph_key_formats(self, formats: dict[str, int]) -> list[dict]:
        """Loại thực thể nào có cách dựng khoá đã đổi thì dựng lại từ đầu.

        Cùng khuôn với `reconcile_behavior_key_formats`, và cùng quy tắc cho
        lần chạy đầu: phiên bản 1 nghĩa là định dạng chưa từng đổi nên dữ liệu
        đang có vẫn đúng; phiên bản >= 2 mà không ghi phiên bản nào nghĩa là dữ
        liệu có TRƯỚC cơ chế đánh số, và ta không biết nó dùng định dạng nào —
        không biết thì phải dựng lại.

        Đồ thị dựng lại được: mỗi lần agent khởi động phát lại toàn bộ listener
        qua `listener_observed`. Event và bằng chứng KHÔNG bị chạm.
        """
        from shield.evidence.graph import EvidenceGraph

        stored = self.graph_key_formats()
        changed: list[dict] = []
        for entity_type, version in sorted(formats.items()):
            if stored.get(entity_type) == int(version):
                continue
            record = self._reconcile_graph_key_format(EvidenceGraph, entity_type, int(version))
            if record is not None:
                changed.append(record)
        return changed

    def _reconcile_graph_key_format(self, graph_cls, entity_type: str, version: int) -> dict | None:
        """One entity type, in ONE atomic write (Tasks 082-A-R1/R2). Returns the audited
        rebuild record, or None when nothing destructive was needed.

        Write reservation first (`atomic_write`); the recorded version is re-read
        INSIDE it, so a reconciliation another Store committed meanwhile is seen and
        not repeated. Entities referenced as incident assets are kept (see
        `drop_entities_of_type`), and - R2 - so are their relationship rows and the
        endpoints those rows need, unchanged. They still carry the OLD key format, so
        the rebuild is reported as deferred, never as complete. The version is recorded
        anyway (re-running would only drop the rebuilt current-format nodes again) and
        the retained ids are remembered for reporting.

        R2: the required audit record (`audit_log` + ledger entry) is written INSIDE
        the same transaction (`_insert_audit_log`, no commit of its own): graph changes,
        version, deferred record and audit commit together or not at all. Any failure,
        an audit failure included, leaves no version behind and the next start retries.
        A caller-owned transaction is neither committed nor rolled back (SAVEPOINT)."""
        with self.atomic_write("graph_key_format"):
            row = self.conn.execute("SELECT value FROM baseline WHERE key=?",
                                    (self._GRAPH_FORMAT_KEY + entity_type,)).fetchone()
            try:
                known = int(row[0]) if row else None
            except (TypeError, ValueError):
                known = None
            if known == version:
                return None
            self.conn.execute(
                "INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES(?,?,?)",
                (self._GRAPH_FORMAT_KEY + entity_type, str(version), time.time()))
            if known is None and version <= 1:
                return None             # format never changed: existing data is current
            result = graph_cls(self.conn).drop_entities_of_type(entity_type, commit=False)
            pending = self._record_graph_format_deferred(
                entity_type, result.pop("protected_ids"), known or 0, version,
                endpoint_ids=result.pop("endpoint_ids"))
            record = {"entity_type": entity_type, "old_format": known or 0,
                      "new_format": version, **result,
                      "status": "deferred_protected" if pending else "complete",
                      "entities_pending": pending}
            self._insert_audit_log(
                "graph_key_format_rebuild", record,
                f"định dạng khoá {entity_type} đổi {known or 0} -> {version}; "
                f"xoá {result['entities_removed']} thực thể, {result['edges_removed']} cạnh; "
                f"giữ {result['entities_protected']} thực thể là bằng chứng incident, "
                f"{result['entities_endpoint_retained']} thực thể đầu mút và "
                f"{result['edges_retained']} cạnh của chúng (định dạng cũ, nguyên vẹn)")
        return record

    _GRAPH_FORMAT_DEFERRED_KEY = "graph_key_format_deferred:"

    def _record_graph_format_deferred(self, entity_type: str, protected_ids: list[str],
                                      old_format: int, new_format: int, *,
                                      endpoint_ids: list[str] | tuple = ()) -> int:
        """Remember entities left at an old key format (inside the caller's
        transaction): incident assets, plus (Task 082-A-R2) entities kept only as
        endpoints of an asset's retained edges (`endpoint_ids`). Merges with earlier
        deferred ids still present; clears the record when none remain. Returns the
        number still pending.

        `origin_formats` (Task 082-A-R2, Codex P3) maps each id to the format it was
        retained FROM, set once and never overwritten by a later bump (0 = unknown /
        unrecorded). `old_format` / `new_format` describe the latest reconciliation."""
        key = self._GRAPH_FORMAT_DEFERRED_KEY + entity_type
        row = self.conn.execute("SELECT value FROM baseline WHERE key=?", (key,)).fetchone()
        earlier: list[str] = []
        earlier_endpoints: set[str] = set()
        origins: dict[str, int] = {}
        if row:
            try:
                data = json.loads(row[0])
                earlier = [str(x) for x in data.get("entity_ids", [])]
                earlier_endpoints = {str(x) for x in data.get("endpoint_ids", [])}
                recorded = data.get("origin_formats")
                if isinstance(recorded, dict):
                    origins = {str(k): int(v) for k, v in recorded.items()}
                else:                       # an R1 record: one format for all its ids
                    origins = {x: int(data.get("old_format") or 0) for x in earlier}
            except (TypeError, ValueError, AttributeError):
                earlier, earlier_endpoints, origins = [], set(), {}
        assets = {str(x) for x in protected_ids}
        endpoints = {str(x) for x in endpoint_ids} | (earlier_endpoints - assets)
        candidates = sorted(set(earlier) | assets | endpoints)
        pending = [entity_id for entity_id in candidates if self.conn.execute(
            "SELECT 1 FROM graph_entities WHERE entity_id=?", (entity_id,)).fetchone() is not None]
        if not pending:
            self.conn.execute("DELETE FROM baseline WHERE key=?", (key,))
            return 0
        self.conn.execute(
            "INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES(?,?,?)",
            (key, json.dumps({"entity_ids": pending,
                              "endpoint_ids": [x for x in pending if x in endpoints],
                              "origin_formats": {x: origins.get(x, int(old_format)) for x in pending},
                              "old_format": old_format, "new_format": new_format}), time.time()))
        return len(pending)

    def graph_key_format_deferred(self) -> dict[str, dict]:
        """Per entity type: incident-protected entities still at an old key format.

        Counts are re-checked against `graph_entities` on every call, so the report
        stays truthful after later changes. Empty dict = every type fully rebuilt."""
        out: dict[str, dict] = {}
        for key, value in self.conn.execute(
                "SELECT key, value FROM baseline WHERE key LIKE ?",
                (self._GRAPH_FORMAT_DEFERRED_KEY + "%",)).fetchall():
            try:
                data = json.loads(value)
                ids = [str(x) for x in data.get("entity_ids", [])]
            except (TypeError, ValueError, AttributeError):
                out[key[len(self._GRAPH_FORMAT_DEFERRED_KEY):]] = {"pending": -1, "error": "unreadable record"}
                continue
            present = [entity_id for entity_id in ids if self.conn.execute(
                "SELECT 1 FROM graph_entities WHERE entity_id=?", (entity_id,)).fetchone() is not None]
            if present:
                endpoints = {str(x) for x in data.get("endpoint_ids", [])}
                origins = data.get("origin_formats")
                if not isinstance(origins, dict):
                    origins = {x: data.get("old_format") for x in ids}
                # Task 082-A-R2: retained relationship rows, counted live (indexed).
                edges: set[str] = set()
                for entity_id in present:
                    edges.update(row[0] for row in self.conn.execute(
                        "SELECT edge_id FROM graph_edges WHERE src_id=? UNION "
                        "SELECT edge_id FROM graph_edges WHERE dst_id=?", (entity_id, entity_id)).fetchall())
                out[key[len(self._GRAPH_FORMAT_DEFERRED_KEY):]] = {
                    "pending": len(present), "entity_ids": present,
                    "endpoint_ids": [x for x in present if x in endpoints],
                    "edges_retained": len(edges),
                    "origin_formats": {x: origins.get(x) for x in present},
                    "old_format": data.get("old_format"), "new_format": data.get("new_format")}
        return out

    def observe_behavior(self, key: str, kind: str, learning_days: int = 7) -> tuple[int, bool]:
        ts = time.time()
        global_row = self.conn.execute("SELECT value FROM baseline WHERE key='anomaly_learning_started'").fetchone()
        if global_row:
            learning_started = float(global_row[0])
        else:
            learning_started = ts
            self.conn.execute(
                "INSERT OR REPLACE INTO baseline(key,value,set_ts) VALUES('anomaly_learning_started',?,?)",
                (str(ts), ts),
            )
            self.conn.commit()
        global_learning_until = learning_started + max(1, learning_days) * 86400
        # Loại đang học lại thì khoá MỚI mang mốc học lại, không mang mốc học
        # toàn cục đã đóng từ lâu. Đây là chỗ duy nhất biến "đã đổi định dạng
        # khoá" thành "im lặng cho tới khi biết lại cái gì là bình thường".
        relearn_until = self._relearn_until_for(kind)
        if relearn_until > global_learning_until:
            global_learning_until = relearn_until
        row = self.conn.execute(
            "SELECT observation_count, learning_until FROM behavior_baselines WHERE behavior_key=?", (key,)
        ).fetchone()
        previous = int(row[0]) if row else 0
        learning_until = float(row[1]) if row else global_learning_until
        with self.conn:
            self.conn.execute(
                "INSERT INTO behavior_baselines(behavior_key,kind,observation_count,first_seen,last_seen,learning_until) VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(behavior_key) DO UPDATE SET observation_count=observation_count+1,last_seen=excluded.last_seen",
                (key, kind, 1, ts, ts, learning_until),
            )
        return previous, ts < learning_until

    def reset_behavior_baseline(self) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM behavior_baselines")
            self.conn.execute("DELETE FROM baseline WHERE key='anomaly_learning_started'")
            self._append_forensic_record(time.time(), "baseline_reset", {"scope": "local_behavior"})

    def behavior_baseline_summary(self) -> dict:
        row = self.conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(observation_count),0), COALESCE(MAX(learning_until),0) FROM behavior_baselines"
        ).fetchone()
        return {"behaviors": row[0], "observations": row[1], "learning_until": row[2]}

    def save_case(self, case: dict) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO security_cases(case_id,title,subject,state,created_ts,updated_ts,alert_rules) VALUES(?,?,?,?,?,?,?)",
                (case["case_id"], case["title"], case["subject"], case["state"], case["created_ts"], case["updated_ts"], json.dumps(case.get("alert_rules", []))),
            )
            self._append_forensic_record(time.time(), "case_created", case)

    def update_case_state(self, case_id: str, state: str) -> None:
        with self.conn:
            changed = self.conn.execute(
                "UPDATE security_cases SET state=?,updated_ts=? WHERE case_id=?", (state, time.time(), case_id)
            ).rowcount
            if not changed:
                raise ValueError("case not found")
            self._append_forensic_record(time.time(), "case_state", {"case_id": case_id, "state": state})

    def add_case_note(self, case_id: str, author: str, note: str) -> None:
        ts = time.time()
        with self.conn:
            if not self.conn.execute("SELECT 1 FROM security_cases WHERE case_id=?", (case_id,)).fetchone():
                raise ValueError("case not found")
            self.conn.execute("INSERT INTO case_notes(case_id,ts,author,note) VALUES(?,?,?,?)", (case_id, ts, author, note))
            self.conn.execute("UPDATE security_cases SET updated_ts=? WHERE case_id=?", (ts, case_id))
            self._append_forensic_record(ts, "case_note", {"case_id": case_id, "author": author, "note": note})

    def list_cases(self, limit: int = 200) -> list[dict]:
        rows = self.conn.execute(
            "SELECT case_id,title,subject,state,created_ts,updated_ts,alert_rules FROM security_cases ORDER BY updated_ts DESC LIMIT ?", (limit,)
        ).fetchall()
        return [{"case_id": row[0], "title": row[1], "subject": row[2], "state": row[3],
                 "created_ts": row[4], "updated_ts": row[5], "alert_rules": json.loads(row[6])} for row in rows]

    def case_notes(self, case_id: str) -> list[dict]:
        rows = self.conn.execute("SELECT ts,author,note FROM case_notes WHERE case_id=? ORDER BY ts", (case_id,)).fetchall()
        return [{"ts": ts, "author": author, "note": note} for ts, author, note in rows]

    def search_security_records(self, query: str, since_ts: float = 0, limit: int = 1000) -> list[dict]:
        query = query.strip()[:300]
        if not query:
            return []
        pattern = f"%{query.replace('%', '').replace('_', '')}%"
        events = self.conn.execute(
            "SELECT ts,source,kind,data FROM events WHERE ts>=? AND (source LIKE ? OR kind LIKE ? OR data LIKE ?) ORDER BY ts DESC LIMIT ?",
            (since_ts, pattern, pattern, pattern, limit),
        ).fetchall()
        alerts = self.conn.execute(
            "SELECT ts,rule_id,severity,title,detail,subject,evidence FROM alerts WHERE ts>=? AND (rule_id LIKE ? OR title LIKE ? OR detail LIKE ? OR subject LIKE ? OR evidence LIKE ?) ORDER BY ts DESC LIMIT ?",
            (since_ts, pattern, pattern, pattern, pattern, pattern, limit),
        ).fetchall()
        output = [{"record_type": "event", "ts": row[0], "source": row[1], "kind": row[2], "data": json.loads(row[3])} for row in events]
        output += [{"record_type": "alert", "ts": row[0], "rule_id": row[1], "severity": row[2], "title": row[3], "detail": row[4], "subject": row[5], "evidence": json.loads(row[6])} for row in alerts]
        return sorted(output, key=lambda item: item["ts"], reverse=True)[:limit]

    def add_suppression(self, rule_pattern: str, subject_pattern: str, expires_ts: float, reason: str) -> None:
        self.conn.execute(
            "INSERT INTO suppressions(rule_pattern,subject_pattern,expires_ts,reason,created_ts) VALUES(?,?,?,?,?)",
            (rule_pattern, subject_pattern, expires_ts, reason, time.time()),
        )
        self.conn.commit()

    def active_suppressions(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT id,rule_pattern,subject_pattern,expires_ts,reason FROM suppressions WHERE expires_ts=0 OR expires_ts>? ORDER BY id DESC", (time.time(),)
        ).fetchall()
        return [{"id": row[0], "rule_pattern": row[1], "subject_pattern": row[2], "expires_ts": row[3], "reason": row[4]} for row in rows]

    def upsert_endpoint(self, endpoint: dict) -> None:
        self.conn.execute(
            "INSERT INTO fleet_endpoints(endpoint_id,display_name,certificate_fingerprint,role,enrolled_ts,last_seen,status) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(endpoint_id) DO UPDATE SET display_name=excluded.display_name,role=excluded.role,last_seen=excluded.last_seen,status=excluded.status",
            (endpoint["endpoint_id"], endpoint["display_name"], endpoint["certificate_fingerprint"], endpoint["role"], endpoint["enrolled_ts"], time.time(), "enrolled"),
        )
        self.conn.commit()

    def get_endpoint_by_fingerprint(self, fingerprint: str) -> dict | None:
        row = self.conn.execute(
            "SELECT endpoint_id,display_name,certificate_fingerprint,role,enrolled_ts,last_seen,status FROM fleet_endpoints WHERE certificate_fingerprint=?", (fingerprint,)
        ).fetchone()
        return ({"endpoint_id": row[0], "display_name": row[1], "certificate_fingerprint": row[2], "role": row[3], "enrolled_ts": row[4], "last_seen": row[5], "status": row[6]} if row else None)

    def list_endpoints(self) -> list[dict]:
        rows = self.conn.execute("SELECT endpoint_id,display_name,certificate_fingerprint,role,enrolled_ts,last_seen,status FROM fleet_endpoints ORDER BY display_name").fetchall()
        return [{"endpoint_id": row[0], "display_name": row[1], "certificate_fingerprint": row[2], "role": row[3], "enrolled_ts": row[4], "last_seen": row[5], "status": row[6]} for row in rows]

    @contextmanager
    def atomic_write(self, name: str):
        """One atomic write scope on the shared connection (Task 082-A).

        Holds the connection lock for the whole scope. With no open transaction it
        takes the SQLite write reservation first (`BEGIN IMMEDIATE`, bounded by
        busy_timeout) and commits only at the end; inside a caller-owned transaction
        it uses `SAVEPOINT <name>` and never commits or rolls back the caller's work.
        On any exception only this scope is undone - and only if SQLite has not
        already aborted the transaction itself - then the original error is raised.
        Contents must be SQL only: no file I/O, IPC or long computation inside."""
        if not re.fullmatch(r"[a-z_]{1,48}", name):
            raise ValueError(f"invalid savepoint name {name!r}")
        with self.conn.locked():
            owned = not self.conn.in_transaction
            self.conn.execute("BEGIN IMMEDIATE" if owned else f"SAVEPOINT {name}")
            try:
                yield
            except BaseException:
                if self.conn.in_transaction:
                    if owned:
                        self.conn.execute("ROLLBACK")
                    else:
                        self.conn.execute(f"ROLLBACK TO {name}")
                        self.conn.execute(f"RELEASE {name}")
                raise
            if owned:
                self.conn.commit()
            else:
                self.conn.execute(f"RELEASE {name}")

    def open_or_update_incident(
        self, *, correlation_id: str, subject: str, title: str, severity: str,
        risk_score: int = 0, evidence_strength: float = 0.5,
        mitre_techniques: list | None = None,
        recommended_action: str = "", contributing: list[dict] | None = None,
        reason: dict | None = None,
        evidence_refs: list | tuple = (), asset_refs: list | tuple = (),
        require_alert_ids: bool = False,
    ) -> dict:
        """Mở incident mới, hoặc gộp vào incident đang mở của cùng sự việc.

        Khoá gộp là (correlation_id, subject, state='open'): cùng một kiểu
        tấn công nhắm cùng một đối tượng là MỘT sự việc, dù nó kéo dài cả
        buổi. Đóng rồi mà tái diễn thì mở incident mới — để dòng thời gian
        không bị nhập nhèm giữa hai đợt tấn công khác nhau.

        Task 082-A: the whole mutation - merge decision, incident row, contributing
        alert links, correlation reason, evidence and asset references - is ONE
        atomic write (`atomic_write`). A refused link (`IncidentLinkError`) or any
        other failure leaves nothing behind on any connection, before or after a
        later unrelated commit; a caller-owned transaction is neither committed nor
        rolled back. `require_alert_ids=True` (the agent) refuses a contributing
        alert without a persisted `alerts.id`; otherwise such an item is recorded as
        an explicitly UNLINKED row (`alert_id = 0`), which retention treats as
        unverifiable linkage and never as healthy.
        """
        contributing = contributing or []
        with self.atomic_write("incident_mutation"):
            return self._open_or_update_incident_locked(
                correlation_id=correlation_id, subject=subject, title=title, severity=severity,
                risk_score=risk_score, evidence_strength=evidence_strength,
                mitre_techniques=mitre_techniques, recommended_action=recommended_action,
                contributing=contributing, reason=reason, evidence_refs=evidence_refs,
                asset_refs=asset_refs, require_alert_ids=require_alert_ids)

    def _open_or_update_incident_locked(
        self, *, correlation_id: str, subject: str, title: str, severity: str,
        risk_score: int, evidence_strength: float, mitre_techniques: list | None,
        recommended_action: str, contributing: list[dict], reason: dict | None,
        evidence_refs, asset_refs, require_alert_ids: bool,
    ) -> dict:
        ts = time.time()
        # Inside the write reservation: the merge decision and the write see the same,
        # newest snapshot, so two Stores cannot both decide "new" (UNIQUE failure).
        row = self.conn.execute(
            "SELECT incident_id, alert_count, risk_score, confidence, first_seen "
            "FROM incidents WHERE correlation_id=? AND subject=? AND state='open'",
            (correlation_id, subject),
        ).fetchone()

        if row:
            incident_id, alert_count, old_score, old_confidence, first_seen = row
            self.conn.execute(
                "UPDATE incidents SET severity=?,risk_score=MAX(risk_score,?),"
                "confidence=MAX(confidence,?),evidence_strength=MAX(evidence_strength,?),"
                "last_seen=?,alert_count=?,"
                "mitre_techniques=?,recommended_action=? WHERE incident_id=?",
                (severity, int(risk_score), float(evidence_strength),
                 float(evidence_strength), ts,
                 alert_count + len(contributing),
                 json.dumps(sorted(set(mitre_techniques or []))), recommended_action, incident_id),
            )
        else:
            incident_id = uuid.uuid4().hex
            first_seen = ts
            self.conn.execute(
                "INSERT INTO incidents(incident_id,correlation_id,subject,title,severity,"
                "risk_score,confidence,evidence_strength,state,mitre_techniques,"
                "recommended_action,alert_count,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?,?,'open',?,?,?,?,?)",
                (incident_id, correlation_id, subject, title, severity, int(risk_score),
                 float(evidence_strength), float(evidence_strength),
                 json.dumps(sorted(set(mitre_techniques or []))),
                 recommended_action, len(contributing), ts, ts),
            )
        for item in contributing:
            self._link_incident_alert(incident_id, item, ts, require_alert_ids)
        if reason is not None:
            self._record_correlation_reason(incident_id, reason, ts)
        # Tham chiếu treo bị TỪ CHỐI, không lưu im lặng. Một incident trỏ tới
        # bằng chứng không tồn tại còn tệ hơn một incident không có tham chiếu
        # nào: cái sau nhìn ra được là thiếu, cái trước trông như đầy đủ.
        self._link_incident_refs(incident_id, "evidence", evidence_refs, ts)
        self._link_incident_refs(incident_id, "asset", asset_refs, ts)
        return {"incident_id": incident_id, "first_seen": first_seen, "last_seen": ts}

    def _link_incident_alert(self, incident_id: str, item: dict, ts: float,
                             require_alert_ids: bool) -> None:
        """One contributing-alert row (Task 082-A, R-A3).

        A positive `alert_id` must name an existing `alerts.id`: validated and inserted
        by ONE conditional INSERT under the incident transaction's write reservation,
        so a concurrent retention DELETE on another connection either commits first
        (-> refusal here) or waits and then sees this row (-> alert kept). Zero rows
        is never success: either the exact row already exists (idempotent) or the
        alert is gone (`IncidentLinkError`). `alert_id` 0 means "not linked"."""
        rule_id = str(item.get("rule_id", ""))
        alert_ts = float(item.get("ts", ts))
        severity = str(item.get("severity", "info"))
        detail = str(item.get("detail", ""))[:500]
        try:
            alert_id = int(item.get("alert_id", 0) or 0)
        except (TypeError, ValueError):
            alert_id = -1
        if alert_id < 0 or (alert_id == 0 and require_alert_ids):
            raise IncidentLinkError(
                "alert", str(item.get("alert_id", "")),
                f"tham chiếu alert không hợp lệ: {item.get('alert_id')!r} (cần alerts.id đã lưu)")
        if alert_id == 0:
            self.conn.execute(
                "INSERT OR IGNORE INTO incident_alerts"
                "(incident_id,rule_id,alert_ts,severity,detail,alert_id) VALUES(?,?,?,?,?,0)",
                (incident_id, rule_id, alert_ts, severity, detail))
            return
        inserted = self.conn.execute(
            "INSERT OR IGNORE INTO incident_alerts"
            "(incident_id,rule_id,alert_ts,severity,detail,alert_id) "
            "SELECT ?,?,?,?,?,? WHERE EXISTS (SELECT 1 FROM alerts WHERE id=?)",
            (incident_id, rule_id, alert_ts, severity, detail, alert_id, alert_id)).rowcount
        if inserted == 1:
            return
        if self.conn.execute("SELECT 1 FROM alerts WHERE id=?", (alert_id,)).fetchone() is None:
            raise IncidentLinkError(
                "alert", str(alert_id), f"tham chiếu alert treo: {alert_id} không có trong alerts.id")

    # Bảng gốc cho từng loại tham chiếu. Không có bảng nào ở đây do Phase 1
    # tạo ra — đó là điều kiện: tái dùng khoá chính đã có, không mở namespace
    # thứ hai. `response_job` không nằm trong bảng này vì `response_jobs` đã
    # có sẵn cột `incident_id`; xem `incident_response_jobs()`.
    _REF_SOURCES = {
        "evidence": ("events", "event_id"),
        "asset": ("graph_entities", "entity_id"),
    }

    def _link_incident_refs(self, incident_id: str, kind: str, refs, ts: float) -> None:
        if not refs:
            return
        table, column = self._REF_SOURCES[kind]
        # Task 081-R2 (P2-01): the existence check and the INSERT must be atomic at
        # the SQLite boundary, not only under this connection's Python lock: another
        # Store has its own connection and lock, and its size cap could delete and
        # commit the event between a separate SELECT and INSERT. Each reference is
        # therefore written by ONE conditional `INSERT ... SELECT ... WHERE EXISTS`,
        # always inside a transaction holding the write reservation:
        #   - no open transaction: `BEGIN IMMEDIATE` (bounded by busy_timeout), and
        #     commit only after every reference validated;
        #   - caller-owned transaction (open_or_update_incident has already written
        #     the incident row): a SAVEPOINT, never a nested BEGIN and never a commit
        #     of the caller's work. The INSERT takes the write lock itself; WAL refuses
        #     a write from a stale snapshot (SQLITE_BUSY_SNAPSHOT) rather than act on it.
        # Lock order is always Python lock -> SQLite reservation, as for every write.
        with self.conn.locked():
            owned = not self.conn.in_transaction
            self.conn.execute("BEGIN IMMEDIATE" if owned else "SAVEPOINT link_incident_refs")
            try:
                self._link_incident_refs_locked(incident_id, kind, refs, ts, table, column)
            except BaseException:
                # SQLite may already have rolled the whole transaction back itself
                # (e.g. SQLITE_FULL); then there is nothing left to undo here, and a
                # second error must not hide the original one.
                if self.conn.in_transaction:
                    if owned:
                        self.conn.execute("ROLLBACK")
                    else:
                        self.conn.execute("ROLLBACK TO link_incident_refs")
                        self.conn.execute("RELEASE link_incident_refs")
                raise
            if owned:
                self.conn.commit()
            else:
                self.conn.execute("RELEASE link_incident_refs")

    def _link_incident_refs_locked(self, incident_id: str, kind: str, refs, ts: float,
                                   table: str, column: str) -> None:
        # `events.event_id` only has the partial index `WHERE event_id != ''`; the
        # predicate is restated so SQLite can use it (see `existing_event_ids`).
        nonempty = f" AND {column} != ''" if table == "events" else ""
        for raw in refs:
            ref = str(raw)
            if not ref:
                raise ValueError(f"tham chiếu {kind} rỗng")
            inserted = self.conn.execute(
                "INSERT OR IGNORE INTO incident_refs(incident_id,ref_kind,ref_id,ts) "
                f"SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM {table} WHERE {column}=?{nonempty})",
                (incident_id, kind, ref, ts, ref)).rowcount
            if inserted == 1:
                continue
            # Zero rows: either the target is gone, or this exact reference already
            # exists (INSERT OR IGNORE). Same transaction, same write reservation, so
            # this answer cannot change underneath us. Only the second is success.
            exists = self.conn.execute(
                f"SELECT 1 FROM {table} WHERE {column}=?{nonempty} LIMIT 1", (ref,)
            ).fetchone()
            if exists is None:
                raise IncidentLinkError(
                    kind, ref, f"tham chiếu {kind} treo: {ref!r} không có trong {table}.{column}")

    # 'analyst_promoted': một người đã nâng mục vùng xám lên incident. Không
    # rule nào "tạo" ra nó; `rule_id` là rule của tín hiệu gốc.
    _REASON_KINDS = {"rule_combination", "threshold_count", "analyst_promoted"}

    def _record_correlation_reason(self, incident_id: str, reason: dict, ts: float) -> None:
        """Ghi MỘT lý do gộp. Mọi trường đều là đầu vào luật hoặc số đo được.

        Không nhận trường lạ: một khoá không ai đọc là chỗ để nhét văn xuôi vào
        sau này, và lúc đó thì "structured" chỉ còn là tên gọi.
        """
        unknown = set(reason) - {
            "reason_kind", "rule_id", "subject", "window_s", "required_rules",
            "observed_rules", "min_count", "observed_count",
            "first_contributing_ts", "last_contributing_ts",
        }
        if unknown:
            raise ValueError(f"lý do gộp có trường lạ: {sorted(unknown)}")
        kind = str(reason.get("reason_kind", ""))
        if kind not in self._REASON_KINDS:
            raise ValueError(f"reason_kind không hợp lệ: {kind!r}")
        rule_id = str(reason.get("rule_id", ""))
        if not rule_id:
            raise ValueError("lý do gộp phải trỏ về rule đã tạo ra nó")
        self.conn.execute(
            "INSERT OR IGNORE INTO incident_correlation_reasons("
            "incident_id,reason_kind,rule_id,subject,window_s,required_rules,"
            "observed_rules,min_count,observed_count,first_contributing_ts,"
            "last_contributing_ts,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (incident_id, kind, rule_id, str(reason.get("subject", "")),
             float(reason.get("window_s", 0.0)),
             json.dumps(sorted(str(r) for r in reason.get("required_rules", ()))),
             json.dumps(sorted(str(r) for r in reason.get("observed_rules", ()))),
             int(reason.get("min_count", 0) or 0),
             int(reason.get("observed_count", 0) or 0),
             float(reason.get("first_contributing_ts", 0.0)),
             float(reason.get("last_contributing_ts", 0.0)), ts),
        )

    # --- đọc ---

    def incident_correlation_reasons(self, incident_id: str) -> list[dict]:
        """Vì sao những alert này là MỘT sự việc. Thứ tự cố định để so được."""
        rows = self.conn.execute(
            "SELECT reason_kind,rule_id,subject,window_s,required_rules,observed_rules,"
            "min_count,observed_count,first_contributing_ts,last_contributing_ts "
            "FROM incident_correlation_reasons WHERE incident_id=? "
            "ORDER BY first_contributing_ts, rule_id", (str(incident_id),),
        ).fetchall()
        return [{
            "reason_kind": r[0], "rule_id": r[1], "subject": r[2], "window_s": r[3],
            "required_rules": json.loads(r[4]), "observed_rules": json.loads(r[5]),
            "min_count": r[6], "observed_count": r[7],
            "first_contributing_ts": r[8], "last_contributing_ts": r[9],
        } for r in rows]

    def incident_refs(self, incident_id: str, kind: str = "") -> list[dict]:
        if kind and kind not in self._REF_SOURCES:
            raise ValueError(f"loại tham chiếu không hợp lệ: {kind!r}")
        sql = "SELECT ref_kind,ref_id FROM incident_refs WHERE incident_id=?"
        params: list = [str(incident_id)]
        if kind:
            sql += " AND ref_kind=?"
            params.append(kind)
        rows = self.conn.execute(sql + " ORDER BY ref_kind, ref_id", params).fetchall()
        return [{"ref_kind": r[0], "ref_id": r[1]} for r in rows]

    def incident_response_jobs(self, incident_id: str) -> list[str]:
        """Job của một incident, ĐỌC RA từ `response_jobs.incident_id`.

        Không có bảng liên kết riêng: cột đó đã tồn tại từ 2.0, và một bản chép
        thứ hai chỉ thêm một chỗ để lệch.
        """
        rows = self.conn.execute(
            "SELECT job_id FROM response_jobs WHERE incident_id=? ORDER BY job_id",
            (str(incident_id),),
        ).fetchall()
        return [r[0] for r in rows]

    def existing_event_ids(self, refs) -> list[str]:
        """Lọc lấy những `event_id` THỰC SỰ còn trong bảng `events`.

        Vì sao cần bước lọc này thay vì để `_link_incident_refs` ném lỗi: giữ
        dung lượng có thể đã xoá event cũ trong lúc incident mở ra muộn hơn.
        Nếu để lỗi bay lên, một event bị dọn theo chính sách lưu trữ sẽ làm
        SẬP đường xử lý alert — một cơ chế dọn dẹp bình thường không được phép
        biến thành sự cố.

        Ranh giới vì thế là: bên gọi chỉ đưa vào thứ đã kiểm; `Store` vẫn từ
        chối thẳng tham chiếu treo, để lỗi lập trình không lọt qua im lặng.

        Tất định: cùng tập vào + cùng database cho ra cùng danh sách, đã sắp.
        """
        wanted = sorted({str(ref) for ref in refs if str(ref)})
        if not wanted:
            return []
        found: list = []
        # Chia lô: một câu IN với vài nghìn tham số vượt trần biến của SQLite.
        for start in range(0, len(wanted), 200):
            batch = wanted[start:start + 200]
            placeholders = ",".join("?" * len(batch))
            # `event_id != ''` KHÔNG thừa. Index trên `event_id` là index MỘT
            # PHẦN (`WHERE event_id != ''`), vì 892 nghìn dòng có sẵn từ schema
            # v4 mang chuỗi rỗng. SQLite chỉ dùng được index một phần khi câu
            # truy vấn CHỨNG MINH được vị từ của nó — mà một tham số ràng buộc
            # thì không chứng minh được gì.
            #
            # Đo trên database production, 1.837.445 dòng:
            #     không có vị từ:  256,93 ms   SCAN events
            #     có vị từ:          0,18 ms   SEARCH ... USING COVERING INDEX
            #
            # Đây là ĐƯỜNG NÓNG: chạy mỗi lần correlation mở một incident. Cùng
            # một cái bẫy đã làm agent đốt trọn một nhân CPU ở 2.0, và tôi vừa
            # đặt lại nó ở Phase 1.
            rows = self.conn.execute(
                f"SELECT event_id FROM events WHERE event_id != '' "
                f"AND event_id IN ({placeholders})",
                batch,
            ).fetchall()
            found.extend(r[0] for r in rows)
        return sorted(set(found))

    def incidents_for_alert(self, alert_id: int) -> list[str]:
        """Cùng một alert thuộc những incident nào.

        Tiêu chí chấp nhận của Phase 1: một event không được âm thầm nằm trong
        hai incident mâu thuẫn nhau mà không có quan hệ tường minh. Trước v10
        câu hỏi này KHÔNG trả lời được — liên kết là cặp (rule_id, alert_ts), mà
        `alert_ts` thì bị gộp trùng làm dịch đi. Với `alert_id` thì nó là một
        câu truy vấn, nên "âm thầm" không còn là trạng thái có thể xảy ra.
        """
        if int(alert_id) <= 0:
            return []
        rows = self.conn.execute(
            "SELECT DISTINCT incident_id FROM incident_alerts WHERE alert_id=? "
            "ORDER BY incident_id", (int(alert_id),),
        ).fetchall()
        return [r[0] for r in rows]

    def entity_ids_for_key(self, canonical_key: str, limit: int = 20) -> list[str]:
        """Thực thể trong đồ thị mang đúng khoá này. Dùng để nối incident với
        tài sản mà KHÔNG tạo bảng ánh xạ mới: `graph_entities.canonical_key` đã
        là chỗ trả lời câu hỏi 'MAC/IP này là thực thể nào'."""
        key = str(canonical_key)
        if not key:
            return []
        rows = self.conn.execute(
            "SELECT entity_id FROM graph_entities WHERE canonical_key=? "
            "ORDER BY entity_id LIMIT ?", (key, int(limit)),
        ).fetchall()
        return [r[0] for r in rows]

    def incident_alert_ids(self, incident_id: str) -> list[int]:
        """`alerts.id` của các alert đóng góp. Dòng cũ (v9) có alert_id=0 và
        bị bỏ qua — chúng không có tham chiếu, và bịa ra một cái thì tệ hơn."""
        rows = self.conn.execute(
            "SELECT DISTINCT alert_id FROM incident_alerts "
            "WHERE incident_id=? AND alert_id>0 ORDER BY alert_id",
            (str(incident_id),),
        ).fetchall()
        return [int(r[0]) for r in rows]

    def set_incident_state(self, incident_id: str, state: str) -> bool:
        if state not in {"open", "investigating", "contained", "resolved", "false_positive"}:
            raise ValueError("invalid incident state")
        result = self.conn.execute(
            "UPDATE incidents SET state=?,last_seen=? WHERE incident_id=?",
            (state, time.time(), incident_id),
        )
        self.conn.commit()
        return result.rowcount > 0

    def list_incidents(self, limit: int = 200, include_closed: bool = True) -> list[dict]:
        query = (
            "SELECT incident_id,correlation_id,subject,title,severity,risk_score,confidence,"
            "state,mitre_techniques,recommended_action,alert_count,first_seen,last_seen "
            "FROM incidents "
        )
        if not include_closed:
            query += "WHERE state IN ('open','investigating') "
        query += "ORDER BY risk_score DESC, last_seen DESC LIMIT ?"
        rows = self.conn.execute(query, (int(limit),)).fetchall()
        return [{
            "incident_id": r[0], "correlation_id": r[1], "subject": r[2], "title": r[3],
            "severity": r[4], "risk_score": r[5], "confidence": r[6], "state": r[7],
            "mitre_techniques": json.loads(r[8] or "[]"), "recommended_action": r[9],
            "alert_count": r[10], "first_seen": r[11], "last_seen": r[12],
        } for r in rows]

    def incident(self, incident_id: str) -> dict | None:
        """Một dòng incident theo id. `None` nếu không có.

        `list_incidents` đã trả về cùng các cột, nhưng lấy 200 dòng rồi lọc một
        dòng là đọc thừa — và một báo cáo sự cố tra đúng một incident.
        """
        row = self.conn.execute(
            "SELECT incident_id,correlation_id,subject,title,severity,risk_score,"
            "confidence,state,mitre_techniques,recommended_action,alert_count,"
            "first_seen,last_seen FROM incidents WHERE incident_id=?",
            (str(incident_id),),
        ).fetchone()
        if row is None:
            return None
        return {
            "incident_id": row[0], "correlation_id": row[1], "subject": row[2],
            "title": row[3], "severity": row[4], "risk_score": row[5],
            "confidence": row[6], "state": row[7],
            "mitre_techniques": json.loads(row[8] or "[]"),
            "recommended_action": row[9], "alert_count": row[10],
            "first_seen": row[11], "last_seen": row[12],
        }

    def incident_subjects(self, incident_id: str) -> list[str]:
        """Đối tượng của một incident — điểm bắt đầu cho một cuộc điều tra.

        Gồm cả `subject` của chính incident và `subject` của các alert thuộc
        về nó: correlation ghép theo một đối tượng, nhưng các alert bên trong
        có thể trỏ tới nhiều đối tượng khác nhau, và bỏ sót chúng nghĩa là bắt
        đầu điều tra từ một nửa sự việc.
        """
        row = self.conn.execute(
            "SELECT subject FROM incidents WHERE incident_id=?", (str(incident_id),)
        ).fetchone()
        subjects = [row[0]] if row else []
        subjects.extend(
            item[0] for item in self.conn.execute(
                "SELECT DISTINCT a.subject FROM alerts a "
                "JOIN incident_alerts ia ON ia.rule_id=a.rule_id AND ia.alert_ts=a.ts "
                "WHERE ia.incident_id=? LIMIT 50", (str(incident_id),)
            ).fetchall()
        )
        return [s for s in dict.fromkeys(subjects) if s]

    def incident_alerts(self, incident_id: str, limit: int = 500) -> list[dict]:
        rows = self.conn.execute(
            "SELECT rule_id,alert_ts,severity,detail FROM incident_alerts "
            "WHERE incident_id=? ORDER BY alert_ts ASC LIMIT ?", (incident_id, int(limit)),
        ).fetchall()
        return [{"rule_id": r[0], "ts": r[1], "severity": r[2], "detail": r[3]} for r in rows]

    def revoke_endpoint(self, endpoint_id: str) -> bool:
        """Thu hồi một probe/endpoint. Xoá hẳn dòng chứ không chỉ đổi status:
        `get_endpoint_by_fingerprint` là thứ duy nhất log_ingest tra cứu, nên
        thu hồi phải làm cho fingerprint đó biến mất, không để lại đường vào."""
        result = self.conn.execute(
            "DELETE FROM fleet_endpoints WHERE endpoint_id=?", (endpoint_id,)
        )
        self.conn.commit()
        return result.rowcount > 0

    def set_collector_health(
        self, component: str, backend: str, healthy: bool, detail: str,
        *, state: str | None = None, started_ts: float | None = None,
        last_heartbeat: float | None = None, last_event: float | None = None,
        restart_count: int | None = None, dropped_events: int | None = None,
        error_message: str = "",
    ) -> None:
        """Upsert a detailed collector state while preserving unspecified counters.

        `dropped_events` nghĩa là: **số event telemetry mà thành phần này đã
        quan sát được nhưng không giao đi**, tính từ lúc nó khởi động. Trước
        đây trường này không được định nghĩa ở đâu và chỉ có hai hàng bus ghi
        vào, nên `kernel_telemetry.file_write` hiện `dropped_events = 0` trong
        khi `detail` nói "đã bỏ 13992 event do giới hạn tốc độ" — thứ đọc được
        bằng mắt biết là có mất, thứ đọc được bằng máy nói là không.

        Thuộc về trường này: gói bị bỏ vì trần tốc độ, event bị bỏ vì hàng đợi
        đầy. Cả hai đều là mất MỘT event một.

        KHÔNG thuộc về trường này:

        - Người xem giao diện đọc chậm (`evidence_feed`). Đó là giới hạn màn
          hình, không phải mất telemetry — event vẫn nằm nguyên trong database.
        - Tràn trần khoá của `FlowAggregator`. Đơn vị khác hẳn: mất một KHOÁ
          gộp, không phải một event. Cộng chung vào đây sẽ ra một con số không
          còn nghĩa gì. Nó ở lại `detail`.

        Truyền None để GIỮ NGUYÊN giá trị cũ; truyền một số để ghi đè.
        """
        now_ts = time.time()
        current = self.conn.execute(
            "SELECT started_ts,last_heartbeat,last_event,restart_count,dropped_events "
            "FROM collector_health WHERE component=?", (component,)
        ).fetchone()
        old = current or (0.0, 0.0, 0.0, 0, 0)
        resolved_state = state or ("running" if healthy else "degraded")
        values = (
            component, backend, int(healthy), detail, now_ts, resolved_state,
            started_ts if started_ts is not None else (old[0] or now_ts),
            last_heartbeat if last_heartbeat is not None else (old[1] or now_ts),
            last_event if last_event is not None else old[2],
            restart_count if restart_count is not None else old[3],
            dropped_events if dropped_events is not None else old[4],
            error_message,
        )
        self.conn.execute(
            "INSERT OR REPLACE INTO collector_health("
            "component,backend,healthy,detail,updated_ts,state,started_ts,last_heartbeat,"
            "last_event,restart_count,dropped_events,error_message) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            values,
        )
        self.conn.commit()

    def touch_collector_event(self, component: str, event_ts: float | None = None) -> None:
        """Record event progress at most once every five seconds per component."""
        now_ts = time.time()
        if now_ts - self._health_touch.get(component, 0.0) < 5.0:
            return
        self._health_touch[component] = now_ts
        changed = self.conn.execute(
            "UPDATE collector_health SET last_event=?,last_heartbeat=?,updated_ts=? WHERE component=?",
            (event_ts or now_ts, now_ts, now_ts, component),
        ).rowcount
        if not changed:
            self.set_collector_health(
                component, component, True, "events observed", state="running",
                last_event=event_ts or now_ts,
            )
        else:
            self.conn.commit()

    def set_system_health(
        self, metric: str, value: float, unit: str, state: str = "healthy", detail: str = "",
    ) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO system_health(metric,value,unit,state,detail,updated_ts) "
            "VALUES(?,?,?,?,?,?)",
            (metric, float(value), unit, state, detail, time.time()),
        )
        self.conn.commit()

    def system_health(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT metric,value,unit,state,detail,updated_ts FROM system_health ORDER BY metric"
        ).fetchall()
        return [
            {"metric": row[0], "value": row[1], "unit": row[2], "state": row[3],
             "detail": row[4], "updated_ts": row[5]}
            for row in rows
        ]

    STALE_HEALTH_S = 7 * 86400.0

    def retire_stale_health(self, max_age_s: float = STALE_HEALTH_S) -> list[str]:
        """Xoá dòng sức khoẻ không ai cập nhật quá `max_age_s`; trả về tên đã xoá.

        Máy thật 29/09/2026: `arp_ndp_dhcp`, `dns_packet_monitor`,
        `port_monitor` — collector scapy cũ đã bị gỡ khỏi lõi — vẫn hiện
        "stopped" với heartbeat 31 ngày trước. Một thành phần đang sống ghi lại
        dòng của nó ngay khi chạy, nên dòng cũ hơn một tuần là dòng mồ côi và
        làm màn hình sức khoẻ nói sai.
        """
        cutoff = time.time() - max(3600.0, float(max_age_s))
        stale = [row[0] for row in self.conn.execute(
            "SELECT component FROM collector_health WHERE updated_ts < ? ORDER BY component",
            (cutoff,)).fetchall()]
        if stale:
            with self.conn:
                self.conn.execute("DELETE FROM collector_health WHERE updated_ts < ?", (cutoff,))
        return stale

    def collector_health(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT component,backend,healthy,detail,updated_ts,state,started_ts,last_heartbeat,"
            "last_event,restart_count,dropped_events,error_message "
            "FROM collector_health ORDER BY component"
        ).fetchall()
        now_ts = time.time()
        return [
            {"component": row[0], "backend": row[1], "healthy": bool(row[2]),
             "detail": row[3], "updated_ts": row[4], "state": row[5],
             "started_ts": row[6], "last_heartbeat": row[7], "last_event": row[8],
             "restart_count": row[9], "dropped_events": row[10],
             "error_message": row[11], "uptime_s": max(0.0, now_ts - row[6]) if row[6] else 0.0}
            for row in rows
        ]

    def recent_audit_logs(self, since_ts: float = 0.0, limit: int = 2000) -> list[dict]:
        """Nhật ký hành động đã chạy, mới nhất trước. UI dùng để đếm ô "Hành
        động đã thực hiện" ở tab Báo cáo — trước đây ô đó luôn hiện "—" vì
        không có accessor nào đọc bảng audit_log từ phía UI."""
        import json

        rows = self.conn.execute(
            "SELECT ts, action_id, params, result FROM audit_log "
            "WHERE ts >= ? ORDER BY ts DESC LIMIT ?",
            (since_ts, limit),
        ).fetchall()
        out = []
        for ts, action_id, params, result in rows:
            try:
                parsed = json.loads(params) if params else {}
            except (ValueError, TypeError):
                parsed = {}
            out.append({"ts": ts, "action_id": action_id, "params": parsed, "result": result})
        return out

    def close(self) -> None:
        self.conn.close()
