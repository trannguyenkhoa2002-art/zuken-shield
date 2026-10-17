"""Bounded database backups, retention budget and quarantine accounting (Task 082-C).

Design: `SHIELD_TASK082_BACKUP_QUARANTINE_DESIGN.md` §2-§4.

* The copy is `VACUUM INTO` on a read-only connection in a SUPERVISED CHILD PROCESS
  (Task 082-C-R1) - never the shared Store connection or its lock. The parent enforces
  one end-to-end deadline (copy + verification), a WAL ceiling, the free-space reserve and
  shutdown cancellation: graceful cancel, at most the grace period, then SIGKILL and a
  verified reap. Reader release is proven by the reaped child, not by a controller return.
* Output goes to a `*.partial` file created O_CREAT|O_EXCL|O_NOFOLLOW (0600) relative to
  a directory fd opened through the Task 081 trusted-root traversal; SQLite reaches it as
  `/proc/self/fd/<dirfd>/<name>`, so no path component is resolved again.
* `PRAGMA integrity_check` runs on the COMPLETED copy only. A copy that fails it is renamed
  `*.failed-integrity` (quarantine family, never auto-deleted) and is never published.
* Publication: inode re-check, fsync(file), `renameat2(RENAME_NOREPLACE)` within the
  directory fd (atomically refusing an existing name; fails closed where unsupported),
  fsync(directory), then the verification record. Task 082-C-R2: these steps run IN THE
  WORKER too, under the same absolute deadline, so a blocking fsync or rename is ended by
  the same cancel/SIGKILL/reap as the copy. The worker refuses to rename once the deadline
  has passed or it was cancelled; the parent reports success only for a publication that
  was durable BEFORE the deadline, and classifies everything else from the physical state:
  not published (partial still ours), or published but not confirmed durable in time
  (`PublicationIndeterminateError`; the published file is never deleted).
* One backup or recovery operation at a time per backup directory: an exclusive `flock`
  that the worker inherits. Stale partials are removed only while it is held.

Sizes follow the established Shield configuration convention: "MB" settings are
multiplied by 1024**2 (`SHIELD_DATABASE_MAX_MB`, `SHIELD_PCAP_MAX_MB`).
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import json
import os
import queue
import re
import secrets
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from shield.agent import storage_health
from shield.common import sqlite_errors

MIB = 1024 * 1024

FAMILY_ORDER = ("daily", "manual", "pre-upgrade", "pre-migration")   # budget pruning order
FAMILY_PATTERNS = {
    "daily": re.compile(r"^shield-(\d+)\.db$"),
    "manual": re.compile(r"^shield-manual-(\d+)\.db$"),
    "pre-upgrade": re.compile(r"^shield-pre-upgrade-(\d+)\.db$"),
    "pre-migration": re.compile(r"^shield-pre-migration-v\d+-(\d+)\.db$"),
}
# `-journal`: SQLite's rollback journal of the copy's output, left behind if the process dies.
PARTIAL_PATTERN = re.compile(
    r"^(?P<final>[A-Za-z0-9._-]+\.db)\.(?P<token>[0-9a-f]{16})\.partial(?:-journal)?$")
# Fixed-name temporaries of the pre-082-C writer (`<destination>.tmp`, plus its journal).
LEGACY_TEMP_PATTERN = re.compile(
    r"^shield-(?:manual-|pre-upgrade-|pre-migration-v\d+-)?\d+\.db\.tmp(?:-journal)?$")
QUARANTINE_PATTERN = re.compile(
    r"\.(?:corrupt\.\d+(?:-\d+)?|salvaged|failed-integrity)(?:\.salvaged)?(?:-wal|-shm|-journal)?$")
MANIFEST_NAME = ".shield-backup-verified.json"
# The random temporary name the manifest is written under before its rename (as
# `store._write_private_file` names it). Left behind only by a writer that died.
MANIFEST_TEMP_PATTERN = re.compile(r"^\.shield-backup-verified\.json\.[0-9a-f]{16}\.tmp$")


def _env_number(name: str, default: float, low: float, high: float) -> float:
    try:
        value = float(os.environ.get(name, default))
    except ValueError:
        return default
    return min(high, max(low, value))


@dataclass(frozen=True)
class BackupLimits:
    """Provisional DEC-2 values; the final ones come from Task 082-D measurements."""

    max_seconds: float = 300.0
    grace_seconds: float = 5.0
    wal_ceiling_bytes: int = 512 * MIB
    poll_seconds: float = 0.05
    reserve_check_seconds: float = 1.0
    keep: int = 3
    premigration_keep: int = 2
    budget_bytes: int = 6144 * MIB

    @classmethod
    def from_env(cls) -> "BackupLimits":
        thresholds = storage_health.StorageThresholds.from_env()
        return cls(
            max_seconds=_env_number("SHIELD_BACKUP_MAX_SECONDS", 300, 1, 86400),
            grace_seconds=_env_number("SHIELD_BACKUP_GRACE_SECONDS", 5, 0.1, 60),
            wal_ceiling_bytes=thresholds.wal_warning_mib * MIB,
            keep=int(_env_number("SHIELD_BACKUP_KEEP", 3, 1, 100)),
            premigration_keep=int(_env_number("SHIELD_PREMIGRATION_KEEP", 2, 1, 100)),
            budget_bytes=int(_env_number("SHIELD_BACKUP_MAX_TOTAL_MB", 6144, 64, 1024 * 1024)) * MIB,
        )


def quarantine_budget_bytes() -> int:
    return int(_env_number("SHIELD_QUARANTINE_MAX_MB", 4096, 64, 1024 * 1024)) * MIB


class BackupError(RuntimeError):
    """A backup that was not published as a verified copy. `outcome` is machine-readable:

    skipped_budget, skipped_low_space, skipped_busy, skipped_disabled, aborted_deadline,
    aborted_wal_ceiling, aborted_wal_unknown, aborted_reserve, aborted_shutdown,
    failed_enospc, failed_io, failed_integrity, interrupt_unresponsive, refused_unsafe."""

    def __init__(self, outcome: str, detail: str, **info: Any) -> None:
        super().__init__(f"backup {outcome}: {detail}")
        self.outcome = outcome
        self.detail = detail
        self.info = info


# ---------------------------------------------------------------------------- inventory


@dataclass
class Entry:
    name: str
    kind: str                  # managed | partial | legacy_temp | manifest_temp | quarantine | manifest | unmanaged
    family: str | None
    ts: int
    size: int
    ino: int
    dev: int
    mtime_ns: int
    regular: bool
    verified: bool = False
    # Task 082-C-R2F: why a managed file the verification record knows about is NOT verified
    # ("pending": published or possibly published, never registered; "identity_mismatch":
    # the name now holds a different file; "manifest_unreadable"). Such a file is never
    # pruned automatically - only an operator resolves it. Task 082-C-R4/R5:
    # "provenance_undetermined" (no record, no baseline) and "unmatched" (a readable record
    # that does not list this file).
    unresolved: str | None = None

    def identity(self) -> tuple[int, int, int, int]:
        return (self.dev, self.ino, self.size, self.mtime_ns)


def family_of(name: str) -> tuple[str | None, int]:
    for family, pattern in FAMILY_PATTERNS.items():
        match = pattern.match(name)
        if match:
            return family, int(match.group(1))
    return None, 0


def inventory(dfd: int, manifest: dict | None = None) -> list[Entry]:
    """Every name in the directory, classified WITHOUT following symlinks."""
    entries: list[Entry] = []
    verified = (manifest or {}).get("entries", {})
    for name in os.listdir(dfd):
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        regular = stat.S_ISREG(st.st_mode)
        family, ts = family_of(name)
        if name in (MANIFEST_NAME, LOCK_NAME):
            kind = "manifest"
        elif family is not None and regular:
            kind = "managed"
        elif PARTIAL_PATTERN.match(name) and regular:
            kind = "partial"
        elif LEGACY_TEMP_PATTERN.match(name) and regular:
            kind = "legacy_temp"
        elif MANIFEST_TEMP_PATTERN.match(name) and regular:
            kind = "manifest_temp"
        elif QUARANTINE_PATTERN.search(name):
            kind = "quarantine"
        else:
            kind = "unmanaged"         # includes symlinks/directories with managed names
        record = verified.get(name) if kind == "managed" else None
        is_verified = bool(record and record.get("integrity") == "ok" and [
            record.get("dev"), record.get("ino"), record.get("size"), record.get("mtime_ns")]
            == [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns])
        unresolved = None
        if kind == "managed" and (manifest or {}).get("unreadable"):
            # nothing can be proven about any file (R4: also an undetermined provenance)
            unresolved = str((manifest or {}).get("unresolved_reason") or "manifest_unreadable")
        elif record is not None and not is_verified:
            unresolved = ("pending" if record.get("state") == "pending" and [record.get("dev"), record.get("ino")]
                          == [st.st_dev, st.st_ino] else "identity_mismatch")
        elif kind == "managed" and record is None and manifest is not None and not (manifest or {}).get("absent"):
            # Task 082-C-R5: a readable record that does not account for this recognized file
            # gives it NO provenance: unresolved, never deletable (a valid-but-incomplete record).
            unresolved = "unmatched"
        entries.append(Entry(name, kind, family if kind == "managed" else None, ts, st.st_size,
                             st.st_ino, st.st_dev, st.st_mtime_ns, regular, is_verified, unresolved))
    return entries


def _trusted_owner(uid: int) -> bool:
    """The verification record must belong to root or to this (service) user."""
    return uid in (0, os.geteuid())


def read_manifest(dfd: int) -> dict:
    """The verification record. Only a regular file owned by root/this user is trusted.

    Task 082-C-R2F: a record that EXISTS but cannot be trusted or parsed is reported as
    `{"entries": {}, "unreadable": True}`: then no file can be proven verified OR
    unregistered, so every managed file is treated as unresolved (never pruned), and the
    worker refuses to replace the record (`read_manifest_strict`)."""
    try:
        fd = os.open(MANIFEST_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    except FileNotFoundError:
        return {"entries": {}, "absent": True}
    except OSError as exc:
        # ELOOP: a symlink at the name; EACCES: unreadable; others: unusable.
        return {"entries": {}, "unreadable": True, "reason": f"cannot be opened ({exc.strerror or exc})"}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {"entries": {}, "unreadable": True, "reason": "not a regular file"}
        if not _trusted_owner(st.st_uid):
            return {"entries": {}, "unreadable": True, "reason": f"owned by uid {st.st_uid}, not trusted"}
        if st.st_size > 4 * MIB:
            return {"entries": {}, "unreadable": True, "reason": f"implausibly large ({st.st_size} B)"}
        data = b""
        while chunk := os.read(fd, 65536):
            data += chunk
        parsed = json.loads(data.decode("utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("entries"), dict):
            return parsed
        return {"entries": {}, "unreadable": True, "reason": "not a verification record"}
    except (OSError, ValueError) as exc:
        return {"entries": {}, "unreadable": True, "reason": f"malformed or truncated ({type(exc).__name__})"}
    finally:
        os.close(fd)


def read_manifest_strict(dfd: int) -> dict:
    """For REWRITING the record: an existing but unreadable record is never replaced (that
    would drop every earlier verification and pending entry)."""
    manifest = read_manifest(dfd)
    if manifest.get("unreadable"):
        raise _Refused("manifest", f"{MANIFEST_NAME} exists but cannot be trusted or parsed "
                                   f"({manifest.get('reason')}); it is not replaced (operator runbook)")
    return manifest


# ---------------------------------------------------------------------------- pruning


@dataclass
class PrunePlan:
    deletions: list[tuple[Entry, str]] = field(default_factory=list)     # (entry, reason)
    protected: dict[str, str] = field(default_factory=dict)              # name -> why
    managed_bytes_after: int = 0
    projected_total: int = 0
    budget_ok: bool = True
    suspended: str | None = None          # Task 082-C-R5: why no deletion is allowed at all


def plan_prune(entries: list[Entry], *, keep: int, premigration_keep: int, budget_bytes: int | None,
               incoming_bytes: int = 0, protected_names: frozenset[str] = frozenset(),
               allow_premigration: bool = False) -> PrunePlan:
    """Which managed backups to delete (pure; nothing is touched here).

    1. per family keep the newest `keep` (pre-migration: `premigration_keep`);
    2. global budget over all families + `incoming_bytes`: delete oldest daily, then manual,
       then pre-upgrade, then pre-migration, until the projected total fits;
    never: the newest file of a family, the newest VERIFIED file of a family, a name in
    `protected_names` (the current schema-step pre-migration copy), an UNRESOLVED file
    (Task 082-C-R2F: still counted in the totals, so budget pressure ends in a skipped
    backup, never in its deletion), or - unless `allow_premigration` (an audit record can
    be written) - any pre-migration file.
    """
    plan = PrunePlan()
    unresolved = sorted(e.name for e in entries if e.kind == "managed" and e.unresolved)
    if unresolved:
        # Task 082-C-R5 (coordinator decision): ANY unresolved recognized backup suspends ALL
        # automatic pruning in the directory - not just its own deletion - so an incomplete
        # record cannot silently change the available recovery set. Totals still count it.
        plan.suspended = f"pruning suspended: {len(unresolved)} unresolved backup(s) ({', '.join(unresolved[:5])})"
    by_family: dict[str, list[Entry]] = {f: [] for f in FAMILY_ORDER}
    for entry in entries:
        if entry.kind == "managed" and entry.family:
            by_family[entry.family].append(entry)
    for items in by_family.values():
        items.sort(key=lambda e: (e.ts, e.mtime_ns), reverse=True)
        if items:
            plan.protected.setdefault(items[0].name, "newest_of_family")
        newest_verified = next((e for e in items if e.verified), None)
        if newest_verified is not None:
            plan.protected[newest_verified.name] = "newest_verified_of_family"
    for name in protected_names:
        plan.protected[name] = "current_schema_step_pre_migration"
    for entry in entries:
        if entry.kind == "managed" and entry.unresolved:
            plan.protected[entry.name] = f"unresolved_{entry.unresolved}"     # Task 082-C-R2F
    doomed: set[str] = set()

    def eligible(entry: Entry) -> bool:
        if plan.suspended or entry.name in plan.protected or entry.name in doomed:
            return False
        return entry.family != "pre-migration" or allow_premigration

    for family, items in by_family.items():
        limit = premigration_keep if family == "pre-migration" else keep
        for entry in items[max(1, limit):]:
            if eligible(entry):
                doomed.add(entry.name)
                plan.deletions.append((entry, f"count>{limit}"))
    remaining = [e for items in by_family.values() for e in items if e.name not in doomed]
    total = sum(e.size for e in remaining) + incoming_bytes
    if budget_bytes is not None and total > budget_bytes:
        for family in FAMILY_ORDER:
            for entry in sorted(by_family[family], key=lambda e: (e.ts, e.mtime_ns)):
                if total <= budget_bytes:
                    break
                if eligible(entry):
                    doomed.add(entry.name)
                    plan.deletions.append((entry, "global_budget"))
                    total -= entry.size
    plan.projected_total = total
    plan.managed_bytes_after = total - incoming_bytes
    plan.budget_ok = budget_bytes is None or total <= budget_bytes
    return plan


def provenance_evidence(dfd: int) -> list[str]:
    """Task 082-C-R4: names showing that backup management happened here before - a backup
    family name (of ANY file type), a pre-082-C temporary, a quarantined copy or a record
    temporary. Shield's own `.partial` copies are not evidence (never published; a first
    backup that crashed before its pending record leaves only those)."""
    found = []
    for name in os.listdir(dfd):
        if (family_of(name)[0] is not None or LEGACY_TEMP_PATTERN.match(name)
                or QUARANTINE_PATTERN.search(name) or MANIFEST_TEMP_PATTERN.match(name)):
            found.append(name)
    return sorted(found)


# Task 082-C-R5: unresolved states that mean the record does not (or cannot) account for the
# physical inventory. A `pending` file IS represented (the R2F lifecycle) and is not here.
INCOMPLETE_PROVENANCE = ("unmatched", "identity_mismatch", "provenance_undetermined", "manifest_unreadable")


def provenance_gaps(entries: list[Entry]) -> dict[str, str]:
    """Recognized backups whose provenance the record does not establish (R5)."""
    return {e.name: str(e.unresolved) for e in entries
            if e.kind == "managed" and e.unresolved in INCOMPLETE_PROVENANCE}


def storage_provenance(dfd: int) -> tuple[str, str]:
    """Task 082-C-R4, from the filesystem only (read at the moment it is needed):

    `managed`      - a readable, trusted verification record exists;
    `damaged`      - a record exists but cannot be trusted or parsed;
    `fresh`        - no record and no provenance evidence (first use);
    `undetermined` - no record, but recognized backup state exists: whether these files
                     were managed (and which were pending/unresolved) cannot be known.
    The caller may also know (database baseline) that a record existed: `lost`."""
    manifest = read_manifest(dfd)
    if manifest.get("unreadable"):
        return "damaged", str(manifest.get("reason"))
    if not manifest.get("absent"):
        return "managed", "verification record readable"
    evidence = provenance_evidence(dfd)
    if evidence:
        return "undetermined", (f"backup_provenance_undetermined: no verification record, but {len(evidence)} "
                                f"recognized backup file(s) exist ({', '.join(evidence[:5])})")
    return "fresh", "no verification record and no recognized backup state"


def _deletion_refusal(dfd: int, entry: Entry) -> str | None:
    """Task 082-C-R4: the DESTRUCTIVE boundary. Provenance is re-derived here, at the moment
    of deletion (never from an earlier read): a recognized backup may be deleted only while
    a trusted record exists and does not mark it unresolved; Shield's own temporaries only
    in fresh or managed storage; nothing else ever."""
    state, why = storage_provenance(dfd)
    if entry.kind in ("partial", "manifest_temp"):
        return None if state in ("fresh", "managed") else f"{state}: {why}"
    if entry.kind not in ("managed", "legacy_temp"):
        return f"{entry.kind} files are never deleted automatically"
    if state != "managed":
        return f"{state}: {why}"
    # Task 082-C-R5: the CURRENT physical inventory against the CURRENT record. Any
    # unresolved recognized backup (unmatched, mismatched, pending) suspends every deletion;
    # the target itself must be a verified identity record (never "no record"); and the
    # newest verified copy of its family is never deleted - whatever plan asked for it.
    manifest = read_manifest(dfd)
    current = inventory(dfd, manifest)
    blocking = sorted(e.name for e in current if e.kind == "managed" and e.unresolved)
    if blocking:
        return f"pruning suspended: unresolved backup(s) {', '.join(blocking[:5])}"
    if entry.kind == "managed":
        record = manifest.get("entries", {}).get(entry.name)
        if record is None or not (record.get("integrity") == "ok" and [
                record.get("dev"), record.get("ino"), record.get("size"), record.get("mtime_ns")] == list(entry.identity())):
            return "no verified identity record for this file"
        family = family_of(entry.name)[0]
        newest_verified = max((e for e in current if e.kind == "managed" and e.verified and e.family == family),
                              key=lambda e: (e.ts, e.mtime_ns), default=None)
        if newest_verified is not None and newest_verified.name == entry.name:
            return "the newest verified copy of its family"
    return None


def unlink_if_unchanged(dfd: int, entry: Entry) -> str:
    """Delete `entry` only if the name still refers to the SAME regular file that was
    inspected. Never follows a symlink (unlinkat removes the name, not a target).
    Task 082-C-R4: and only if `_deletion_refusal` authorizes it now (`refused_provenance`)."""
    try:
        st = os.stat(entry.name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return "vanished"
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != entry.identity():
        return "changed_since_inspection"
    if _deletion_refusal(dfd, entry) is not None:
        return "refused_provenance"
    os.unlink(entry.name, dir_fd=dfd)
    return "deleted"


# ---------------------------------------------------------------------------- copy


# ---------------------------------------------------------------------------- supervised worker
#
# Task 082-C-R1: every long SQLite read of the live database or of a recovery source runs
# in a CHILD PROCESS (fork+exec via `subprocess`, so no SQLite state, lock or thread of the
# agent is inherited). The parent owns every bound - one deadline, WAL ceiling, free-space
# reserve, shutdown - and enforces it by: graceful cancel (a line on the worker's stdin,
# which makes the worker call `interrupt()`), at most `grace_seconds`, then SIGKILL, then a
# reap that is verified (exit status collected, /proc/<pid> gone). Only a reaped worker
# proves that its source connections and read snapshot are gone; a controller return is
# not proof. A worker that cannot be reaped even after SIGKILL (uninterruptible kernel
# I/O) is reported `worker_unkillable`, its handle is KEPT, and no further backup starts.

# Test hook: Python source executed in the worker before the operation. A module constant
# (never taken from the environment or a caller); empty in production.
WORKER_PREAMBLE = ""
LOCK_NAME = ".shield-backup.lock"
RENAME_NOREPLACE = 1


class NoReplaceUnsupported(OSError):
    """The atomic no-replace rename is not available: publication fails closed."""


def _load_renameat2():
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except (OSError, AttributeError):
        return None
    fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    fn.restype = ctypes.c_int
    return fn


_RENAMEAT2 = _load_renameat2()


def rename_noreplace(src_dfd: int, src: str, dst_dfd: int, dst: str) -> None:
    """renameat2(..., RENAME_NOREPLACE): atomically refuses an existing destination
    (`FileExistsError`) - never a check followed by an ordinary rename."""
    if _RENAMEAT2 is None:
        raise NoReplaceUnsupported(errno.ENOSYS, "renameat2 is not available")
    if _RENAMEAT2(src_dfd, os.fsencode(src), dst_dfd, os.fsencode(dst), RENAME_NOREPLACE) != 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EINVAL):
            raise NoReplaceUnsupported(err, f"RENAME_NOREPLACE unsupported here: {os.strerror(err)}")
        raise OSError(err, os.strerror(err), dst)


def rename_noreplace_unique(src_dfd: int, src: str, dst_dfd: int, base: str) -> str:
    """Move `src` to `base`, or `base-1`, `base-2`...: the first name that atomically did not
    exist. Returns the name used."""
    for index in range(1000):
        name = base if index == 0 else f"{base}-{index}"
        try:
            rename_noreplace(src_dfd, src, dst_dfd, name)
        except FileExistsError:
            continue
        return name
    raise OSError(errno.EEXIST, f"no free name for {base}")


def acquire_directory_lock(dfd: int) -> int | None:
    """Exclusive `flock` on the backup directory's lock file, or None when another
    operation (this or another process, or its surviving worker) holds it. The fd is
    passed to every worker, so the lock lives as long as either process lives."""
    fd = os.open(LOCK_NAME, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()):
        os.close(fd)
        raise BackupError("refused_unsafe", f"{LOCK_NAME} is not a private regular file")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    return fd


def release_directory_lock(fd: int | None) -> None:
    if fd is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


@dataclass
class WorkerResult:
    """What the supervisor observed. `reaped` is the proof of reader release."""

    outcome: str = "completed"          # completed | aborted_* | failed_* | worker_unkillable
    detail: str = ""
    phase: str = "starting"
    messages: list[dict] = field(default_factory=list)
    pid: int | None = None
    returncode: int | None = None
    reaped: bool = False
    process_gone: bool = False
    killed: bool = False
    cancel_to_exit_s: float | None = None
    spawn_to_first_message_s: float | None = None
    phase_times: dict[str, float] = field(default_factory=dict)
    # Task 082-C-R2: absolute monotonic arrival time of the FIRST message of each phase,
    # taken by the reader thread as the line arrives (not when the supervisor polls).
    message_at: dict[str, float] = field(default_factory=dict)
    took_s: float = 0.0
    wal_peak_bytes: int | None = None
    wal_samples: list[tuple[float, int | None]] = field(default_factory=list)
    reserve_checks: int = 0
    free_bytes_min: int | None = None
    stderr_tail: str = ""

    @property
    def reader_released(self) -> bool:
        return self.reaped and self.process_gone


def _wal_size(db_path: Path) -> int | None:
    try:
        return int(Path(str(db_path) + "-wal").stat().st_size)
    except FileNotFoundError:
        return 0
    except OSError:
        return None


# Worker error kinds -> outcomes. The publication kinds are Task 082-C-R2: the worker refuses
# (`deadline`, `cancelled`) or fails (`exists`, `unsupported`, `replaced`, `dir_fsync`) a step.
WORKER_ERROR_OUTCOMES = {
    "full": "failed_enospc", "corrupt": "failed_corrupt_source", "exists": "failed_destination_exists",
    "unsupported": "failed_publication_unsupported", "replaced": "refused_unsafe",
    "deadline": "aborted_deadline", "cancelled": "aborted_shutdown", "dir_fsync": "failed_io",
    "manifest": "refused_unsafe",
}


def worker_command(spec: dict[str, Any]) -> list[str]:
    """`python -I -c <fixed bootstrap> <spec json>`: isolated mode (no PYTHON* environment,
    no user site), importing Shield only from the directory of THIS loaded package."""
    package_root = str(Path(__file__).resolve().parents[2])
    code = (f"import sys\nsys.path.insert(0, {package_root!r})\n{WORKER_PREAMBLE}\n"
            "from shield.agent.backup import worker_main\nsys.exit(worker_main())\n")
    return [sys.executable, "-I", "-c", code, json.dumps(spec)]


def run_worker(spec: dict[str, Any], *, pass_fds: tuple[int, ...], deadline: float, cancel: threading.Event,
               grace_seconds: float, poll_seconds: float = 0.05, wal_path: Path | None = None,
               wal_ceiling_bytes: int | None = None, wal_phases: tuple[str, ...] = ("copying",),
               free_bytes: Callable[[], int | None] | None = None, reserve_bytes: int = 0,
               reserve_phases: tuple[str, ...] = ("copying",), reserve_check_seconds: float = 1.0,
               on_tick: Callable[[], None] | None = None) -> tuple[WorkerResult, subprocess.Popen]:
    """Start one worker and supervise it to a VERIFIED end (exit collected).

    `deadline` is absolute (monotonic) and covers everything: start-up, every phase, and
    the final message. A worker that finishes after it, or after any other bound fired,
    is NOT a success. Returns the result and the Popen (kept by the caller when the
    worker could not be reaped)."""
    result = WorkerResult()
    spec = {**spec, "parent_pid": os.getpid()}
    started = time.monotonic()
    proc = subprocess.Popen(
        worker_command(spec), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        pass_fds=pass_fds, close_fds=True, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    result.pid = proc.pid
    messages: queue.Queue = queue.Queue()
    stderr_lines: list[str] = []

    def read_stdout() -> None:
        assert proc.stdout is not None
        for raw in proc.stdout:
            arrived = time.monotonic()
            try:
                messages.put((arrived, json.loads(raw.decode("utf-8"))))
            except ValueError:
                messages.put((arrived, {"phase": "garbled", "raw": raw[:200].decode("utf-8", "replace")}))

    def read_stderr() -> None:
        assert proc.stderr is not None
        for raw in proc.stderr:
            stderr_lines.append(raw.decode("utf-8", "replace").rstrip())
            del stderr_lines[:-20]

    readers = [threading.Thread(target=read_stdout, daemon=True, name="shield-backup-worker-io"),
               threading.Thread(target=read_stderr, daemon=True, name="shield-backup-worker-io")]
    for t in readers:
        t.start()
    reason: str | None = None
    final: dict | None = None
    finished_at: float | None = None
    next_reserve = started
    while True:
        try:
            while True:
                now, message = messages.get_nowait()
                if result.spawn_to_first_message_s is None:
                    result.spawn_to_first_message_s = round(now - started, 4)
                result.messages.append(message)
                phase = str(message.get("phase", ""))
                result.phase = phase
                result.phase_times[phase] = round(now - started, 4)
                result.message_at.setdefault(phase, now)
                if phase in ("done", "error"):
                    final, finished_at = message, now
        except queue.Empty:
            pass
        if proc.poll() is not None:
            break
        now = time.monotonic()
        if on_tick is not None:
            on_tick()
        if cancel.is_set():
            reason = "aborted_shutdown"
        elif now >= deadline:
            reason = "aborted_deadline"
        elif wal_path is not None and wal_ceiling_bytes is not None and result.phase in wal_phases:
            wal = _wal_size(wal_path)
            if len(result.wal_samples) < 2000:
                result.wal_samples.append((round(now - started, 3), wal))
            if wal is not None:
                result.wal_peak_bytes = max(result.wal_peak_bytes or 0, wal)
            if wal is None:
                reason = "aborted_wal_unknown"
            elif wal >= wal_ceiling_bytes:
                reason = "aborted_wal_ceiling"
        if (reason is None and free_bytes is not None and reserve_bytes > 0
                and result.phase in reserve_phases and now >= next_reserve):
            next_reserve = now + reserve_check_seconds
            free = free_bytes()
            result.reserve_checks += 1
            if free is not None:
                result.free_bytes_min = free if result.free_bytes_min is None else min(result.free_bytes_min, free)
            if free is None or free < reserve_bytes:
                reason = "aborted_reserve"
        if reason is not None:
            _terminate(proc, result, grace_seconds)
            break
        time.sleep(poll_seconds)
    if not result.killed and result.returncode is None:
        _reap(proc, result, grace_seconds)
    for t in readers:
        t.join(1.0)
    # Messages that arrived just before the exit.
    while not messages.empty():
        arrived, message = messages.get_nowait()
        result.messages.append(message)
        result.message_at.setdefault(str(message.get("phase", "")), arrived)
        if message.get("phase") in ("done", "error") and final is None:
            final, finished_at = message, arrived
    result.stderr_tail = "\n".join(stderr_lines[-5:])
    result.took_s = round(time.monotonic() - started, 4)
    if not result.reaped:
        result.outcome = "worker_unkillable"
        result.detail = (f"worker pid {proc.pid} still not reaped {grace_seconds}s after SIGKILL "
                         f"({reason or 'exit'}); its source reader may still be held")
    elif reason is not None:
        # A bound fired: the attempt is aborted even if the worker had finished its work.
        result.outcome, result.detail = reason, f"{reason} in phase {result.phase}"
    elif final is None:
        result.outcome = "failed_worker"
        result.detail = f"worker exited {result.returncode} without a result: {result.stderr_tail[-300:]}"
    elif final.get("phase") == "error":
        kind = str(final.get("kind", "unavailable"))
        result.outcome = WORKER_ERROR_OUTCOMES.get(kind, "failed_io")
        result.detail = f"{final.get('detail', '')} (phase {final.get('in_phase', '?')})"
        result.phase = str(final.get("in_phase", result.phase))
    elif finished_at is not None and finished_at > deadline:
        result.outcome, result.detail = "aborted_deadline", "worker finished after the deadline"
    return result, proc


def _reap(proc: subprocess.Popen, result: WorkerResult, wait_s: float) -> None:
    """waitpid with a bound. Once the exit status is collected the child no longer exists
    (not even as a zombie), so its file descriptors - and every SQLite connection and read
    snapshot it held - are gone."""
    try:
        result.returncode = proc.wait(timeout=wait_s)
    except subprocess.TimeoutExpired:
        return
    result.reaped = result.process_gone = True


def _terminate(proc: subprocess.Popen, result: WorkerResult, grace_seconds: float) -> None:
    """Graceful cancel, at most `grace_seconds`, then SIGKILL and a verified reap."""
    asked = time.monotonic()
    try:
        assert proc.stdin is not None
        proc.stdin.write(b"cancel\n")
        proc.stdin.flush()
        proc.stdin.close()
    except (BrokenPipeError, OSError, ValueError):
        pass
    _reap(proc, result, grace_seconds)
    if not result.reaped:
        proc.kill()                                    # SIGKILL after the grace period
        result.killed = True
        _reap(proc, result, grace_seconds)
    result.cancel_to_exit_s = round(time.monotonic() - asked, 4)


# ---------------------------------------------------------------------------- worker side


def _set_parent_death_signal(parent_pid: int) -> None:
    """Linux PR_SET_PDEATHSIG(SIGKILL): the worker dies with the thread that started it.
    If the parent is already gone (raced before prctl), exit at once."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(1, signal.SIGKILL, 0, 0, 0)
    except (OSError, AttributeError):
        pass
    if os.getppid() != parent_pid:
        os._exit(70)


def _ro_uri(dirfd: int, name: str) -> str:
    return f"file:{urllib.parse.quote(proc_path(dirfd, name))}?mode=ro"


def _stage(name: str) -> None:
    """Task 082-C-R2: marks a publication step in the worker. Does nothing in production;
    tests replace it through `WORKER_PREAMBLE` to stall or block a given step."""


class _Refused(Exception):
    """A worker step that must not run (`kind` as in WORKER_ERROR_OUTCOMES)."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind


def _identity_is(dfd: int, name: str, identity: tuple[int, int]) -> bool:
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == identity


def write_private_at(dfd: int, name: str, data: bytes) -> None:
    """Replace `name` in the (already trusted) directory `dfd` with `data`, mode 0600: random
    temporary name O_CREAT|O_EXCL|O_NOFOLLOW, written and fsync-ed, then renamed over the
    name (as `store._write_private_file`). The caller fsyncs the directory."""
    temp = f".{name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(temp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except BaseException:
        try:
            os.unlink(temp, dir_fd=dfd)
        except OSError:
            pass
        raise


def record_verified_at(dfd: int, final: str, info: dict[str, Any]) -> None:
    """Record WHICH file (dev, inode, size, mtime) passed integrity_check. A file is
    "verified" later only while it is still that exact file - never by its name."""
    st = os.stat(final, dir_fd=dfd, follow_symlinks=False)
    entries = _kept_entries(dfd)
    entries[final] = {
        "family": family_of(final)[0], "state": "verified", "integrity": "ok", "verified_ts": time.time(),
        "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns,
        "user_version": info.get("user_version"), "auto_vacuum": info.get("auto_vacuum")}
    _write_manifest(dfd, entries)


def _kept_entries(dfd: int) -> dict[str, Any]:
    """The existing record's entries for names that still exist (strict: never from an
    unreadable record)."""
    names = set(os.listdir(dfd))
    return {k: v for k, v in read_manifest_strict(dfd).get("entries", {}).items() if k in names}


def _write_manifest(dfd: int, entries: dict[str, Any]) -> None:
    write_private_at(dfd, MANIFEST_NAME, json.dumps({"version": 1, "entries": entries}, sort_keys=True).encode())


def record_pending_at(dfd: int, final: str, partial_fd: int, *, required: bool = False) -> None:
    """Task 082-C-R2F: BEFORE the rename, durably record that `final` is about to be published
    as THIS inode (rename keeps the inode). If anything after the rename fails - durability,
    registration, the worker itself, the agent - the record survives restarts and keeps the
    file protected and unresolved; integrity_check alone never resolves it."""
    st = os.fstat(partial_fd)
    if required and read_manifest(dfd).get("absent"):
        # Task 082-C-R4: admission saw a record; it vanished since. Never re-bootstrapped.
        raise _Refused("manifest", f"{MANIFEST_NAME} disappeared after admission; it is not recreated "
                                   "(operator runbook)")
    if not required and provenance_evidence(dfd):
        # Admitted as fresh storage, but recognized backup state appeared since: undetermined.
        raise _Refused("manifest", "backup_provenance_undetermined: recognized backup files appeared after "
                                   "admission; no new verification record is created")
    gaps = provenance_gaps(inventory(dfd, read_manifest(dfd))) if required else {}
    if gaps:
        # Task 082-C-R5: the record no longer accounts for every recognized backup. Publishing
        # (and extending the record) would paper over that: refused, nothing adopted.
        raise _Refused("manifest", f"backup_provenance_incomplete: recognized backup(s) without a matching "
                                   f"record appeared after admission ({', '.join(sorted(gaps)[:5])})")
    entries = _kept_entries(dfd)
    entries[final] = {"family": family_of(final)[0], "state": "pending", "pending_ts": time.time(),
                      "dev": st.st_dev, "ino": st.st_ino, "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    _write_manifest(dfd, entries)
    os.fsync(dfd)


def _drop_pending(dfd: int, final: str, identity: tuple[int, int]) -> None:
    """Our pending entry for a name we did NOT publish (refused, collision). Best effort:
    if it stays, the name is merely protected/unresolved - conservative either way."""
    try:
        entries = _kept_entries(dfd)
        record = read_manifest(dfd).get("entries", {}).get(final)
        if record and record.get("state") == "pending" and (record.get("dev"), record.get("ino")) == identity:
            entries.pop(final, None)
            _write_manifest(dfd, entries)
            os.fsync(dfd)
    except (OSError, _Refused):
        pass


def _publish(spec: dict[str, Any], info: dict[str, Any], current: dict[str, Any], phase: Callable[[str], None],
             emit: Callable[..., None]) -> None:
    """Task 082-C-R2: fsync the verified partial, rename it to the final name WITHOUT
    replacing anything, fsync the directory, then record the verification - all inside the
    killable worker and under the operation's absolute deadline. Before the rename every
    step re-checks cancellation, the deadline and the partial's identity, so a worker that
    was stalled past its deadline never publishes afterwards. After the rename it no longer
    stops by itself: whatever happens next, the published file is kept."""
    dfd, partial, final = int(spec["dst_dirfd"]), str(spec["partial"]), str(spec["final"])
    identity = (int(spec["partial_id"][0]), int(spec["partial_id"][1]))
    deadline = float(spec["deadline"])          # CLOCK_MONOTONIC: one clock for both processes

    def allowed(step: str) -> None:
        if current["cancelled"]:
            raise _Refused("cancelled", f"cancelled before {step}; not published")
        if time.monotonic() >= deadline:
            raise _Refused("deadline", f"deadline reached before {step}; not published")
        if not _identity_is(dfd, partial, identity):
            raise _Refused("replaced", f"the partial copy was replaced before {step}")

    phase("syncing")
    _stage("before_file_fsync")
    allowed("the file fsync")
    fd = os.open(partial, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    try:
        held = os.fstat(fd)
        if (held.st_dev, held.st_ino) != identity:
            raise _Refused("replaced", "the partial copy was replaced before the file fsync")
        _stage("file_fsync")
        os.fsync(fd)
        phase("publishing")
        _stage("before_rename")
        allowed("publication")
        # Task 082-C-R2F: the durable pending record comes BEFORE the rename (rename keeps
        # the inode), so a publication that is never confirmed stays known after restarts.
        _stage("pending_record")
        record_pending_at(dfd, final, fd, required=bool(spec.get("manifest_required")))
    finally:
        os.close(fd)
    emit(phase="pending_recorded")
    try:
        allowed("publication")
        rename_noreplace(dfd, partial, dfd, final)
    except FileExistsError as exc:
        _drop_pending(dfd, final, identity)
        raise _Refused("exists", f"{final} appeared before publication; nothing was replaced") from exc
    except NoReplaceUnsupported as exc:
        _drop_pending(dfd, final, identity)
        raise _Refused("unsupported", str(exc)) from exc
    except _Refused:
        _drop_pending(dfd, final, identity)
        raise
    current["phase"] = "renamed"
    emit(phase="renamed")
    _stage("after_rename")
    _stage("dir_fsync")
    try:
        os.fsync(dfd)
    except OSError as exc:
        raise _Refused("dir_fsync", f"published, but the directory fsync failed: {exc!r}") from exc
    _stage("after_dir_fsync")
    emit(phase="durable")
    _stage("manifest")
    if current["cancelled"] or time.monotonic() >= deadline:
        emit(phase="record_skipped", detail="cancelled or past the deadline before the verification record")
        return
    try:
        record_verified_at(dfd, final, info)
        os.fsync(dfd)
    except (OSError, _Refused) as exc:
        # Published and durable, but NOT registered: its pending record stays, so it is
        # reported unregistered (degraded) and kept unresolved and protected (R2F).
        emit(phase="record_failed", detail=repr(exc))
        return
    emit(phase="recorded")


def _quarantine_failed(spec: dict[str, Any], emit: Callable[..., None]) -> None:
    """A copy that failed integrity_check is evidence: renamed (never replacing a name),
    never deleted, never published."""
    dfd, partial, final = int(spec["dst_dirfd"]), str(spec["partial"]), str(spec["final"])
    name = rename_noreplace_unique(dfd, partial, dfd, f"{final}.failed-integrity")
    emit(phase="quarantined", name=name)
    os.fsync(dfd)
    emit(phase="quarantine_durable")


def worker_main() -> int:
    """Entry point of the worker process. Operations: backup, inspect, restore_copy, salvage."""
    spec = json.loads(sys.argv[1])
    _set_parent_death_signal(int(spec["parent_pid"]))
    current: dict[str, Any] = {"conn": None, "phase": "starting", "cancelled": False}

    def emit(**message: Any) -> None:
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()

    def watch_parent() -> None:
        # A "cancel" line, or EOF (the parent closed the pipe or died): from then on every
        # phase refuses to start and whatever connection is current is interrupted - also
        # one opened after the cancel arrived (a cancel during start-up is not lost).
        for line in sys.stdin:
            if line.strip() == "cancel":
                break
        current["cancelled"] = True
        while True:
            conn = current.get("conn")
            if conn is not None:
                conn.interrupt()
            time.sleep(0.01)

    threading.Thread(target=watch_parent, daemon=True).start()

    def phase(name: str) -> None:
        if current["cancelled"]:
            raise sqlite3.OperationalError("interrupted (cancelled before " + name + ")")
        current["phase"] = name
        emit(phase=name)

    try:
        op = spec["op"]
        if op == "backup":
            src = sqlite3.connect(_ro_uri(spec["src_dirfd"], spec["src_name"]), uri=True,
                                  check_same_thread=False, timeout=5)
            current["conn"] = src
            phase("copying")
            src.execute("VACUUM INTO ?", (proc_path(spec["dst_dirfd"], spec["partial"]),)).fetchall()
            current["conn"] = None
            src.close()                            # the live-source reader ends here
            phase("verifying")
            info: dict[str, Any] = {"user_version": None, "auto_vacuum": None}
            try:
                out = sqlite3.connect(_ro_uri(spec["dst_dirfd"], spec["partial"]), uri=True,
                                      check_same_thread=False)
                current["conn"] = out
                try:
                    rows = [str(r[0]) for r in out.execute("PRAGMA integrity_check").fetchall()]
                    info = {"user_version": int(out.execute("PRAGMA user_version").fetchone()[0]),
                            "auto_vacuum": int(out.execute("PRAGMA auto_vacuum").fetchone()[0])}
                finally:
                    current["conn"] = None
                    out.close()
            except sqlite3.DatabaseError as exc:
                if sqlite_errors.classify(exc) != sqlite_errors.CORRUPT or current["cancelled"]:
                    raise
                rows = [sqlite_errors.describe(exc)]          # the COPY is unreadable: it failed
            emit(phase="verified", rows=rows[:20], **info)
            identity = (int(spec["partial_id"][0]), int(spec["partial_id"][1]))
            if not _identity_is(int(spec["dst_dirfd"]), str(spec["partial"]), identity):
                raise _Refused("replaced", "the partial copy was replaced during the copy")
            if rows != ["ok"]:
                _quarantine_failed(spec, emit)
            else:
                _publish(spec, info, current, phase, emit)
        elif op == "inspect":
            conn = sqlite3.connect(_ro_uri(spec["src_dirfd"], spec["src_name"]), uri=True, check_same_thread=False)
            conn.text_factory = lambda raw: raw.decode("utf-8", "replace")
            current["conn"] = conn
            phase("inspecting")
            ok = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            emit(phase="inspected", ok=ok, rows=row_total(conn) if ok else None,
                 auto_vacuum=int(conn.execute("PRAGMA auto_vacuum").fetchone()[0]))
            current["conn"] = None
            conn.close()
        elif op == "restore_copy":
            src = sqlite3.connect(_ro_uri(spec["src_dirfd"], spec["src_name"]), uri=True, check_same_thread=False)
            dst = sqlite3.connect(proc_path(spec["dst_dirfd"], spec["dst_name"]), check_same_thread=False)
            current["conn"] = src
            phase("restoring")
            src.backup(dst)
            dst.close()
            src.close()
            current["conn"] = None
            emit(phase="restored")
        elif op == "salvage":
            fresh = open_verified_fresh(proc_path(spec["dst_dirfd"], spec["dst_name"]))
            src = sqlite3.connect(_ro_uri(spec["src_dirfd"], spec["src_name"]), uri=True, check_same_thread=False)
            src.text_factory = lambda raw: raw.decode("utf-8", "replace")
            current["conn"] = src
            phase("salvaging")
            rescued = lost = 0
            try:
                for table in salvage_schema(src, fresh):
                    got, missing = salvage_table(src, fresh, table)
                    rescued += got
                    lost += missing
            except (sqlite3.DatabaseError, UnicodeDecodeError, ValueError):
                lost += 1                             # not even sqlite_master was readable
            current["conn"] = None
            src.close()
            fresh.commit()
            fresh.close()
            emit(phase="salvaged", rescued=rescued, lost=lost)
        else:
            raise ValueError(f"unknown worker operation {op!r}")
        emit(phase="done")
        return 0
    except _Refused as exc:
        emit(phase="error", in_phase=current["phase"], kind=exc.kind, detail=str(exc))
        return 3
    except sqlite3.DatabaseError as exc:
        emit(phase="error", in_phase=current["phase"], kind=sqlite_errors.classify(exc),
             detail=sqlite_errors.describe(exc))
        return 3
    except OSError as exc:
        emit(phase="error", in_phase=current["phase"],
             kind="full" if exc.errno == errno.ENOSPC else "unavailable", detail=repr(exc))
        return 4


# ---------------------------------------------------------------------------- partial files


def create_partial(dfd: int, final_name: str) -> tuple[str, int]:
    """A new private, empty `.partial` file (0600) for `final_name`; returns (name, fd)."""
    for _ in range(8):
        name = f"{final_name}.{secrets.token_hex(8)}.partial"
        try:
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=dfd)
        except FileExistsError:
            continue
        os.fchmod(fd, 0o600)
        return name, fd
    raise BackupError("failed_io", "could not create a unique partial file")


def same_file(dfd: int, name: str, fd: int) -> bool:
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    held = os.fstat(fd)
    return stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == (held.st_dev, held.st_ino)


def remove_partial(dfd: int, name: str, fd: int | None) -> list[str]:
    """Remove OUR partial (only if the name still refers to the inode we created) and its
    SQLite journal. Call only after the worker was reaped and with the directory lock held:
    then the journal can only belong to that dead worker. The journal is removed only if
    it is the regular file inspected here (identity re-checked at unlink)."""
    removed: list[str] = []
    if fd is not None and not same_file(dfd, name, fd):
        return removed
    journal = None
    try:
        st = os.stat(name + "-journal", dir_fd=dfd, follow_symlinks=False)
        if stat.S_ISREG(st.st_mode):
            journal = Entry(name + "-journal", "partial", None, 0, st.st_size, st.st_ino, st.st_dev,
                            st.st_mtime_ns, True)
    except FileNotFoundError:
        pass
    try:
        os.unlink(name, dir_fd=dfd)
        removed.append(name)
    except FileNotFoundError:
        pass
    if journal is not None and unlink_if_unchanged(dfd, journal) == "deleted":
        removed.append(journal.name)
    return removed


def proc_path(dfd: int, name: str) -> str:
    return f"/proc/self/fd/{dfd}/{name}"


# ---------------------------------------------------------------------------- recovery helpers


def open_verified_fresh(target: str) -> sqlite3.Connection:
    """A connection to a NEW, empty database with the Task 082-B settings applied in order
    (page_size 4096, auto_vacuum=INCREMENTAL, WAL) and read back BEFORE any table exists."""
    conn = sqlite3.connect(target, check_same_thread=False)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
    conn.execute("PRAGMA journal_mode=WAL")
    auto_vacuum = int(conn.execute("PRAGMA auto_vacuum").fetchone()[0])
    journal_mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    if auto_vacuum != 2 or journal_mode != "wal":
        conn.close()
        raise sqlite3.OperationalError(
            f"recovery database not verified: auto_vacuum={auto_vacuum}, journal_mode={journal_mode}")
    return conn


def row_total(conn: sqlite3.Connection) -> int:
    """Tổng số dòng mọi bảng — thước đo thô để so bản nào giữ được nhiều hơn."""
    total = 0
    for (name,) in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall():
        quoted = '"' + name.replace('"', '""') + '"'
        try:
            total += conn.execute(f"SELECT count(*) FROM {quoted}").fetchone()[0]
        except sqlite3.DatabaseError:
            continue
    return total


def salvage_schema(source: sqlite3.Connection, fresh: sqlite3.Connection) -> list[str]:
    """Dựng lại bảng/index đọc được từ sqlite_master, trả về tên các bảng."""
    tables: list[str] = []
    rows = source.execute(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL"
    ).fetchall()
    for kind, name, sql in rows:
        if name.startswith("sqlite_"):
            continue
        try:
            fresh.execute(sql)
        except sqlite3.DatabaseError:
            continue
        if kind == "table":
            tables.append(name)
    fresh.commit()
    return tables


def salvage_bounds(source: sqlite3.Connection, table: str, quoted: str) -> tuple[int, int] | None:
    """Biên rowid của một bảng, KHÔNG được quét toàn bảng để lấy.

    `SELECT min(rowid), max(rowid)` quét hết b-tree nên chỉ cần một trang
    hỏng là cả câu đổ — và khi đó ta lại tưởng bảng không có rowid rồi bỏ
    qua, dù các dải rowid khác vẫn đọc được bình thường. Đó là lý do một
    lần thử phục hồi cứu đúng 2 dòng trên 5000.
    """
    try:
        bounds = source.execute(f"SELECT min(rowid), max(rowid) FROM {quoted}").fetchone()
        if bounds and bounds[0] is not None:
            return int(bounds[0]), int(bounds[1])
        return None
    except sqlite3.DatabaseError:
        pass
    try:
        row = source.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (table,)).fetchone()
        if row and row[0] is not None:
            return 1, int(row[0])
    except sqlite3.DatabaseError:
        pass
    high, empty_streak = 4096, 0
    for _ in range(40):
        try:
            found = source.execute(
                f"SELECT 1 FROM {quoted} WHERE rowid BETWEEN ? AND ? LIMIT 1", (high // 2 + 1, high),
            ).fetchone()
            empty_streak = 0 if found else empty_streak + 1
        except sqlite3.DatabaseError:
            empty_streak = 0
        if empty_streak >= 3:
            return 1, high
        high *= 2
    return 1, high


def salvage_table(source: sqlite3.Connection, fresh: sqlite3.Connection, table: str,
                  chunk: int = 2000, progress: Callable[[], None] | None = None) -> tuple[int, int]:
    """Chép một bảng, bỏ qua đúng những dòng nằm trên trang hỏng.

    Trả về (số dòng cứu được, số dòng mất). Tên bảng lấy từ sqlite_master
    của chính file này nên không phải dữ liệu người ngoài đưa vào; vẫn bọc
    trong dấu nháy kép để tên có ký tự lạ không làm hỏng câu lệnh.
    """
    quoted = '"' + table.replace('"', '""') + '"'
    try:
        columns = [row[1] for row in source.execute(f"PRAGMA table_info({quoted})")]
    except sqlite3.DatabaseError:
        return 0, 0
    if not columns:
        return 0, 0
    placeholders = ", ".join("?" for _ in columns)
    insert = f"INSERT OR IGNORE INTO {quoted} VALUES ({placeholders})"
    bounds = salvage_bounds(source, table, quoted)
    if bounds is None:
        try:
            rows = source.execute(f"SELECT * FROM {quoted}").fetchall()
        except sqlite3.DatabaseError:
            return 0, 0
        fresh.executemany(insert, rows)
        fresh.commit()
        return len(rows), 0

    rescued = lost = 0
    pending = [bounds]
    while pending:
        low, high = pending.pop()
        if high - low + 1 > chunk:
            middle = (low + high) // 2
            pending.append((middle + 1, high))
            pending.append((low, middle))
            continue
        try:
            rows = source.execute(f"SELECT * FROM {quoted} WHERE rowid BETWEEN ? AND ?", (low, high)).fetchall()
        except sqlite3.DatabaseError:
            if low == high:
                lost += 1          # đúng một dòng nằm trên trang hỏng
            else:
                middle = (low + high) // 2
                pending.append((middle + 1, high))
                pending.append((low, middle))
            continue
        try:
            fresh.executemany(insert, rows)
            fresh.commit()
            rescued += len(rows)
            if progress is not None:
                progress()
        except sqlite3.DatabaseError:
            lost += len(rows)
    return rescued, lost


def quarantine_inventory(state_root: Path, backups_dir: Path) -> dict[str, Any]:
    """Bytes in the quarantine family (corrupt originals, salvaged and failed-integrity
    copies, and their sidecars) under the state root and `backups/`, counted with lstat."""
    files: list[dict[str, Any]] = []
    total = 0
    for directory in (state_root, backups_dir):
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        for name in names:
            if not QUARANTINE_PATTERN.search(name):
                continue
            try:
                st = os.lstat(directory / name)
            except OSError:
                continue
            regular = stat.S_ISREG(st.st_mode)
            size = st.st_size if regular else 0
            total += size
            files.append({"path": str(directory / name), "bytes": size,
                          "type": "file" if regular else "not_a_regular_file (not counted)"})
    budget = quarantine_budget_bytes()
    return {"bytes": total, "budget_bytes": budget, "over_budget": total > budget,
            "files": sorted(files, key=lambda f: f["path"])}


__all__ = ["BackupError", "BackupLimits", "Entry", "FAMILY_ORDER", "LOCK_NAME", "MANIFEST_NAME",
           "NoReplaceUnsupported", "PrunePlan", "WorkerResult", "acquire_directory_lock", "create_partial",
           "family_of", "inventory", "open_verified_fresh", "plan_prune", "proc_path", "quarantine_budget_bytes",
           "quarantine_inventory", "read_manifest", "release_directory_lock", "remove_partial",
           "rename_noreplace", "rename_noreplace_unique", "row_total", "run_worker", "salvage_schema",
           "salvage_table", "same_file", "unlink_if_unchanged", "worker_main"]
