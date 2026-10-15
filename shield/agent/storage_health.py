"""Storage health: WAL and disk levels with hysteresis, and P-10 telemetry pausing (Task 081, U7/U10).

Why this exists (SHIELD_TASK080_STORAGE_ROOT_CAUSE_ANALYSIS.md): on 2026-10-04/05 the
WAL grew from 231 MB to about 490 GB with no alarm at all, and the size cap then
"paid" for it by deleting 5,000,000 events. Nothing measured the WAL or the disk.

What it is - and what it is NOT:
* It MEASURES (stat of `<db>-wal`, statvfs of the database directory) and classifies
  into levels. A failed measurement is UNKNOWN, never "ok".
* Approved thresholds (policy P-09): WAL warning 512 MiB, high 2,048 MiB,
  critical 4,096 MiB. These are ALARM levels, not a cap: nothing here guarantees
  the WAL stays below 4 GiB. Disk levels reuse the existing RetentionPolicy
  thresholds (degraded >= 85 % used, critical >= 95 % used).
* Escalation is immediate; de-escalation needs `recovery_samples` consecutive
  better samples AND a margin below the threshold (hysteresis), so a value hovering
  at a threshold cannot produce an alert storm.
* `PersistenceGovernor` implements the limited P-10 behaviour: when the disk is at
  the critical level, or event persistence fails with SQLITE_FULL / ENOSPC,
  persisting a small, explicit set of LOW-VALUE telemetry classes is paused.
  Detection still sees those events in memory. The pause is visible (classes,
  counts, "last persisted" timestamps) and lifts under defined conditions.
* It never deletes anything and holds no durable notices; the durable
  critical-notice store belongs to Task 084.
"""

from __future__ import annotations

import errno
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

MIB = 1024 * 1024
GIB = 1024 * MIB

OK, WARNING, HIGH, CRITICAL, UNKNOWN = "ok", "warning", "high", "critical", "unknown"
_RANK = {OK: 0, WARNING: 1, HIGH: 2, CRITICAL: 3}

# P-10: low-value, high-volume telemetry that may be paused under critical disk
# pressure. (source, kind); kind "*" = every kind of that source. Configurable with
# SHIELD_LOW_VALUE_TELEMETRY="source:kind,source:*". Security-relevant classes
# (endpoint, kernel, auditd, fim, journal auth events, alerts, incidents, ledger,
# audit) are never in this set.
DEFAULT_LOW_VALUE_TELEMETRY = frozenset({
    ("discovery", "host_seen"),        # periodic presence heartbeats
    ("conn_watch", "*"),               # aggregated connection counters
    ("syslog", "syslog_message"),      # raw forwarded log lines (detectors still run)
})


def _env_mib(name: str, default: int) -> tuple[int, str | None]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default, None
    try:
        value = int(raw)
    except ValueError:
        return default, f"{name}={raw!r} is not an integer; using {default}"
    if value <= 0:
        return default, f"{name}={value} must be positive; using {default}"
    return value, None


def _env_percent(name: str, default: int, low: int, high: int) -> tuple[int, str | None]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default, None
    try:
        value = int(raw)
    except ValueError:
        return default, f"{name}={raw!r} is not an integer; using {default}"
    if not low <= value <= high:
        return default, f"{name}={value} outside {low}..{high}; using {default}"
    return value, None


@dataclass(frozen=True)
class StorageThresholds:
    wal_warning_mib: int = 512
    wal_high_mib: int = 2048
    wal_critical_mib: int = 4096
    disk_degraded_percent: int = 85
    disk_failed_percent: int = 95
    recovery_samples: int = 3
    recovery_margin: float = 0.9
    config_errors: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> "StorageThresholds":
        errors: list[str] = []
        warn, e1 = _env_mib("SHIELD_WAL_WARN_MB", 512)
        high, e2 = _env_mib("SHIELD_WAL_HIGH_MB", 2048)
        crit, e3 = _env_mib("SHIELD_WAL_CRITICAL_MB", 4096)
        errors += [e for e in (e1, e2, e3) if e]
        if not warn < high < crit:
            errors.append(f"WAL thresholds must increase (got {warn}/{high}/{crit}); using 512/2048/4096")
            warn, high, crit = 512, 2048, 4096
        degraded, e4 = _env_percent("SHIELD_DISK_DEGRADED_PERCENT", 85, 50, 99)
        failed, e5 = _env_percent("SHIELD_DISK_FAILED_PERCENT", 95, 51, 100)
        errors += [e for e in (e4, e5) if e]
        if not degraded < failed:
            errors.append(f"disk thresholds must increase (got {degraded}/{failed}); using 85/95")
            degraded, failed = 85, 95
        return cls(warn, high, crit, degraded, failed, config_errors=tuple(errors))


@dataclass(frozen=True)
class StorageSample:
    ts: float
    wal_bytes: int | None
    free_bytes: int | None
    total_bytes: int | None
    errors: tuple[str, ...] = ()

    @property
    def used_percent(self) -> float | None:
        if self.total_bytes is None or self.free_bytes is None or self.total_bytes <= 0:
            return None
        return 100.0 * (self.total_bytes - self.free_bytes) / self.total_bytes


def _errno_name(exc: OSError) -> str:
    if exc.errno is None:
        return "unknown-errno"
    return errno.errorcode.get(exc.errno, str(exc.errno))


def sample(db_path: Path, *, stat=os.stat, statvfs=os.statvfs) -> StorageSample:
    """Measure; every failure is recorded and becomes UNKNOWN, never zero/ok."""
    errors: list[str] = []
    wal: int | None
    try:
        wal = int(stat(str(db_path) + "-wal").st_size)
    except FileNotFoundError:
        wal = 0                                        # no WAL file: genuinely empty
    except OSError as exc:
        wal = None
        errors.append(f"wal stat failed: {_errno_name(exc)} {exc.strerror}")
    free: int | None = None
    total: int | None = None
    try:
        vfs = statvfs(str(Path(db_path).parent))
        total = int(vfs.f_blocks) * int(vfs.f_frsize)
        free = int(vfs.f_bavail) * int(vfs.f_frsize)
        if total <= 0:
            errors.append("statvfs reported a zero-size filesystem")
            free = total = None
    except OSError as exc:
        errors.append(f"statvfs failed: {_errno_name(exc)} {exc.strerror}")
    return StorageSample(time.time(), wal, free, total, tuple(errors))


def wal_level(wal_bytes: int | None, th: StorageThresholds) -> str:
    if wal_bytes is None:
        return UNKNOWN
    if wal_bytes >= th.wal_critical_mib * MIB:
        return CRITICAL
    if wal_bytes >= th.wal_high_mib * MIB:
        return HIGH
    if wal_bytes >= th.wal_warning_mib * MIB:
        return WARNING
    return OK


def disk_level(s: StorageSample, th: StorageThresholds) -> str:
    used = s.used_percent
    if used is None:
        return UNKNOWN
    if used >= th.disk_failed_percent:
        return CRITICAL
    if used >= th.disk_degraded_percent:
        return WARNING
    return OK


def backup_reserve_bytes(total_bytes: int | None) -> int | None:
    """P-06 (read-only health parameter in Task 081): max(2,048 MiB, 10 % of the filesystem)."""
    if total_bytes is None or total_bytes <= 0:
        return None
    return max(2048 * MIB, total_bytes // 10)


@dataclass
class LevelTracker:
    """Level of one signal with immediate escalation and hysteretic recovery."""

    signal: str
    thresholds: StorageThresholds
    level: str = OK
    _better_streak: int = 0

    def _threshold_bytes(self, level: str) -> float | None:
        th = self.thresholds
        if self.signal == "wal":
            return {WARNING: th.wal_warning_mib, HIGH: th.wal_high_mib,
                    CRITICAL: th.wal_critical_mib}.get(level, 0) * MIB
        return {WARNING: th.disk_degraded_percent, CRITICAL: th.disk_failed_percent}.get(level)

    def observe(self, raw: str, value: float | None) -> dict | None:
        previous = self.level
        if raw == UNKNOWN:
            self._better_streak = 0
            if previous != UNKNOWN:
                self.level = UNKNOWN
                return {"signal": self.signal, "previous": previous, "level": UNKNOWN, "direction": "unknown"}
            return None
        if previous == UNKNOWN:
            self.level = raw
            self._better_streak = 0
            return {"signal": self.signal, "previous": UNKNOWN, "level": raw,
                    "direction": "worsened" if _RANK[raw] > 0 else "recovered"}
        if _RANK[raw] > _RANK[previous]:
            self.level = raw
            self._better_streak = 0
            return {"signal": self.signal, "previous": previous, "level": raw, "direction": "worsened"}
        if _RANK[raw] < _RANK[previous]:
            limit = self._threshold_bytes(previous)
            below_margin = value is not None and limit is not None and value < limit * self.thresholds.recovery_margin
            self._better_streak = self._better_streak + 1 if below_margin else 0
            if self._better_streak >= self.thresholds.recovery_samples:
                self.level = raw
                self._better_streak = 0
                return {"signal": self.signal, "previous": previous, "level": raw,
                        "direction": "recovered" if raw == OK else "improved"}
            return None
        self._better_streak = 0
        return None


@dataclass
class StorageMonitor:
    """Current storage state shared by the watch loop, maintenance and the event consumer."""

    thresholds: StorageThresholds = field(default_factory=StorageThresholds.from_env)
    last: StorageSample | None = None

    def __post_init__(self) -> None:
        self.wal = LevelTracker("wal", self.thresholds)
        self.disk = LevelTracker("disk", self.thresholds)

    def observe(self, s: StorageSample) -> list[dict]:
        self.last = s
        transitions = []
        for tracker, raw, value in (
                (self.wal, wal_level(s.wal_bytes, self.thresholds), s.wal_bytes),
                (self.disk, disk_level(s, self.thresholds), s.used_percent)):
            change = tracker.observe(raw, value)
            if change is not None:
                change["value"] = value
                change["errors"] = list(s.errors)
                transitions.append(change)
        return transitions

    @property
    def defer_expensive_reads(self) -> bool:
        """P-09 warning: postpone backups, integrity scans and other long readers.
        UNKNOWN also defers: when the WAL cannot be measured, assume the worst."""
        return self.wal.level in (WARNING, HIGH, CRITICAL, UNKNOWN)

    @property
    def disk_critical(self) -> bool:
        return self.disk.level == CRITICAL

    def snapshot(self) -> dict:
        s = self.last
        reserve = backup_reserve_bytes(s.total_bytes) if s else None
        return {
            "wal_level": self.wal.level, "disk_level": self.disk.level,
            "wal_mib": round(s.wal_bytes / MIB, 1) if s and s.wal_bytes is not None else None,
            "free_mib": round(s.free_bytes / MIB, 1) if s and s.free_bytes is not None else None,
            "used_percent": round(s.used_percent, 2) if s and s.used_percent is not None else None,
            "backup_reserve_mib": round(reserve / MIB, 1) if reserve else None,
            "backup_reserve_met": (s.free_bytes >= reserve) if s and reserve and s.free_bytes is not None else None,
            "defer_expensive_reads": self.defer_expensive_reads,
            "thresholds_mib": [self.thresholds.wal_warning_mib, self.thresholds.wal_high_mib,
                               self.thresholds.wal_critical_mib],
            "config_errors": list(self.thresholds.config_errors),
            "errors": list(s.errors) if s else ["not measured yet"],
            "sampled_ts": s.ts if s else None,
        }


def low_value_classes_from_env() -> frozenset:
    raw = os.environ.get("SHIELD_LOW_VALUE_TELEMETRY", "").strip()
    if not raw:
        return DEFAULT_LOW_VALUE_TELEMETRY
    classes = set()
    for item in raw.split(","):
        source, _, kind = item.strip().partition(":")
        if source:
            classes.add((source, kind or "*"))
    return frozenset(classes)


@dataclass
class PersistenceGovernor:
    """P-10 limited implementation + honest persistence-health accounting (U10).

    `paused` becomes true when the disk is CRITICAL or persistence has failed with
    FULL. While paused, LOW-VALUE events are not written (counted per class); every
    other event is still attempted. The pause lifts when the disk tracker has left
    CRITICAL (hysteresis already applied there) AND `resume_successes` consecutive
    writes have succeeded since the last FULL failure.
    """

    low_value: frozenset = field(default_factory=low_value_classes_from_env)
    resume_successes: int = 20
    paused: bool = False
    pause_reason: str = ""
    paused_since: float | None = None
    skipped: dict = field(default_factory=dict)
    last_persisted: dict = field(default_factory=dict)
    failures: dict = field(default_factory=dict)
    last_failure: str = ""
    consecutive_failures: int = 0
    _successes_since_full: int = 0
    _full_recent: bool = False

    def is_low_value(self, source: str, kind: str) -> bool:
        return (source, kind) in self.low_value or (source, "*") in self.low_value

    def should_persist(self, source: str, kind: str) -> bool:
        if self.paused and self.is_low_value(source, kind):
            key = f"{source}:{kind}"
            self.skipped[key] = self.skipped.get(key, 0) + 1
            return False
        return True

    def record_success(self, source: str, kind: str, ts: float) -> bool:
        """Returns True when this success changed the health state (recovery)."""
        self.last_persisted[f"{source}:{kind}"] = ts
        changed = self.consecutive_failures > 0
        self.consecutive_failures = 0
        if self._full_recent:
            self._successes_since_full += 1
        return changed

    def record_failure(self, kind: str, reason: str) -> None:
        self.failures[kind] = self.failures.get(kind, 0) + 1
        self.consecutive_failures += 1
        self.last_failure = reason[:300]
        if kind == "full":
            self._full_recent = True
            self._successes_since_full = 0

    def update(self, monitor: StorageMonitor | None) -> dict | None:
        """Re-evaluate the pause. Returns a transition dict when it changes."""
        disk_critical = bool(monitor and monitor.disk_critical)
        full_active = self._full_recent and self._successes_since_full < self.resume_successes
        should_pause = disk_critical or full_active
        if should_pause and not self.paused:
            self.paused = True
            self.pause_reason = "disk critical" if disk_critical else "SQLITE_FULL / ENOSPC on event writes"
            self.paused_since = time.time()
            return {"paused": True, "reason": self.pause_reason, "classes": sorted(f"{s}:{k}" for s, k in self.low_value)}
        if not should_pause and self.paused:
            self.paused = False
            if not full_active:
                self._full_recent = False
            return {"paused": False, "reason": "disk below critical and event writes succeeding",
                    "skipped": dict(self.skipped)}
        return None

    def health(self) -> tuple[str, str]:
        """(state, detail) for collector health `telemetry_persistence`: running | degraded | failed."""
        if self.consecutive_failures:
            state = "failed"
        elif self.paused:
            state = "degraded"
        else:
            state = "running"
        parts = []
        if self.paused:
            parts.append(f"PAUSED since {self.paused_since:.0f} ({self.pause_reason}); not persisted: "
                         + ", ".join(sorted(f"{s}:{k}" for s, k in self.low_value)))
            parts.append("skipped " + ", ".join(f"{k}={v}" for k, v in sorted(self.skipped.items())))
            if self.last_persisted:
                parts.append("data current as of " + ", ".join(
                    f"{k}@{v:.0f}" for k, v in sorted(self.last_persisted.items()) if self.is_low_value(*k.split(":", 1))))
        if self.consecutive_failures:
            parts.append(f"{self.consecutive_failures} consecutive write failures; last: {self.last_failure}")
        if self.failures:
            parts.append("failures " + ", ".join(f"{k}={v}" for k, v in sorted(self.failures.items())))
        return state, "; ".join(parts) or "all event classes persisted"


__all__ = ["StorageThresholds", "StorageSample", "StorageMonitor", "LevelTracker", "PersistenceGovernor",
           "sample", "wal_level", "disk_level", "backup_reserve_bytes", "low_value_classes_from_env",
           "OK", "WARNING", "HIGH", "CRITICAL", "UNKNOWN", "MIB", "GIB", "DEFAULT_LOW_VALUE_TELEMETRY"]
