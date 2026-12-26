#!/usr/bin/python3 -I
"""Pre-upgrade checks and the registered pre-upgrade copy of the Shield database.

Standalone on purpose (standard library only): `preinst` runs it while the OLD
release is still installed, and the owner runs it before the upgrade.

    settle    installed agent still running, guardian stopped: write the WAL back into
              the database and empty it. Stopping 3.0.0a11 with a huge WAL is what can
              make its next start declare a healthy database corrupt.
    check     read-only: is the upgrade safe to start? (exit 0 yes, 3 no)
    prepare   operator step: move backups WITHOUT a verification record into
              backups/legacy-<time>/. Nothing is deleted or declared verified.
    backup    services stopped: a compact copy, integrity-checked, published
              without replacing anything, and recorded like the agent's own backups.
    compact   after `backup`: give the free pages inside the database back to the disk and
              let the agent do so from now on. Optional: a failure changes nothing.

The record format and file names are those of shield/agent/backup.py (Task 082-C);
tests/test_upgrade_tool.py keeps both in step.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import secrets
import signal
import sqlite3
import stat
import sys
import time
from pathlib import Path

MIB = 1024 * 1024
MAX_SCHEMA = 11
MANIFEST = ".shield-backup-verified.json"
LOCK = ".shield-backup.lock"
FAMILIES = {
    "daily": re.compile(r"^shield-(\d+)\.db$"),
    "manual": re.compile(r"^shield-manual-(\d+)\.db$"),
    "pre-upgrade": re.compile(r"^shield-pre-upgrade-(\d+)\.db$"),
    "pre-migration": re.compile(r"^shield-pre-migration-v\d+-(\d+)\.db$"),
}
LEGACY_TEMP = re.compile(r"^shield-(?:manual-|pre-upgrade-|pre-migration-v\d+-)?\d+\.db\.tmp(?:-journal)?$")
QUARANTINE = re.compile(r"\.(?:corrupt\.\d+(?:-\d+)?|salvaged|failed-integrity)(?:\.salvaged)?(?:-wal|-shm|-journal)?$")
SIDECAR = re.compile(r"-(wal|shm|journal)$")


class Refused(Exception):
    """The upgrade must not start or continue; nothing was changed by the refusal."""


def recognised(name: str) -> bool:
    return any(p.match(name) for p in FAMILIES.values())


def read_record(backups: Path) -> dict | None:
    """The verification record, None when absent. Untrusted or malformed refuses."""
    try:
        fd = os.open(backups / MANIFEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refused(f"{MANIFEST} cannot be opened safely ({exc.strerror}); see the recovery runbook") from exc
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()):
            raise Refused(f"{MANIFEST} is not a trusted file; see the recovery runbook")
        try:
            record = json.loads(handle.read(4 * MIB + 1))
            entries = record["entries"]
        except (ValueError, KeyError, TypeError) as exc:
            raise Refused(f"{MANIFEST} is malformed; it is never replaced; see the recovery runbook") from exc
    if not isinstance(entries, dict):
        raise Refused(f"{MANIFEST} is malformed; it is never replaced; see the recovery runbook")
    return record


def unregistered(backups: Path) -> list[str]:
    """Recognised backups the record does not account for (all of them without a record)."""
    if not backups.is_dir():
        return []
    entries = (read_record(backups) or {"entries": {}})["entries"]
    found = []
    for name in sorted(os.listdir(backups)):
        if not recognised(name):
            if QUARANTINE.search(name) or LEGACY_TEMP.match(name):
                found.append(name)
            continue
        info = os.lstat(backups / name)
        known = entries.get(name)
        identity = [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns]
        if known and known.get("state") == "pending" and [known.get("dev"), known.get("ino")] == identity[:2]:
            continue                                  # accounted for; the agent keeps it protected
        if not known or [known.get(k) for k in ("dev", "ino", "size", "mtime_ns")] != identity:
            found.append(name)
    return found


def database_bytes(db: Path) -> int:
    return sum(Path(f"{db}{s}").stat().st_size for s in ("", "-wal") if Path(f"{db}{s}").exists())


def space_problem(db: Path) -> str | None:
    vfs = os.statvfs(db.parent)
    free, total = vfs.f_bavail * vfs.f_frsize, vfs.f_blocks * vfs.f_frsize
    needed = database_bytes(db) + max(2048 * MIB, total // 10)
    if free < needed:
        return (f"not enough free disk space for the pre-upgrade copy: {free // MIB} MiB free, "
                f"{needed // MIB} MiB needed (database + safety reserve)")
    return None


def schema_version(db: Path) -> int:
    """From the file header (offset 60): needs no SQLite lock and changes nothing."""
    with open(db, "rb") as handle:
        header = handle.read(100)
    if len(header) < 100 or not header.startswith(b"SQLite format 3\0"):
        raise Refused(f"{db} is not a readable SQLite database; it was left untouched")
    return int.from_bytes(header[60:64], "big")


def check(db: Path) -> list[str]:
    problems: list[str] = []
    if db.is_symlink() or not db.is_file():
        return [f"{db} is not a regular file"]
    info = os.lstat(db)
    if info.st_uid not in (0, os.geteuid()) or info.st_nlink != 1:
        problems.append(f"{db} must belong to root and have a single name (owner uid {info.st_uid}, "
                        f"links {info.st_nlink}); another user could keep write access to it")
    if os.path.lexists(f"{db}.recovery-pending.json"):
        problems.append("a database recovery is pending; let the installed agent finish it first")
    try:
        version = schema_version(db)
        if version > MAX_SCHEMA:
            problems.append(f"database schema {version} is newer than this package supports ({MAX_SCHEMA})")
        elif version < 1:
            problems.append("the database has no completed Shield schema")
        names = unregistered(db.parent / "backups")
        if names:
            problems.append(f"{len(names)} earlier backup(s) have no verification record ({', '.join(names[:4])}"
                            f"{', ...' if len(names) > 4 else ''}); the new agent refuses to make backups beside "
                            "them. Run the operator step first:  sudo ./upgrade.sh")
    except Refused as exc:
        problems.append(str(exc))
    space = space_problem(db)
    if space:
        problems.append(space)
    return problems


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_backups(db: Path) -> Path:
    backups = db.parent / "backups"
    backups.mkdir(mode=0o700, exist_ok=True)
    info = os.lstat(backups)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
        raise Refused(f"{backups} is not a directory owned by root")
    return backups


def lock(backups: Path) -> int:
    fd = os.open(backups / LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Refused("a backup is running; try again when it has finished") from None
    return fd


def write_private(directory: Path, name: str, data: dict) -> None:
    temp = directory / f".{name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(json.dumps(data, sort_keys=True).encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(temp, directory / name)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    fsync_dir(directory)


def prepare(db: Path) -> Path | None:
    backups = private_backups(db)
    held = lock(backups)
    try:
        names = unregistered(backups)
        if not names:
            return None
        # Sidecars travel with their backup; an orphaned sidecar goes too.
        names += [n for n in sorted(os.listdir(backups))
                  if SIDECAR.search(n) and recognised(SIDECAR.sub("", n))
                  and (SIDECAR.sub("", n) in names or not (backups / SIDECAR.sub("", n)).exists())]
        target = backups / f"legacy-{int(time.time())}"
        target.mkdir(mode=0o700)
        inventory = []
        for name in names:
            info = os.lstat(backups / name)
            inventory.append({"name": name, "size": info.st_size, "ino": info.st_ino, "mtime_ns": info.st_mtime_ns})
        # Written first: an interrupted move is explained by its own directory.
        write_private(target, "INVENTORY.json", {
            "reason": "backups without a verification record; preserved unchanged, NOT verified by this step",
            "files": inventory})
        for name in names:
            os.rename(backups / name, target / name)      # new directory: cannot replace anything
        fsync_dir(target)
        fsync_dir(backups)
        return target
    finally:
        os.close(held)


def wal_bytes(db: Path) -> int:
    try:
        return os.stat(f"{db}-wal").st_size
    except FileNotFoundError:
        return 0


def settle(db: Path, timeout_s: float = 1800, pause_s: float = 2, small: int = 512 * MIB) -> None:
    """Empty the WAL while the agent keeps writing. PASSIVE never blocks it; the final
    TRUNCATE runs only when little is left and waits a quarter of a second for its turn
    (3.0.0a11 gives up a write after five seconds); it is simply tried again."""
    if wal_bytes(db) <= small:
        return
    deadline = time.monotonic() + timeout_s
    print(f"write-ahead log: {wal_bytes(db) // MIB} MiB; writing it back (this can take several minutes)", flush=True)
    connection = sqlite3.connect(f"{db.absolute().as_uri()}?mode=rw", uri=True, timeout=0.25, isolation_level=None)
    try:
        while True:
            try:
                _busy, total, done = connection.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
                # Nearly everything is in the database: the rest is what arrived meanwhile.
                if total - done <= 5_000:
                    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) and "busy" not in str(exc):
                    raise
            if wal_bytes(db) <= small:
                print(f"write-ahead log: {wal_bytes(db) // MIB} MiB", flush=True)
                return
            if time.monotonic() >= deadline:
                raise Refused(f"the write-ahead log is still {wal_bytes(db) // MIB} MiB: another program keeps reading "
                              "the database. Close the Shield window and run this again. Do NOT restart "
                              "shield-agent or the computer before that")
            time.sleep(pause_s)
    finally:
        connection.close()


def table_counts(connection: sqlite3.Connection) -> dict[str, int]:
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return {name: connection.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
            for name in ("events", "alerts", "incidents", "audit_log", "forensic_ledger", "baseline") if name in tables}


def backup(db: Path) -> Path:
    problems = check(db)
    if problems:
        raise Refused("; ".join(problems))
    backups = private_backups(db)
    held = lock(backups)
    final = f"shield-pre-upgrade-{int(time.time())}.db"
    partial = backups / f"{final}.{secrets.token_hex(8)}.partial"
    try:
        # Another process (the UI) may be replaying a huge WAL left by a killed agent: about
        # 1 s per GiB, exclusively locked. Giving up would restart the OLD agent, and
        # 3.0.0a11 treats that same lock as corruption and replaces the database.
        source = sqlite3.connect(db, timeout=900)
        try:
            os.close(os.open(partial, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
            source.execute("VACUUM INTO ?", (str(partial),))
            expected = table_counts(source)
            # Closing does this only for the LAST connection. A WAL left behind (the UI is
            # open, or 3.0.0a11 let it grow to >100 GB) would have to be read in full by
            # the new agent, inside its start timeout.
            # A reader that stays longer than 30 s is not waited for; that is no error.
            source.execute("PRAGMA busy_timeout=30000")
            source.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        finally:
            source.close()
        copy = sqlite3.connect(f"{partial.as_uri()}?mode=ro&immutable=1", uri=True)
        try:
            result = [row[0] for row in copy.execute("PRAGMA integrity_check(20)")]
            if result != ["ok"]:
                raise Refused(f"the copy failed its integrity check: {'; '.join(map(str, result[:3]))}")
            if table_counts(copy) != expected:
                raise Refused("the copy does not hold the same number of records as the database")
            info = {"user_version": copy.execute("PRAGMA user_version").fetchone()[0],
                    "auto_vacuum": copy.execute("PRAGMA auto_vacuum").fetchone()[0]}
        finally:
            copy.close()
        fd = os.open(partial, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        entries = {k: v for k, v in (read_record(backups) or {"entries": {}})["entries"].items()
                   if (backups / k).exists()}

        def entry(state: str) -> dict:
            now = os.lstat(partial if state == "pending" else backups / final)
            return {"family": "pre-upgrade", "state": state, "dev": now.st_dev, "ino": now.st_ino,
                    "size": now.st_size, "mtime_ns": now.st_mtime_ns}
        # Same order as the agent: pending record, publish without replacing, verified record.
        write_private(backups, MANIFEST, {"version": 1, "entries": {
            **entries, final: {**entry("pending"), "pending_ts": time.time()}}})
        os.link(partial, backups / final, follow_symlinks=False)
        partial.unlink()
        fsync_dir(backups)
        write_private(backups, MANIFEST, {"version": 1, "entries": {
            **entries, final: {**entry("verified"), "integrity": "ok", "verified_ts": time.time(), **info}}})
        return backups / final
    finally:
        partial.unlink(missing_ok=True)
        os.close(held)


def compact(db: Path) -> str:
    """A database created before Task 082-B has auto_vacuum=NONE: deleted rows leave free
    pages that no later release can return. VACUUM is one transaction, so an interruption
    leaves the old content."""
    before = db.stat().st_size
    vfs = os.statvfs(db.parent)
    # The temporary copy and the WAL each take up to the size of the database.
    if vfs.f_bavail * vfs.f_frsize < 2 * before + 2048 * MIB:
        raise Refused("not enough free disk space to compact the database")
    os.environ["SQLITE_TMPDIR"] = str(db.parent)     # /tmp may be a RAM disk
    connection = sqlite3.connect(f"{db.absolute().as_uri()}?mode=rw", uri=True, timeout=30, isolation_level=None)
    try:
        def pragma(name: str) -> int:
            return connection.execute(f"PRAGMA {name}").fetchone()[0]
        if pragma("auto_vacuum") == 2 and pragma("freelist_count") * 10 < pragma("page_count"):
            return "the database is already compact"
        expected = (table_counts(connection), pragma("user_version"))
        connection.execute("PRAGMA auto_vacuum=INCREMENTAL")
        connection.execute("VACUUM")
        if (table_counts(connection), pragma("user_version")) != expected:
            raise Refused("the compacted database differs; restore the pre-upgrade copy")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        after = pragma("page_count") * pragma("page_size")
    finally:
        connection.close()
    return f"database compacted: {before // MIB} MiB -> {after // MIB} MiB"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zuken Shield upgrade checks")
    parser.add_argument("command", choices=("settle", "check", "prepare", "backup", "compact"))
    parser.add_argument("--db", type=Path, default=Path("/var/lib/shield/shield.db"))
    args = parser.parse_args(argv)
    # A terminated copy removes its partial file (the `finally` above).
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if not os.path.lexists(args.db):
        print("no existing Shield database: nothing to check or copy")
        return 0
    try:
        if args.command == "settle":
            if args.db.is_symlink() or not args.db.is_file():
                raise Refused(f"{args.db} is not a regular file")
            settle(args.db)
            return 0
        if args.command == "compact":
            print(compact(args.db))
            return 0
        if args.command == "check":
            problems = check(args.db)
            for problem in problems:
                print(f"REFUSED: {problem}", file=sys.stderr)
            if not problems:
                print("OK: the existing database can be upgraded")
            return 3 if problems else 0
        if args.command == "prepare":
            space = space_problem(args.db)
            if space:                                # refuse before moving anything
                raise Refused(space)
            # Earlier releases let group shield write here: close it before trusting names in it.
            if stat.S_ISDIR(os.lstat(args.db.parent).st_mode):
                os.chmod(args.db.parent, 0o750)
            moved = prepare(args.db)
            print(f"earlier backups preserved in {moved}" if moved else "no unregistered backups")
        else:
            print(f"pre-upgrade copy verified and recorded: {backup(args.db)}")
        return 0
    except (Refused, OSError, sqlite3.Error) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
