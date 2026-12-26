# Changelog

Public history starts at Beta 1.0. Development before this point was internal
and is not reproduced here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] — internal package version `3.0.0a13`

### Changed in 3.0.0a13

- Every page opens inside the Command Center, in its colours, instead of in a second
  window. Search, Filters and Forensics in the left rail now lead to the evidence
  search and the Security Center. `shield --classic` still opens the old window.
- The upgrade compacts the database after its verified copy and turns on incremental
  vacuum, so space freed by deletions returns to the disk from now on.
- Events that arrive together are stored in one transaction (at most 50, waiting at most
  0.1 s). Measured: 17 % less written at two events per batch, 27 % at four, 42 % at fifty.
- When the size cap is reached, graph data without evidence goes first and events last.
  In the same test 253,000 events were kept where 3.0.0a12 kept 150,000. Clean-up works
  in short steps, so it no longer holds the database for many seconds.
- A daily backup that has waited 6 hours for an idle minute runs anyway. Until now it
  never ran on a computer whose other programs alone cause more than 5 events a second.
  This changes the idle gate of Task 082-C and has not been reviewed by Codex.

### Changed in 3.0.0a12

- `shield` opens the Command Center on live agent data. `shield --classic` opens
  the full window directly. The cards show counts from the agent, or "not available".
- The header search and the bell open the existing evidence search and alerts.
- State-changing IPC commands need administrator authentication (polkit). Reading
  does not. The audit log records the kernel-reported identity of the caller.
- The privileged helper refuses to block this machine, its default gateway,
  loopback, broadcast and multicast, and to stop protected system services.
- Group `shield` can read the database but no longer write it; the UI opens it
  read-only. `backups/` is private to the agent.
- Upgrades are refused before anything stops if disk space, schema, a pending
  recovery or unregistered backups make them unsafe. The pre-upgrade copy is
  integrity-checked and recorded. Earlier unregistered backups are kept in
  `backups/legacy-<time>/` by `upgrade.sh`.
- New dependencies: `python3-numpy`, `python3-pyside6.qtsvg`.

### Fixed in 3.0.0a12

- The write-ahead log no longer grows without limit. In 3.0.0a11 the guardian scanned
  the whole database every minute; once a scan reached its 90 s limit, scans followed
  each other without a gap and the WAL grew by about 1.5 GB a minute. The guardian now
  makes only short reads, the WAL file is cut back to 64 MiB after a long reader ends,
  and the upgrade empties the WAL before the new agent starts.
- The size cap no longer counts the write-ahead log. In 3.0.0a11 a large WAL made
  the agent delete 50,000 old events a minute without freeing space (Task 081).
- Storing an event no longer creates a temporary SQLite file. The kernel telemetry
  recorded each of those files as a new event, which created the next one; on the
  reference workstation 86% of recent events came from Shield itself.
- Desktop notifications work on Ubuntu again: the sandbox options of
  `shield-notify` made AppArmor deny it the agent socket.
- A packet collector that is not installed no longer raises "has stopped".
- The Command Center header says when monitoring is paused.
- Only root can replace a local Shield socket. Clients check that the privileged
  helper and the packet collector run as root.
- Commands that close incidents, decide gray-zone items, merge devices, change the
  scan schedule or rotate backups also need authentication. Unknown commands are
  refused. The dialog names the command, target and program; pausing and silencing
  protection ask every time.
- A failed package configuration no longer leaves the guardian stopped.
- `shield-admin` no longer works on an empty private database without saying so.
- An IPv6 default gateway cannot be blocked either.
- A rollback to an earlier package runs the earlier code. Files left in
  `/opt/shield/build` made it keep most modules of the newer release.
- Desktop notifications raised before `shield-notify` connects are delivered late
  instead of being lost.
- Log export: a user process can no longer redirect the agent's writes and
  deletions by swapping the folder for a symlink (S-09).
- A client that connects and never reads can no longer stop detection and storage;
  it is disconnected. One user can hold at most 32 connections.
- The password dialog and the audit log show the fields the command really uses. A
  request that cannot be shown in full is refused.
- A custom router script runs as root, so the script and its folders must belong to
  root and be writable by root only. Setting the router source always asks again.
- Quarantined databases are no longer writable by group `shield`.
- A pause without an end time raises a reminder every 8 hours, which cannot be
  suppressed. The audit log records what a suppression silences (S-07, partly).

### Added

- **Behavior Risk vs. Evidence Confidence** (phase 1): two scores per alert;
  declarative evidence models for SSH brute force, port scan, gateway MAC change,
  ARP conflict, DNS resolver change and rogue DHCP list observed and missing
  evidence. DNS change and rogue DHCP corroborate each other when close in time.
- Evidence-graph edges keep their first 8 evidence refs plus the 24 newest,
  instead of only the first 32 (which had all expired on long-lived edges).
- **Gray zone** (phase 2): near-misses, low-confidence and suppressed signals
  are recorded for the analyst; only a person promotes (audited incident with an
  `analyst_promoted` reason) or dismisses them.
- **Raw log lines** (phase 3): journal, auditd, syslog and probe events keep
  the original line, redacted and capped, next to the normalized event.
- **Live workspace** (phase 4): up to ten filtered tabs with Live / Pause /
  Search / Replay, groups discovered from telemetry, entity lifetime history.
- Each phase passed `scripts/phase_gate.py`: acceptance tests pass on the phase
  and fail on the commit before it, ruff, mypy, full suite at `ulimit -n 1024`.

- `CapabilityBoundingSet` for `shield-agent` (14 capabilities, no
  `CAP_SYS_ADMIN`/`CAP_SETUID`/`CAP_SYS_MODULE`), measured with
  `scripts/verify-agent-capabilities.py` and the real eBPF probes.
- `tests/test_response_e2e_netns.py`: response apply / verify / rollback
  against real nftables with the real privileged helper.

### Added

- Detection validation: 20 attack scenarios (SSH brute force, port scan,
  ARP/DNS/DHCP MITM, deleted executable, backdoor listener, USB, FIM,
  privilege escalation, a multi-step recon→SSH chain, and two below-threshold
  cases) replayed through the real agent pipeline — detectors, Risk/Evidence
  Confidence scoring, gray zone and correlation. 20/20 detected;
  `scripts/detection-scenarios.py` emits an evidence report.

### Diagnostics

- Structured `event key=value` log lines: `agent_starting` banner,
  `heartbeat` every 10 min, `maintenance_pass` with per-step timings and DB
  vs. cap, `alert` with rule/risk/confidence/subject/id.
- The shared database lock is now tracked: `slow_sql`, `lock_held_long`,
  `watchdog_ping_slow` (names who holds the lock and doing what) and
  `event_loop_lag` make a watchdog kill self-explaining.
- Repeated desktop-notification warnings collapse to one line per 10 minutes.
- Millisecond timestamps and padded levels. See `docs/TROUBLESHOOTING.md`.

### Performance

- Event pipeline 12.8x faster on real data (8.99 -> 0.70 ms/event, 6,000 real
  events on a copy of a 2.9 GB database): WAL with `synchronous=NORMAL`
  (the forensic ledger still fsyncs), and one commit per event for the event
  and its evidence graph.

### Fixed

- **Agent killed by the watchdog during size-cap maintenance (found on 3.0.0a9).**
  The graph orphan cleanup scanned the whole edge table three times per pass
  (5.4 s each, holding the shared lock, thrashing the 1 GB cgroup's page
  cache). Now cursor-bounded with index probes (pass 20.9 s -> 3.7 s) and
  event trimming is chunked. Also: IPC client disconnects no longer log an
  ERROR, and the Live workspace loads its groups on connect.
- Live workspace tabs blinked: every event cleared and rebuilt the table
  (130 times in 15 s on the live agent) and dropped the selected row.
- Investigation screens were partly English in the Vietnamese UI; an i18n
  audit now runs in the test suite.
- Found on the installed 3.0.0a4 and fixed in 3.0.0a5: a refused WAL
  checkpoint aborted a whole maintenance pass; the size cap stopped trimming
  events while any orphan edge remained (2,515 MiB used vs. a 2,048 MiB cap);
  stale health rows of removed collectors; an upgrade copied the database
  twice; the traffic graph never rendered (missing `PySide6.QtOpenGL`); the
  header showed the wrong version; workspace "NEW" badges and replay state.
- **Port-scan detection went blind after an IP change.** The packet helper
  read its local addresses once at startup from `/etc/hosts` and the
  default route. It now reads every local address from the kernel and
  refreshes every 30 s.
- `tests/test_portscan_netns.py` called a function removed long ago and had
  never run (root-gated); rewritten for the current helper -> ingest pipeline.
- Journal, syslog and probe stored the verbatim `message` in normalized data
  without secret redaction.
- Near-misses could have been counted as detections by replay, assessment and
  eval runners; they are filtered.
- Automatic backups are pruned after the new copy is written (pruning first
  left one extra copy and could remove a good backup early).
- **Agent killed by the watchdog after the Beta 1.0 "fix".** Two causes, both
  reproduced on a copy of a 2.5 GB production database:
  - the daily backup and the full integrity check ran on the shared SQLite
    connection and held its lock for the whole copy/scan (integrity check alone:
    18.6 s with a warm cache), while the watchdog ping waits on that lock. The
    agent restarted, the backup was still due, and the cycle repeated until
    systemd gave up. Both now use a separate read-only connection; the probe
    wait dropped from 18.1 s to 0 ms on the same database. The full integrity
    check now runs at most once a day instead of on every maintenance pass.
  - `Type=simple` counted `WatchdogSec` from process start, so a cold start
    longer than 90 s was killed before it logged anything. The unit is now
    `Type=notify` with `TimeoutStartSec=300`; `READY=1` is sent only after the
    store answers. `WatchdogSec=90` is unchanged.
- **Size cap deleted real events to make room for orphaned graph edges.** The
  evidence graph was ~1.6 GB of a 2 GB cap, and ~90 % of scanned edges had no
  surviving evidence, yet each pass deleted 50,000 events first. The size cap
  now prunes orphaned graph data before trimming any event.
- **Backups were never pruned** (85 GB on the developer's machine). The agent
  now keeps the newest `SHIELD_BACKUP_KEEP` (default 3) daily and pre-upgrade
  backups and removes temporary files left by an interrupted backup.
  Pre-migration backups are kept.
- **Desktop notifications never arrived.** The root agent switched user with
  `setpriv`, which its own hardening blocks (`setresuid failed: Operation not
  permitted` on every attempt). Notifications now go over IPC to the new
  `shield-notify` user service, which also warns when the agent is unreachable
  for two minutes.
- Mixed IPv4/IPv6 authorised ranges made `scan_authorized_range` raise
  `TypeError`; the live evidence feed task was not tracked for shutdown;
  `pin_gateway_arp`, evasion and router polling passed `None` as an interface
  when none could be detected.
- Packet ingest hardening, bounded notifier delivery and test fixture cleanup
  from the 2026-09-11 audit.

### Quality

- ruff: 51 findings → 0. mypy: 136 errors → 0.

### Documentation corrections

- Removed or corrected statements that the code or evidence did not support:
  the watchdog "fixed and verified" claim, "ten" report sections (there are
  eleven), the "58 rule identifiers" count (no reproducible count exists),
  "roughly a millisecond" (never benchmarked), "all data stays on the machine"
  (optional Telegram), and "restricted capabilities" for the agent.

## [Beta 1.0] — 2026-08-29

Internal package version: `3.0.0a2`.

First public release.

### Monitoring and detection

- Endpoint telemetry: process execution, file writes, and outbound socket
  connections through eBPF/bpftrace where the kernel supports it, with measured
  per-event-kind coverage reporting rather than assumed coverage.
- File integrity monitoring, listening-socket inventory, USB device events,
  journal and auditd ingestion, and syslog reception from authorised sources.
- Network telemetry: ARP and neighbour observation, DNS resolver monitoring,
  connection and flow aggregation, device discovery, and traffic statistics.
- Detection rules spanning authentication attacks,
  reconnaissance, malware-execution behaviour chains, network tampering
  (ARP, DNS, DHCP, ICMP redirect), device inventory, file and configuration
  tampering, risky service exposure, and Shield's own integrity.
- Correlation of related alerts into incidents, including multi-step chains.

### Evidence and investigation

- Evidence graph with 12 entity types and 11 relations, enforcing that no edge
  exists without a valid evidence reference.
- Expert Evidence: a read-only query surface over the event store, with hard
  row limits, timeouts, redaction, and an audit trail.
- Deterministic incident reports: eleven fixed sections — nine built only from
  measured data, each carrying an explicit epistemic state, and two reserved
  model prose slots that are unused.
- Guided incident Q&A: five closed questions — summarise, explain evidence, how
  certain, related process, what to inspect next — answered deterministically
  from the report without a model. Questions outside the set, and
  requests to take action, are refused deterministically.

### Response

- Six action types with declared level, blast radius, reversibility,
  preconditions, and rollback.
- Actions verified against observable system state rather than assumed to have
  worked; automatic rollback when verification fails.
- A privileged helper exposing a fixed operation set over a Unix socket, so the
  agent never executes arbitrary commands.

### Robustness

- Bounded database maintenance: retention deletes, size-cap trimming, and
  evidence-graph pruning are each capped per pass and resume on the next tick,
  so maintenance cannot hold the database lock long enough to miss the systemd
  watchdog.
- Guardian service, forensic ledger verification, database integrity checks, and
  alerts when Shield's own collectors go quiet or fail.
- Isolated worker infrastructure for future local model work: separate process,
  transient systemd scope with memory and CPU limits, network removed, strict
  output validation, and one global worker at a time.

### Interface

- Vietnamese and English throughout.
- Incident report and guided Q&A on the incidents screen, with evidence
  references that open the Expert Evidence viewer.

### Privacy

- Monitoring data stays on the machine by default. No cloud service, no
  telemetry upload, no remote AI. Optional Telegram notifications, when an
  administrator configures them, send redacted alert text; see
  `docs/PRIVACY.md`.
- Secret redaction applied before storage and before display.

### Known limitations

- Single host. No fleet management or central console.
- No independent security review, and no completed 24h/72h/7-day soak testing.
- Kernel telemetry requires `bpftrace`; without it, endpoint visibility is
  reduced, and Shield reports the reduced coverage rather than concealing it.
- Detection thresholds are tuned against one real environment.
- Response actions beyond `block_ip` have had limited real-world exercise.
- Interface is Vietnamese and English only.
- The startup watchdog timing defect that restarted the agent around cold boot
  was addressed in this release. *Correction (2026-09-27): the fix was not
  sufficient; see Unreleased.*
- No language model is used by any feature. The isolated worker infrastructure
  is present but dormant; see the release notes for why.
