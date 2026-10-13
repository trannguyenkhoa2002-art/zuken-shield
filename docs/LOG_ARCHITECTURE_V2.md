# Log Architecture v2 — Sprint 1 contract: Log Explorer reliability

Status: **Sprint 1 contract (development), remediation round 2.** It narrows how the existing Expert Evidence explorer searches and pages. It adds no new store, schema, IPC command or service.

"Log Architecture v2" is the name of this contract, not of a storage version. Event schema version 2 (`EVENT_SCHEMA_VERSION = 2`) and store schema 11 are unchanged.

## 1. What is reused, unchanged

| Component | Role |
|---|---|
| `shield.common.models.Event` (schema v2) | Event identity (`event_id`), timestamps, origin, trust, normalized content hash and sanitized raw line. Field names, constructor order and serialization are unchanged. |
| `shield.agent.store.Store` (schema 11) | The only event database. No migration. |
| `shield.evidence.queries.EvidenceQueries` | The only historical read path. It keeps the mandatory 7-day maximum window, the 500-row page cap, the whitelisted JSON filters, the time budget, redaction and the query audit. |
| IPC commands `expert_search_events` / `expert_get_event` | The only UI → agent search interface, behind the existing socket permission and peer-credential boundary. No new command. |
| `EvidenceTab` (`shield/ui/__main__.py`) | The Log Explorer. The UI never opens SQLite. |
| Incident, alert and evidence identity | `incident_refs` (`ref_kind = 'evidence'`), `alerts.evidence.event_id`, `event_id`. Unchanged. |
| Trust and redaction | `origin`/`trust` values and the shared redaction rules are unchanged. Authenticated and unauthenticated evidence keep their existing distinction. |

**Not introduced:** a second event database, search engine, evidence graph, raw-log archive, COUNT query over history, schema change, retention change or service change.

## 2. Query lifecycle

1. **Start.** Pressing *Search* starts a new search. The UI freezes the **scope**: `start_time = now − window`, `end_time = now`, and all filters at that instant. Any earlier pending search request becomes obsolete, and so does any pending detail request (§2.1).
2. **Page.** *Next page* reuses the frozen scope **exactly** plus the cursor returned by the previous page. Neither clock movement nor edits to the filter boxes change an in-progress search. Only one page request is outstanding at a time.
3. **Correlate.** Every request carries a unique `request_id` (`evsearch-<generation>-<random>`, `evdetail-<random>`). The agent echoes it in `expert_search_events_result`, `expert_get_event_result` and `command_error`. The UI accepts a result or an error only if its `request_id` is the one currently pending. Results and errors of obsolete requests are discarded without changing the table or raising a dialog. Errors without a `request_id` follow §7.

### 2.1 Detail lifecycle

The detail panel shows only the **current selection intent**:

| Event | Effect on the detail request and panel |
|---|---|
| Select a row with an `event_id`, or `open_event(id)` from another screen | New `expert_get_event` request; the panel shows *loading*. Any earlier detail request is obsolete. |
| The send fails | The request ends immediately; the panel says the request **could not be sent**. |
| New search, mode change to live (§4.1), selection cleared | Pending detail request invalidated; panel returns to *select an event*. No request is sent. |
| Select a row without an `event_id` | Pending detail request invalidated; the row's local data is shown. |
| Current result with an event | Detail rendered. |
| Current result with `event: null` | **Not found**: the agent looked and has no such event. |
| Current correlated `command_error` | **Could not be loaded** with the error code. Explicitly not "not found". |
| Obsolete result or error | Discarded; the panel is not touched. |

"Selected" means **membership in the Qt selection**, not the current index. `clearSelection()` empties the selection while `currentRow()` still names a row; that is a deselection. A row is used only if it is in the selection: the current row when it is selected, otherwise the single selected row.

## 3. Stable pagination

- Order is `ts DESC, id DESC` (`id` is the store row id), so equal timestamps have a deterministic order.
- The cursor is `"<ts>:<row id>"` of the last row returned. The next page selects `ts < cur_ts OR (ts = cur_ts AND id < cur_id)` within the same frozen window. A malformed cursor (non-numeric or non-finite `ts`; row id not an integer in `0..2^63−1`) is refused (`command_error`); it is never ignored.
- The agent returns `next_cursor` whenever the page was **full**. A full page does **not** prove that another row exists: the next page may be empty. The UI therefore says that additional results *may* be available and offers *Next page* to check. An empty `next_cursor` means "no more rows in this scope". No lookahead or count is performed.
- **Stated limit — not a snapshot:** paging runs over a live table. A row inserted after the search started is excluded if its `ts` is newer than the frozen `end_time`, or if it sorts before the cursor. That includes a late row with an equal `ts` and a higher row id. Rows that existed when a page was read are never repeated or skipped by the cursor itself.

## 4. Result states and UI memory limit

The tab's table — and the row dictionaries it retains — holds at most **`DISPLAY_BUDGET = 500`** rows, whatever it is showing. Live rows and historical rows are never in the table at the same time (§4.1). A search requests pages of at most `min(100, remaining budget)` rows.

| State | Meaning shown to the user |
|---|---|
| `pending` | a request is outstanding |
| `more_available` | the last page was full; additional results **may** be available — *Next page* checks |
| `complete` | the agent reported no further rows in the scope |
| `budget_reached` | the display limit is reached **and** more rows may exist; narrow the search. Never presented as "complete". No count is computed. |
| `error` | the current request failed or was refused, with the agent's error code |

Viewer limits are distinct from collector loss. The live viewer's "scrolled out of view" count, the paused-feed counter and the search display budget are presentation limits, not telemetry loss.

### 4.1 Display modes

| Mode | Table contents | Transition in | Incoming live events |
|---|---|---|---|
| `live` | live rows, newest first, oldest evicted beyond 500 | *Live* switched on | inserted |
| `paused` | the live rows present when paused | *Live* switched off while `live` | dropped and counted ("scrolled out") in the viewer status |
| `history` | rows of the current search only | *Search* pressed (from any mode) | dropped and counted on a **separate** notice line |

- `history → live` cancels the search (including any pending page), clears pagination state and the table, and invalidates the detail request. A late reply of that search is obsolete and can never enter the live table.
- `paused → live` resumes on the same live rows. Historical results are not restored after leaving `history`.
- In `history`, the search status line (pending, error, display-budget and incomplete-results notices) is owned by the search. Live events, language changes and paused-feed counting never overwrite it.

## 5. Incident and alert truncation

A search filtered by `incident_id` or `alert_id` resolves that object's evidence references, capped at `refs_limit = 500` (the existing `IN (...)` safety cap, unchanged). The search result now includes:

- `refs_truncated` (bool): true when the object has **more** than `refs_limit` references. The agent reads `refs_limit + 1` rows to decide; there is no COUNT.
- `refs_limit` (int): the cap.

When `refs_truncated` is true the UI shows an **incomplete-results** notice for as long as the results are displayed. It never implies that the incident has only that many events. The selected references are the first `refs_limit` by `event_id` order, which is deterministic but not chronological.

## 6. Errors and input validation

| Condition | Agent response (existing IPC contract) |
|---|---|
| Malformed time window, cursor, `alert_id`, filter name, filter container, filter value type or integer out of domain | `command_error {cmd, error, request_id}` |
| Query time budget exceeded | `command_error {cmd, error, request_id}` |
| SQLite error during the query | `command_error {cmd, error: "query_failed", request_id}` |
| SQLite error writing the mandatory query audit record | `command_error {cmd, error: "audit_failed", request_id}`. The result is **not** returned (fail closed). This is a response contract, not an atomic query + audit + delivery transaction: the store commits the audit and ledger rows before its post-commit durable sync, so a failure there still yields `audit_failed`. **`audit_failed` does not prove that no audit record was committed.** |

Status and notice lines render as **plain text**. Agent error text, including compatibility warnings, is shown literally and never interpreted as markup or links.

A malformed request or an expected SQLite failure never terminates the client connection; the next valid request on the same connection is served. Only `sqlite3.Error` is converted. Programming defects still propagate. `query_failed` and `audit_failed` carry no SQL text, path or exception detail. `request_id` in `command_error` is an additive field; older clients ignore it. Authentication, peer-credential checks, the filter whitelist and the time-window cap are unchanged.

Filter rules:

- `filters` absent or `null` means no JSON filter. Any other non-object value, including `[]`, `false`, `0` and `""`, is an error. It is never treated as "no filter".
- Within an object, a `null` or `""` value means that field is not filtered.
- `ip` and `host` must be strings.
- `pid`, `port` and `uid` accept a JSON integer or an ASCII decimal string of at most 20 characters after trimming whitespace. The string is normalized to an integer. Booleans are rejected.
- Domains are checked before any SQLite binding. The UI applies the **same** domains to its numeric inputs (`pid`, `port`, `alert_id`) before any conversion. Length is checked before `int()`, and only ASCII digits are accepted. An invalid input starts no search: it sends no request, changes no mode and clears no table. It is never dropped to run an unfiltered search. The input error is shown on the notice line, and a later valid search clears it.

| Value | Accepted range |
|---|---|
| `pid` | `0..2^31−1` (`pid_t`) |
| `port` | `0..65535` |
| `uid` | `0..2^32−1` (`uid_t`; `4294967295` is auditd's "unset") |
| `alert_id`, cursor row id | `0..2^63−1` (SQLite signed 64-bit) |

## 7. Compatibility

- Event IDs, alert IDs, incident IDs and evidence references are unchanged.
- The result payload gains `refs_truncated` and `refs_limit`; existing keys (`events`, `next_cursor`, `window_s`, `request_id`) are unchanged.
- **Correlation boundary.** The stale-response and stale-error guarantees of §2 require an agent that echoes `request_id` in `command_error`; this agent does. A `command_error` **without** `request_id` (an older agent) cannot be attributed. A superseded request can still fail late, so "exactly one request pending" proves nothing. Such an error:
  - is shown as a **protocol-compatibility warning** with its `cmd` and error text;
  - does **not** cancel, fail or complete the current search or detail request, and is never assigned to one;
  - never raises a dialog.

  Against an older agent, a current request that genuinely failed therefore stays *pending* while the warning is visible. The user re-runs the search. This is the honest limit; the UI does not guess.

## 8. Next increment (not in Sprint 1)

- **Dynamic Event Catalog:** delivered in Sprint 2 as a presentation layer over the existing filters (§9). A backend inventory query (distinct `kind`/`source` over stored history) remains **not** implemented; it would need its own contract and index decision.
- Moving expert queries off the agent's event loop, or onto a separate read connection with an interrupting progress handler. Today the time budget is checked only before and after the query.
- Indexing for JSON filters.

## 9. Dynamic Event Catalog (Sprint 2)

Status: **Sprint 2 contract (development).** The catalog is a presentation layer in the Evidence Explorer (`shield/ui/event_catalog.py`, `EvidenceTab`). It adds **no** IPC command, query shape, schema change, index, COUNT, or second store.

### 9.1 Classification

Each known event `kind` maps deterministically to exactly one category (`KIND_CATEGORY`). The kinds were taken from the collectors in the source tree. The drift test (`tests/test_event_catalog.py`) imports the closed protocol lists (`log_ingest.ALLOWED_KINDS`, `packet_protocol.OBSERVATIONS`), so additions there fail it; the other collectors' kinds are checked only as a curated, hand-written list. A kind renamed or added in those emitters is **not** detected automatically — it simply appears under *Other / unclassified* until mapped.

| Category | Known kinds |
|---|---|
| Authentication | `ssh_login`, `ssh_failed_password`, `ssh_auth_success`, `ssh_auth_failure`, `sudo_failed`, `sudo_failure` |
| Network | `tcp_syn`, `tcp_ack`, `tcp_ack_seen`, `tcp_ack_window`, `arp_reply`, `arp_request`, `ndp_advertisement`, `icmp_redirect`, `dhcp_offer`, `dns_query_out`, `dns_resolvers`, `host_seen`, `socket_connect`, `listener_opened`, `listener_closed`, `listener_observed`, `promisc_mode` |
| Devices and USB | `usb_added`, `usb_removed`, `usb_new`, `usb_device_added` |
| Processes | `process_exec`, `process_exit`, `process_started`, `process_exited` |
| System and services | `service_changed`, `syslog_message`, `log_line` |
| Files and integrity | `file_created`, `file_deleted`, `file_modified`, `file_open`, `file_write`, `security_file_changed` |
| Shield internal | `response_verification_failed`, `probe_spool_overflow` |
| Other / unclassified | every other `kind` |

Rules:

- **Presentation only.** A category is a display label. It is not a detector decision, carries no risk score, and never changes or elevates `trust`. Nothing derives severity from category membership.
- **Identity preserved.** `source`, `kind`, `event_id`, `trust`, origin and evidence references are unchanged. Readable names are shown *beside* the technical `kind` value, never instead of it. Searches always use the original values.
- **Unknown kinds stay visible.** An unrecognised `kind` is listed under *Other / unclassified* as soon as it is observed. It is shown with its raw value and an "Unclassified type" label. It is never dropped and never marked suspicious.
- **Mapping is by `kind`, source is kept.** For example, the same `process_exec` from `auditd` and from `kernel` falls in one category. Each observed source still gets its own catalog entry (§9.2), so sources are never conflated when source identity matters.

### 9.2 Catalog content ("dynamic")

The catalog lists:

1. **All known kinds** of the selected category, each as an *any source* entry, whether or not they have been seen.
2. **Each observed `(source, kind)` pair**, as its own entry under its category. Observation sources are the live feed (in every mode) and the rows of accepted search results.

Bounds:

- At most `MAX_OBSERVED = 512` observed pairs are kept. Once full, each observation of a not-yet-listed pair is **counted as an omitted observation** (`omitted`); the same omitted pair seen twice counts twice. The count is **not** the number of distinct omitted pairs: counting distinct pairs would require remembering every omitted pair, an unbounded set. The warning is shown (or updated) immediately when the count changes, without rebuilding the selector. Omission affects only the catalog list; the events themselves are untouched.
- Values longer than 128 characters, empty values and non-strings are not listed, because truncating a value would make the search target the wrong thing.
- Display text replaces control characters with `?`, wraps a value with leading/trailing (or only) whitespace in double quotes so `" a "` is distinguishable from `a` and `"   "` from *any source*, and is truncated to 64 characters. The stored value used for searching is the original.

**Scope statement shown in the UI:** the list is the known types plus the pairs *this window* has seen. It is **not** an inventory of stored history: no backend mechanism discovers all stored kinds, and none is claimed. No counts are displayed.

### 9.3 Filtering

*Show events* writes the selected entry's `kind` (and `source`, or empty for *any source*) into the existing filter boxes so they are visible, then runs the existing **Search** (§2–§6): frozen scope, `request_id` correlation, 500-row display budget, honest continuation and UI input validation.

**Exact identifiers.** The request carries the entry's original `kind` and `source` verbatim. They do **not** pass through the filter boxes' leading/trailing-whitespace trimming that a manual **Search** applies: `" spaced_kind "` is sent as `" spaced_kind "`, and a whitespace-only `kind` or `source` is sent as that constraint, never as empty (which would remove the filter). Only the *any source* entry has an empty `source`. Pagination reuses the frozen scope, so later pages keep the exact values. Other visible filters (origin, PID, IP, port, incident/alert/event ID) stay applied, and the UI says so.

**Per-field exact provenance (ordinary Search after Show events).** Show events fills both boxes and establishes independent exact bindings for Kind and Source. Each binding holds two strings: the **raw** catalog value and a **snapshot of the text the box actually shows** after Qt populated it. They can differ: `QLineEdit` silently drops a leading U+FEFF, so `"\ufeffkind"` shows as `kind` and `"\ufeff"` as an empty box. The shared `_kind_source_filters` resolver compares each box with its *snapshot* and, while they match, sends the *raw* value verbatim, including whitespace, invisible characters and exact empty Source (Any source). Binding absence is represented explicitly by `None`, never by string truthiness.

- Any edit (typing, clearing, paste, undo, programmatic text change) invalidates only that field. The edited field follows legacy manual trimming; the untouched field remains exact. Retyping or undoing to the original text does not restore provenance. Only a new Show events establishes fresh bindings for both fields.
- Each binding is rechecked against actual text at request construction, also catching signal-blocked programmatic changes. A change and restoration entirely hidden from signals and request construction is not an observable edit; product code must not use that pattern to bypass invalidation.
- Editing both fields makes both manual. Ordinary searches without catalog provenance retain legacy trimming.
- PID/IP/time/other-filter edits, invalid numeric input, language switching, catalog highlighting without Show events, Live/History changes and asynchronous replies do not invalidate either binding. Invalid numeric input sends nothing and preserves the valid search state.
- The bilingual notice names exactly which fields still use exact catalog values. Editing one field does not change the meaning of the other field.
- Pagination uses the frozen search scope regardless of subsequent edits; only a new search resolves the current boxes.
- **Hidden or altered values are shown.** When a bound value differs from what its box shows, or contains invisible characters or edge whitespace, the catalog notice adds a line with the exact value in escaped form (`\ufeff`, `\u00a0`, control characters as `\uXXXX`; a literal backslash as `\\`; edge or only whitespace in quotes). It is plain text and display-only; the request uses the raw value.
- **Explicit release.** A box that already looks empty (for example a bound `"\ufeff"`) cannot be invalidated by clearing it, because clearing an empty box changes nothing. The binding therefore stays active and the notice keeps saying so. *Stop exact match* drops both bindings explicitly; the box text then follows manual trimming.

| Property | Behaviour |
|---|---|
| Match | Exact equality on stored `kind` (and `source`), done by the existing `EvidenceQueries.search_events`. Not a client-side filter of a loaded page. |
| Bounds | The selected time window (at most 7 days), page cap, time budget and audit all apply as for any search. |
| Index use | With a `source`, the existing `idx_events_source_ts(source, ts)` applies. With *any source*, the window is scanned by `idx_events_ts` and `kind` is filtered row by row: bounded by the window, but **not index-assisted**. A `(kind, ts)` index would be a schema change and is deferred pending approval. |
| Categories | A category is **not** searchable as a whole. The backend has no multi-kind filter, and the catalog does not fake one by filtering a page. |
| Side effects | None on stored events. Catalog state is in-memory in the viewer. |

### 9.4 Inspector

The Event Inspector's identity group gains two rows after `kind`:

- **Event type name** — the readable name, or "Unclassified type".
- **Category (presentation only)**.

The raw `kind`, `source`, provenance, trust and links rows are unchanged. All catalog, status and inspector text is plain text, so untrusted values are never interpreted as markup.

## 10. Investigation timeline (Sprint 3)

Status: **Sprint 3 contract (development).** A chronological view of a **bounded** set of stored events, inside the existing Evidence tab (`InvestigationTimelinePanel`, logic in the Qt-free `shield/ui/timeline_view.py`). It adds **no** IPC command, query shape, schema change, index, COUNT, store or Event Inspector: rows come from `expert_search_events`, and selecting a row opens the existing Event Inspector through `expert_get_event`.

### 10.1 What existed, and the gap

| Existing | What it does | Why it is not this timeline |
|---|---|---|
| Evidence Explorer (§2–§9) | Filtered search, incident-ID filter, newest first | No chronological order; no per-row link marking; ingestion time not shown |
| Event Inspector | One event with its `alert_ids` / `incident_ids` | One event at a time |
| Incidents tab, grouped-alert double-click | Lists alerts (not events) for a subject | Alerts only; no evidence |
| Live Workspace replay | History of a log group's filter | No incident linkage |
| `EvidenceQueries.get_entity_timeline` / `entity_history` | Graph edges or entity evidence (model/report path) | Not exposed to this UI; entity- not incident-scoped |

### 10.2 Timestamps and time zone

- **Event time** is `ts`: when the event happened, as reported by its collector. It is POSIX seconds (UTC-based). A probe's events carry the probe's clock; Shield does not correct skew.
- **Received by Shield** is `ts_ingested`: when Shield accepted the event. Legacy rows store `0`, shown as *not recorded*. The two are shown side by side and never merged; a difference is shown, not interpreted.
- Both are displayed in **this computer's local time zone**, with milliseconds and the UTC offset in force at that instant (for example `2026-10-12 08:59:02.123 +11:00`), so DST changes stay unambiguous.
- **Millisecond policy:** the whole timestamp is rounded to the nearest millisecond (half up) **before** calendar conversion, so `…40.9996` displays as `…41.000` in the next second, and the date, time, milliseconds and UTC offset all describe the same displayed instant. The display is within 0.5 ms of the stored value; no sub-millisecond precision or ordering is claimed. Ordering always uses the stored value, never the display.
- **Field-specific missing values (S3-RR1).** `events.ts` and `incidents.first_seen` / `last_seen` are `REAL NOT NULL` with no sentinel, so **0 and negative values are real instants** (1970-01-01 00:00:00 UTC, and before 1970). They are displayed, sorted by their signed value, and accepted as incident-window endpoints. Only `ts_ingested` has a "0 = not recorded" convention: a legacy `DEFAULT 0` column, filled in by `Event` when zero. So `ts_ingested = 0` shows *not recorded*, while an event that occurred at epoch 0 shows `1970-01-01 …`.
- **Usable range:** finite signed values in `[-62135596800, 253402300799]` (0001-01-01 to 9999-12-31 UTC) that the platform calendar converts. Missing (`None` or empty) is shown as *time unavailable*. NaN, infinity, values beyond the range, huge integers, booleans and non-numeric values are shown as *invalid time value*. No replacement time is invented and the stored value is not changed. Such rows keep their event ID, source, kind and Inspector access, and sort last.
- **Negative rounding** follows the same rule, half up (towards +∞): `-0.25` is `1969-12-31 23:59:59.750 UTC`.
- **Event Inspector.** Both times in the existing Inspector use the same safe formatter (full date, milliseconds, offset of the displayed instant), with the same field-specific missing rules. An unusable value shows *invalid time value* and never raises, both for agent replies and for the local view of a row without an event ID.
- **Explorer table (S3-R2-QA1).** The *Time* column of the explorer table (search results and live events) uses the same safe formatter and occurrence-time rules: zero and negative values are real instants, a missing value is *time unavailable* (never 1970 or the current clock), and an unusable value is *invalid time value*. A row's cells are computed before the row is added, so one event cannot leave a half-inserted row, interrupt the rest of a reply, or leave the search status stale. The labels follow a language switch. Other tabs keep their existing short time format.
- An incident whose stored `first_seen` / `last_seen` (or the padded window) is not usable is **refused** with a visible message: no request is sent, and no window is guessed. The same applies to *events around* a row whose event time is not usable.

### 10.3 Ordering

Ascending by `(ts, row_id, event_id)`. `row_id` is storage order. Rows with an identical `ts` are marked *(= same time)*: their relative order is storage order and **does not show which happened first**. Rows without a usable `ts` sort last.

### 10.4 Relationships (what a row's position means)

| Label | Meaning | Basis |
|---|---|---|
| **Referenced by incident X** (bold) | The incident has a stored evidence reference to this event | `incident_refs` via the existing incident-filtered search |
| **Starting event** | The event the user started from | User choice |
| *Near in time — reference not checked* | A nearby event that the incident-filtered search did **not** return. Whether the incident references it is **not known** | — |
| *Near in time only — no relationship shown* | Around a single event; no incident is being checked | — |

**No negative label (S3-R1).** The timeline never states that an incident does *not* reference an event. The referenced-events result is the set of rows returned by an earlier query; a genuine reference can be added afterwards (new evidence, or an existing event newly attached to the incident), and completion or non-truncation of that query does not freeze the reference set. Absence from a returned result is therefore never treated as absence from `incident_refs`. A positive label is kept once a query result has established it.

Closeness in time is **never** presented as a relationship or cause. No relationship, missing event, cause, risk or severity is inferred; no risk score is generated. Alert IDs and incident IDs per event stay in the Event Inspector, where `expert_get_event` already provides them.

### 10.5 Scope, bounds and completeness

- **Incident timeline** (from the Incidents tab, or from the Inspector's incident list):
  - **Window:** `[first_seen − 1 h, last_seen + 1 h]` from the stored incident record. It is capped at the 7-day search limit, keeping the most recent 7 days and showing *INCOMPLETE*. The UI always states that referenced events outside the window are not shown.
  - **Request:** one request with `incident_id`, limit 500.
  - **Truncation:** if the incident has more than 500 evidence references, the existing `refs_truncated` flag is shown as *INCOMPLETE*. If the 500-row budget is reached with more available, that is shown too.
  - **No record:** without a stored incident record (no timestamps), the timeline is refused with a message. No window is guessed.
- **Events around a row or event** (user click only):
  - **Window:** a chosen ±1 min / ±5 min / ±15 min / ±1 h window around the row's event time, with no other filter.
  - **Budget:** the page and budget are what remains of the **500-row** display budget. When it is exhausted the request is refused.
  - **More pages:** further pages are explicit (*Load more nearby events*). They use the existing frozen scope and cursor, and a partial result says so.
- **Nothing automatic.** Selecting a row only opens the Inspector, which was already the explorer's behaviour. No search runs automatically on selection or on new live events.
- **Inspector request lifetime (S3-R2).** A detail request started from a timeline row belongs to that selection. Opening another incident, switching to an around-event timeline, clearing the timeline, a refused opening, deselecting, or selecting a row without an event ID invalidates it through the existing `EvidenceDetailRequest`: a late success or error is ignored by `request_id`, and the Inspector returns to empty. No extra request is sent to do this. Detail opened from the explorer table or from another screen (`open_event`) is not affected. When the user opens a timeline from the Inspector's own buttons, the completed detail they clicked from is kept.
- **Existing Sprint 1 protections apply unchanged** through `EvidenceSearchSession`: frozen scope, per-request `request_id`, stale replies and errors ignored, mandatory query audit and redaction in `EvidenceQueries`.
- **The timeline's own sessions are separate.** The main explorer table, its filters and the Dynamic Event Catalog's exact Kind/Source bindings (§9.3) are untouched by timeline requests.
- **No global claims.** No claim of global incident completeness, database snapshot consistency or causal reconstruction is made. Pagination is not a snapshot (§3).

### 10.6 Row content

Each row shows:
- **times:** event time and received time;
- **relationship;**
- **type:** the readable type name next to the raw `kind`, so unknown kinds show *Unclassified type*;
- **source;**
- **event ID:** the original `event_id`;
- **raw evidence:** whether the raw line is *retained* or *not retained*. The content itself, already redacted at creation, is in the Inspector.

All text is plain (table items and a `PlainText` status label); identifiers are never interpreted as markup. Control characters in kind and source are shown as `?`, as in §9.2. Labels are English and Vietnamese.

## 11. Investigation workspace (Sprint 4)

Status: **Sprint 4 contract (development).** A usability slice over the existing Incidents tab, investigation timeline (§10) and Event Inspector (§9.4). It adds **no** IPC command, query shape, schema change, index, COUNT, store, second Inspector or second timeline. Display logic is Qt-free in `shield/ui/investigation_view.py`.

### 11.1 What existed, and the gap

Before Sprint 4, an incident could already open its timeline (Incidents tab button, or the Inspector's incident list), and a timeline row already opened the Inspector. The gaps were in the workflow:
- the Evidence tab did not say which incident was being investigated, beyond one status line;
- the stored incident metadata (severity, state, first/last seen) was not visible there;
- there was no way back to the incident;
- opening an incident needed the button: no Enter or double-click;
- the incident table showed the raw `state` value and colour-only risk bands, with no severity text;
- the Inspector did not say where its event came from.

### 11.2 Investigation overview

The **Current investigation** panel sits above the timeline in the Evidence tab. It is read-only and sends nothing.

**Sources.** It draws on exactly two:
- **The stored incident record.** `Store.incident` is read once, by primary key, through `EvidenceTab.incident_lookup` when the timeline is opened. It is a **snapshot**, not a live view. It supplies the ID, title, subject, handling state, recorded severity and risk score, first/last seen and recorded alert count. Severity and risk are the correlation engine's stored values; nothing is recalculated. An unknown severity or state is shown literally, without colour.
- **The open timeline's `TimelineModel`.** It supplies the search window (and the 7-day cap), the loaded row counts, completeness and the selected row.

**Loaded is not total.** The count is *events loaded in this bounded view (at most 500)*, split into *referenced by the incident* and *only near in time (reference not checked)*. A permanent note says it is not the incident's total. No COUNT or extra search is made.

**Completeness.** The panel repeats the timeline's own states:
- loading or error;
- INCOMPLETE because of reference truncation, the row budget, the 7-day cap or a nearby page limit;
- refusal when the record has no usable time.

Only a finished search with none of these says *Search finished*. That statement covers only what the query returned for the window, not the incident as a whole (S3-R1).

**Times.** First/last seen and the window use the safe formatter of §10.2. Zero and negative values are real instants; a missing value is *time unavailable* and an unusable one *invalid time value*.

**Missing data.** If the record cannot be read, the panel says so and shows only the incident ID. A temporary database failure is quoted, with a hint to reopen (§11.3). If the record has no usable time, the timeline is refused with no search sent, and the panel keeps the incident so the user can see why.

**Context lifetime.**
- Opening another incident replaces the context immediately. The previous incident's rows, window and counts are never shown under the new one, and late replies are rejected by `request_id`.
- Opening an around-event timeline switches to *Around event X — no incident is being checked*.
- **Close investigation**, or the timeline's own *Clear*, removes the context, the timeline and any detail the timeline opened.

### 11.3 Navigation

- **Incidents tab.** Selecting a row only selects; nothing is searched. **Enter** or a **double-click** on an incident does what *Open incident timeline* does: one incident search.
  - **Real selection required (S4-R1).** Activation, and the button, need exactly one row in the actual selection, and the activated cell must be on that row. Qt's current index alone (for example after `clearSelection()`, which keeps `currentRow() == 0`) opens nothing and sends nothing. A current cell on a different row from the selection is ambiguous and is ignored. Activation with no valid selection is silent; the button still asks the user to pick one.
  - **Refresh.** A refresh re-selects only an incident that was genuinely selected and is still listed. It never selects a replacement.
- **Opening from another tab.** The Evidence tab is shown, the overview is scrolled into view, and keyboard focus moves to the timeline table.
- **Show incident in Incidents tab** returns to the Incidents tab and selects the incident's row without searching. If the incident is not in the listed set (the first 100, ordered by risk then last seen), the panel says so.
- **Navigation boundary (S4-R2).** Opening an incident first retires the current investigation, before any step that can fail:
  - the timeline's sessions are cancelled, so late replies and errors are rejected by `request_id`;
  - timeline-owned detail is released;
  - the screen is redrawn;
  - nothing is sent.

  Only then is the stored record read. This holds for **every** entry path. The Incidents tab does not read the Store on activation (S4-R2a): it passes the validated row's incident ID, and the `first_seen`/`last_seen` that row already holds from `list_incidents` (the same table and columns as `Store.incident`), to the existing opener. The record read in the Evidence tab is therefore the **only** read, and it happens after retirement.
  - **Who classifies errors.** The lookup is wired by the main window as `guarded_incident_lookup(Store.incident)`. "Database unavailable" errors (any `OperationalError`, such as locked, busy or I/O, and a plain `DatabaseError` such as a malformed file) become `IncidentRecordUnavailable`, which is the only error the Evidence tab catches. It still contains no SQL. Programming errors (`ProgrammingError`, `IntegrityError` and others) still raise, but only after the old investigation has been retired.
  - **What the user sees.** The panel names the requested incident and states that its record could not be read, quoting the error.
    - With explicit, valid times (as the Incidents tab passes from the displayed row), the existing bounded search runs.
    - Without them, the timeline is refused and no window is invented.
  - **Incidents tab.** It makes no Store read of its own. Its row times are the values listed at the last table refresh (the agent pushes `incidents_updated` and the tab re-reads on refresh). The summary shows the record read at open, so it may hold a newer `last_seen` than the window when the incident changed after the last list refresh. A row without times is opened without times: the record supplies them, or the timeline is refused.
  - **Retry.** Reopening after the fault clears opens the incident normally.
- **Inspector ownership (refines S3-R2).** When the user opens a timeline from the Inspector's own buttons, that completed detail is still kept. When **another incident is opened from outside the Inspector** (Incidents tab or another screen), a detail kept that way is released, so evidence from the previous investigation does not stay under the new one. Detail opened from the explorer table or by `open_event` is not affected, as before.
- **Inspector origin.** A line above the Inspector says where the event came from:
  - the explorer table or another screen;
  - the investigation timeline;
  - kept from the Inspector.

### 11.4 Attention cues

- **Incidents table.** A **Severity** column shows the recorded severity as text, bold and coloured only for *warning* and *critical*. Other values are shown literally without colour. The existing risk column and its bands are unchanged. The handling state is shown translated.
- **Inspector.** *Related alerts* and *Related incidents* are bold and coloured when, and only when, stored links exist. The original IDs remain the text.
- **Timeline.** Relationship labels are unchanged (§10.4). Nothing is labelled "not referenced", and closeness in time is never presented as a relationship.

Colour is never the only signal: every emphasised value is also text. No severity, risk or attack conclusion is generated. All values are plain text; untrusted identifiers and titles are shown with `display_value` (§9.2). English and Vietnamese labels follow a language switch.

## 12. Investigation query execution (Sprint 5)

Status: **Sprint 5 contract (development).** It changes **where and how long** `expert_search_events` and `expert_get_event` run. It does not change **what** they return: same `EvidenceQueries` methods, same SQL, ordering, limits, cursor, reference resolution and redaction. No IPC command, schema, index or write path was added.

### 12.1 What was blocking

`handle_command` ran both commands synchronously on the agent's asyncio thread, through the shared `Store` connection. That connection is serialized by a process-wide lock, which is also used by ingest, backup and the other `to_thread` work.

**Effects:**
- While a query was **waiting** for that lock, or **executing** SQL, the whole event loop stopped: every IPC client, event and alert consumers, and timers.
- `EvidenceQueries` checks its 5-second budget only **between** statements, so a running statement or a lock wait could not be cut.
- Nothing bounded how many queries could pile up behind each other.

### 12.2 Execution model

One `InvestigationQueryService` (`shield/evidence/query_service.py`) per agent. It owns the **whole lifecycle** of an accepted request:

**admission → read-only SQL → mandatory audit → terminal reply**

- **Admission: one slot per request, end to end (S5-R1).**
  - An accepted request holds a slot from admission until its mandatory audit has **settled**: written, or failed with an error. The slot is not freed when the SQL step finishes.
  - There are `1 + QUERY_QUEUE_LIMIT` = 9 slots, shared across all clients.
  - When all are taken, a request is refused **immediately** with `query_busy`. A refused request runs no SQL and queues no audit.
  - Every path frees the slot exactly once:
    - the job is cancelled while still queued;
    - shutdown, before or during SQL;
    - SQL error, timeout or interruption;
    - audit success or audit failure.
- **SQL thread.** A single non-daemon thread opens its own connection inside that thread on first use:
  - `file:<store.path>?mode=ro` with `PRAGMA query_only=ON`;
  - an explicit, absolute path with no fallback, never `immutable`;
  - the Python thread check is left on;
  - the connection is used and closed only by that thread.

  The Store connection and its lock are not used for reads. Each `SELECT` is an autocommit read, so no long transaction pins the WAL.
- **Audit thread (S5-R1, S5-R2).**
  - The mandatory audit (`store.add_audit_log`, through the Store's own locked write connection, **never** the read-only one) runs on a second, service-owned thread. It does not use the shared asyncio executor.
  - It is queued by the SQL thread as soon as a read completes, independently of the handler.
  - Cancelling the waiting handler, or the client disconnecting, therefore **cannot skip** the audit of evidence already read. A read interrupted by its budget or by shutdown read nothing and owes no audit.
  - The reply is released **only after** the audit is written.
  - At most 9 audits can be outstanding, and they run one at a time.
  - **Bounded lock wait (S5-R2, round 2).** The audit takes the Store's process lock through `Store.add_audit_log_within(timeout, …)`, waiting at most `AUDIT_LOCK_TIMEOUT_S` = 5 s. That equals the Store's own SQLite `busy_timeout`.
    - If the lock is not acquired in time, the request fails (`audit_failed`, no data) and **nothing is written, then or later**.
    - Its slot is freed once.
    - No other Store user's locking changes.
- **Loop.** The handler `await`s one future (`asyncio.wrap_future`); nothing waits synchronously on the loop.

**Recorded stages.** The lifecycle distinguishes:
- evidence read completed (SQL thread `completed`);
- audit submitted (queued to the audit thread);
- audit persisted (`audited`) or audit failed (`audit_failed`);
- result released (the handler's `send_to` after a successful audit).

Client disconnect and handler cancellation do not change those stages. Shutdown is described in §12.6.

### 12.3 Bounds and time (S5-N2: what the 5 seconds does and does not cover)

| Stage | Bound | Notes |
|---|---|---|
| Admission | 9 accepted requests end to end | then `query_busy`, immediately |
| Waiting for the SQL thread | **not a fixed time** | up to 8 queued requests, each up to its own SQL bound below |
| SQLite lock wait | `busy_timeout` = the **full** budget (5 s, `DEFAULT_TIMEOUT_S`), set per query | the progress handler does not run while waiting |
| SQL execution | the deadline is `job start + 5 s`, enforced by the progress handler every 1,000 VM steps | it is measured from job start, not reset after a lock wait. A lock wait plus execution therefore ends at about the budget after the lock is acquired, at the latest. Long single C-level steps and scheduling add small delays; this is not a hard real-time limit. |
| Post-query Python (row conversion, redaction) | **not separately bounded** | at most 500 rows per page |
| Mandatory audit: waiting for the Store's process lock | **5 s** (`AUDIT_LOCK_TIMEOUT_S`), then `audit_failed` | During shutdown, all remaining audits share **one** deadline, 5 s from the start of shutdown |
| Mandatory audit: writing (lock held) | **not cut** | A few SQLite statements and commits, each SQLite lock wait capped by the Store's `busy_timeout` 5 s, plus the forensic-ledger `fsync`. **Kernel I/O has no bound.** |
| Same client's next command | **not bounded by 5 s** | IPC handles one client's commands in order, so its next command waits for the whole lifecycle above |

The 5-second budget is therefore a bound on **SQLite work for one query**. It is not an end-to-end request deadline.

### 12.4 Terminal states

Each accepted request ends in exactly one correlated reply, unless its handler was cancelled:
- a result, released only after the audit was written;
- `command_error` with the existing errors: validation text, `query_failed`, `audit_failed`;
- or one of the new codes below.

| Code | Meaning |
|---|---|
| `query_timeout` | The budget was exceeded and the statement was interrupted, or the between-statement check fired. Not an empty page. *Previously: a fixed Vietnamese sentence.* |
| `query_busy` | Refused because no slot was free; it never ran. |
| `query_cancelled` | The agent is stopping: queued work never ran, and running SQL was interrupted. |

- **`audit_failed`.** The audit's SQLite error, or its Store-lock deadline passing, means no data is returned. A failure raised *after* a durable write does not prove that no row exists. A programming error in the audit path still propagates.
- **UI.** The Explorer, timeline, investigation summary and Inspector show the three new codes, plus the UI's own `connection_lost`, as translated text that keeps the code. A timed-out or interrupted search is never shown as complete (§11.2).
- **Lost connection.** When the connection to the agent drops, every request that was sent and is still pending ends as `connection_lost` instead of staying on "Searching…". Late replies after a reconnect are rejected by `request_id`.
- **Other codes** display as before.
- **Failure audits (S5-N1, unchanged from the base).** Failed, timed-out, interrupted and refused queries do **not** produce a durable `audit_log` row. Their per-query `QueryAudit` entry is in memory only and is discarded. Only successful reads are durably audited, as before Sprint 5. Busy refusals read nothing.

### 12.5 What is, and is not, cancelled

| Situation | What happens |
|---|---|
| A newer UI request supersedes an older one | **No backend cancellation** (no new IPC). The older query runs to completion or to its budget, its audit is still written, and its reply is discarded by `request_id`. |
| Investigation closed | Same: replies are discarded by `request_id`, and no request is sent. |
| Client disconnects | Running or queued work still completes, **including its audit**. The reply is dropped (`send_to` returns false). |
| Handler cancelled while its job is still queued | The job does not run and its slot is freed. |
| Handler cancelled while its job is running | SQL runs to completion or to its budget, then **the audit is still written**. Nothing is replied. |

### 12.6 Shutdown (S5-R2, S5-R2-QA2, S5-R3)

**The SQL → audit handoff fence.**
- The SQL thread may queue a mandatory audit only while the handoff is **open**. It checks the fence and queues the audit **inside one hold of the service lock**.
- Shutdown closes the fence under the same lock **and publishes the audit thread's stop marker in the same step**.
- So every audit owed before the fence is ahead of the marker and is processed, and nothing can be queued behind it.
- The audit thread therefore stops without waiting for any SQL statement, including a stuck one.
- A read that completes **after** the fence (successfully or not) settles as `query_cancelled`: no audit, no data, no Store access, and its slot freed once. A read that never completes keeps its slot and is reported in `in_flight`.

`main_async`'s `finally` block calls `settle_query_service(query_service)` and then:

1. **`aclose()`.**
   - **Signal.** `signal_stop()` runs directly on the loop thread, with no executor hop. It:
     - refuses new work (`query_cancelled`);
     - sets one shared Store-lock deadline, 5 s from now, for owed audits;
     - **closes the handoff fence and publishes the audit stop marker**;
     - interrupts running SQL;
     - **cancels queued SQL itself**, without waiting for a possibly stuck SQL thread;
     - publishes the SQL stop marker.
   - **Audit thread.** It processes the audits owed before the fence. Those waiting for the Store lock fail at the shared deadline (`audit_failed`, nothing written). Those that get the lock write normally. Then it exits.
   - **SQL thread.** It finishes or is interrupted, closes **its own** read-only connection, and exits.
   - **Waiting.** `aclose()` polls (no executor) for up to its grace period: SQL budget + audit-lock deadline + 1 s, which is 11 s by default.
   - **Result.** It returns a `ShutdownReport` with `clean`, `sql_thread_alive`, `audit_thread_alive`, `audit_phase`, `in_flight`, `startup_error`, `handoff_closed` and `store_safe_to_close`. `store_safe_to_close` means the audit thread has stopped **and** the fence is closed, or no SQL thread exists.
2. **Live audit thread.** Only then does it wait, with `wait_until_store_safe()`:
   - **Open-ended only while `audit_phase == "writing"`.** This is the **approved** exception: an audit that has acquired the Store lock and entered the protected write. Its SQLite waits are capped by `busy_timeout` (5 s per statement); a kernel `fsync` stall is not.
   - **Bounded for any other phase** (lock deadline + 1 s). An idle or lock-waiting auditor is never described as writing.
3. `ipc.close()`; then `store.close()` **only if** `store_safe_to_close`. Otherwise the agent logs a critical error and leaves the Store open. That is unreachable under this contract unless an auditor overruns its bound without writing.

**Controlling outcomes:**

| Outcome | Report | Store |
|---|---|---|
| **A: clean** | `clean`; both threads stopped; connection closed by its own thread; every owed audit settled | closed |
| **B: surviving read** | **not `clean`**; `sql_thread_alive`; auditor stopped; fence closed; `store_safe_to_close`; the read's slot still counted in `in_flight` | closed |
| **Active protected write (approved)** | `audit_phase="writing"`; not `store_safe_to_close`; the agent waits for it, then continues with outcome A or B | closed only after the write |
| **Partial startup** | `startup_error` set; rollback (§S5-R3) | closed |

**Outcome B in detail:** "Store safe" is **not** "service stopped". The surviving read thread can never use the Store:
- it has its own read-only connection;
- the audit callable that touches the Store runs only on the stopped audit thread;
- the closed fence stops it from queuing audit work.

When the read eventually ends, its request settles as `query_cancelled`, its connection is closed on its own thread, and the thread exits.

**Partial startup (S5-R3).** Both threads start under the service lock. If either fails to start:
- the fence is closed, which also sends the audit stop marker, so a started audit thread exits;
- queued jobs are settled once;
- the service stays stopped;
- the **original** exception propagates.

**Limits.**
- No universal hard real-time shutdown bound is claimed.
- The approved active-write exception can wait indefinitely on kernel I/O.
- A stuck read thread is non-daemon, so the **process** cannot exit until that read returns. SQLite statements are interrupted, but a single long C-level step or a Python user function is not.
- Real signal or service-manager termination is not qualified.

**Error path.** If the process exits without `aclose()`, the SQL thread closes the fence in its cleanup, and the idle threads see that the main thread has finished and exit.
