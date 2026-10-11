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

- **Dynamic Event Catalog:** filter choices for `kind`/`source` from a bounded, audited query. It needs its own contract because it adds a query shape.
- Moving expert queries off the agent's event loop, or onto a separate read connection with an interrupting progress handler. Today the time budget is checked only before and after the query.
- Indexing for JSON filters.
