"""Sprint 2 — Dynamic Event Catalog, Qt-free (docs/LOG_ARCHITECTURE_V2.md §9).

Every store is a disposable `tmp_path` database; nothing touches a default path.
"""

from __future__ import annotations

import ast
import copy
import time
from pathlib import Path

import pytest

from shield.agent.store import Store
from shield.common.models import Event, new_event_id
from shield.evidence.queries import EvidenceQueries
from shield.ui.event_catalog import (
    CAT_AUTH,
    CAT_DEVICES,
    CAT_FILES,
    CAT_NETWORK,
    CAT_OTHER,
    CAT_PROCESSES,
    CAT_SHIELD,
    CAT_SYSTEM,
    CATEGORIES,
    KIND_CATEGORY,
    MAX_DISPLAY_CHARS,
    CatalogEntry,
    EventCatalog,
    category_key,
    category_of,
    display_value,
    kind_name_key,
)
from shield.ui.evidence_view import evidence_detail_rows

ROOT = Path(__file__).resolve().parent.parent


# --- classification ---


@pytest.mark.parametrize("kind, category", [
    ("ssh_login", CAT_AUTH), ("ssh_failed_password", CAT_AUTH), ("sudo_failed", CAT_AUTH),
    ("ssh_auth_failure", CAT_AUTH), ("sudo_failure", CAT_AUTH),
    ("usb_added", CAT_DEVICES), ("usb_removed", CAT_DEVICES), ("usb_new", CAT_DEVICES),
    ("process_exec", CAT_PROCESSES), ("process_started", CAT_PROCESSES),
    ("tcp_syn", CAT_NETWORK), ("tcp_ack_window", CAT_NETWORK), ("dns_query_out", CAT_NETWORK),
    ("host_seen", CAT_NETWORK), ("listener_opened", CAT_NETWORK),
    ("service_changed", CAT_SYSTEM), ("syslog_message", CAT_SYSTEM),
    ("file_modified", CAT_FILES), ("security_file_changed", CAT_FILES),
    ("response_verification_failed", CAT_SHIELD), ("probe_spool_overflow", CAT_SHIELD),
])
def test_existing_kinds_map_to_their_category(kind, category):
    assert category_of(kind) == category
    assert kind_name_key(kind) == f"catalog.kind.{kind}"


@pytest.mark.parametrize("kind", ["brand_new_kind", "", "SSH_LOGIN", "ssh_login ", None, 42, ["x"]])
def test_unknown_kinds_fall_back_to_other_without_error(kind):
    assert category_of(kind) == CAT_OTHER
    assert kind_name_key(kind) is None


def test_every_category_is_valid_and_ordered():
    assert set(KIND_CATEGORY.values()) <= set(CATEGORIES)
    assert CATEGORIES[-1] == CAT_OTHER
    assert category_key("nonsense") == "catalog.cat.other"


def test_collector_kinds_in_the_source_tree_are_all_classified():
    """Drift guard, limited: the imported closed protocol lists are checked as
    they are; the other collectors' kinds are a curated, hand-written list
    here, so a renamed emitter literal elsewhere is NOT caught (S2-N1)."""
    from shield.agent.collectors.log_ingest import ALLOWED_KINDS
    from shield.agent.collectors.packet_protocol import OBSERVATIONS

    collector_kinds = set(ALLOWED_KINDS) | {kind for _src, kind in OBSERVATIONS.values()}
    collector_kinds |= {"process_exec", "process_exit", "file_open", "file_write",
                        "socket_connect", "listener_opened"}          # kernel telemetry
    collector_kinds |= {"ssh_login", "ssh_failed_password", "sudo_failed", "usb_new",
                        "promisc_mode", "usb_added", "usb_removed", "process_started",
                        "process_exited", "listener_closed", "listener_observed",
                        "service_changed", "file_created", "file_deleted", "file_modified",
                        "security_file_changed", "host_seen", "dns_resolvers",
                        "syslog_message", "tcp_ack_seen", "tcp_ack_window",
                        "response_verification_failed"}
    missing = sorted(k for k in collector_kinds if k not in KIND_CATEGORY)
    assert missing == []


def test_the_catalog_carries_no_risk_score_or_trust():
    source = (ROOT / "shield" / "ui" / "event_catalog.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    names |= {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}
    for forbidden in ("risk", "score", "severity", "trust", "suspicious"):
        assert not any(forbidden in name.lower() for name in names), forbidden
    assert CatalogEntry("ssh_login", "journal").request_filters() == {
        "kind": "ssh_login", "source": "journal"}


# --- dynamic catalog ---


def test_known_kinds_are_listed_before_being_observed():
    catalog = EventCatalog()
    kinds = catalog.kinds(CAT_AUTH)
    assert "ssh_login" in kinds and "sudo_failed" in kinds
    assert all(entry.source == "" for entry in catalog.entries(CAT_AUTH))


def test_a_newly_observed_unknown_kind_appears_under_other():
    catalog = EventCatalog()
    assert catalog.observe({"source": "probe.file", "kind": "brand_new_kind", "event_id": "e"})
    assert "brand_new_kind" in catalog.kinds(CAT_OTHER)
    assert CatalogEntry("brand_new_kind") in catalog.entries(CAT_OTHER)
    assert CatalogEntry("brand_new_kind", "probe.file") in catalog.entries(CAT_OTHER)
    assert not catalog.observe({"source": "probe.file", "kind": "brand_new_kind"})   # dup


def test_sources_are_not_conflated():
    catalog = EventCatalog()
    catalog.observe({"source": "auditd", "kind": "process_exec"})
    catalog.observe({"source": "kernel", "kind": "process_exec"})
    entries = [e for e in catalog.entries(CAT_PROCESSES) if e.kind == "process_exec"]
    assert entries == [CatalogEntry("process_exec"), CatalogEntry("process_exec", "auditd"),
                       CatalogEntry("process_exec", "kernel")]


def test_observation_never_modifies_the_event():
    event = {"source": "journal", "kind": "ssh_login", "event_id": "ev-1",
             "trust": "unauthenticated", "data": {"user": "a"}}
    before = copy.deepcopy(event)
    EventCatalog().observe(event)
    assert event == before


def test_the_catalog_is_bounded_and_says_so():
    catalog = EventCatalog(max_observed=3)
    for i in range(5):
        catalog.observe({"source": "s", "kind": f"k{i}"})
    assert len(catalog.observed_pairs()) == 3 and catalog.omitted == 2
    catalog.observe({"source": "s", "kind": "x" * 129})
    catalog.observe({"source": "", "kind": "k"})
    catalog.observe({"source": "s", "kind": 7})
    catalog.observe("not an event")
    assert catalog.unusable == 3 and len(catalog.observed_pairs()) == 3


def test_omitted_counts_observations_not_distinct_pairs_and_stays_bounded():
    catalog = EventCatalog(max_observed=2)
    assert catalog.observe({"source": "s", "kind": "a"})
    assert catalog.observe({"source": "s", "kind": "b"})
    assert not catalog.observe({"source": "s", "kind": "c"}) and catalog.omitted == 1
    assert not catalog.observe({"source": "s", "kind": "c"}) and catalog.omitted == 2
    assert not catalog.observe({"source": "s", "kind": "a"}) and catalog.omitted == 2  # retained
    assert catalog.observed_pairs() == [("s", "a"), ("s", "b")]
    # No memory of omitted identities: only the retained pairs and two counters.
    assert set(vars(catalog)) == {"max_observed", "_observed", "omitted", "unusable"}


def test_identifiers_are_kept_exactly_including_edge_whitespace():
    catalog = EventCatalog()
    for kind, source in ((" spaced_kind ", "s"), ("spaced_kind", "s"), ("   ", "s"),
                         ("k", " source "), ("k", "   ")):
        assert catalog.observe({"source": source, "kind": kind})
    assert len(catalog.observed_pairs()) == 5
    entries = catalog.entries(CAT_OTHER)
    assert CatalogEntry(" spaced_kind ", "s") in entries and CatalogEntry("spaced_kind", "s") in entries
    assert CatalogEntry("   ", "s").request_filters() == {"kind": "   ", "source": "s"}
    assert CatalogEntry("k", "   ") in entries and CatalogEntry("k") in entries


def test_display_quotes_edge_whitespace_so_values_stay_distinguishable():
    assert display_value(" a ") == '" a "' and display_value("a") == "a"
    assert display_value("   ") == '"   "'
    assert display_value("a b") == "a b"
    assert display_value(" x\n") == '" x?"'


def test_display_values_are_single_line_and_bounded():
    assert display_value("a\nb\tc\x00d") == "a?b?c?d"
    long = display_value("k" * 500)
    assert len(long) == MAX_DISPLAY_CHARS and long.endswith("…")
    assert display_value("<b>x</b>") == "<b>x</b>"          # literal; label is plain text


# --- inspector ---


def _rows(event):
    return evidence_detail_rows(event, lambda key: f"T[{key}]", str)


def test_the_inspector_adds_name_and_category_and_keeps_the_raw_kind():
    event = {"event_id": "ev-1", "ts": 1.0, "kind": "ssh_login", "source": "journal",
             "trust": "unauthenticated", "data": {}, "raw_retained": False}
    rows = _rows(event)
    labels = [label for label, _value, _group in rows]
    assert labels[:5] == ["evidence.field.event_id", "evidence.field.ts", "evidence.field.kind",
                          "evidence.field.kind_name", "evidence.field.category"]
    values = {label: value for label, value, _group in rows}
    assert values["evidence.field.kind"] == "ssh_login"
    assert values["evidence.field.kind_name"] == "T[catalog.kind.ssh_login]"
    assert values["evidence.field.category"] == "T[catalog.cat.authentication]"
    assert values["evidence.field.source"] == "journal"
    assert values["evidence.field.trust"] == "unauthenticated"       # never elevated


def test_the_inspector_names_unknown_kinds_unclassified():
    values = {label: value for label, value, _g in _rows(
        {"event_id": "e", "kind": "weird", "data": {}, "raw_retained": False})}
    assert values["evidence.field.kind"] == "weird"
    assert values["evidence.field.kind_name"] == "T[catalog.kind_unnamed]"
    assert values["evidence.field.category"] == "T[catalog.cat.other]"


def test_catalog_strings_exist_in_both_languages():
    from shield.ui.i18n import STRINGS

    keys = [f"catalog.kind.{kind}" for kind in KIND_CATEGORY]
    keys += [category_key(category) for category in CATEGORIES]
    keys += ["catalog.show_events", "catalog.any_source", "catalog.kind_unnamed",
             "catalog.scope", "catalog.omitted", "catalog.filters_kept", "catalog.exact_active",
             "catalog.exact_value", "catalog.release_exact",
             "evidence.field.kind_name",
             "evidence.field.category"]
    for key in keys:
        vietnamese, english = STRINGS[key]
        assert vietnamese and english and vietnamese != english, key


# --- the catalog filter is the existing exact backend filter ---


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "catalog.db", allow_migration=True)


def _insert(store, ts, source, kind):
    event = Event(ts, source, kind, {"pid": 1}, event_id=new_event_id())
    store.insert_event(event)
    return event


def test_exact_kind_and_source_filters_select_only_that_type(store):
    base = time.time() - 600
    auditd = _insert(store, base + 1, "auditd", "process_exec")
    kernel = _insert(store, base + 2, "kernel", "process_exec")
    _insert(store, base + 3, "journal", "ssh_login")
    unknown = _insert(store, base + 4, "probe.file", "brand_new_kind")
    queries = EvidenceQueries(store.conn, caller="test")
    window = {"start_time": base, "end_time": base + 60}

    def ids(**filters):
        return [e["event_id"] for e in queries.search_events(**window, **filters)["events"]]

    entry = CatalogEntry("process_exec")
    assert ids(**entry.request_filters()) == [kernel.event_id, auditd.event_id]
    assert ids(**CatalogEntry("process_exec", "auditd").request_filters()) == [auditd.event_id]
    assert ids(**CatalogEntry("brand_new_kind").request_filters()) == [unknown.event_id]


def test_backend_matches_edge_whitespace_identifiers_exactly(store):
    """The exact values the catalog now sends are honoured by the existing
    query: no trimming, and whitespace-only is a constraint, not "no filter"."""
    base = time.time() - 600
    spaced = _insert(store, base + 1, "s", " spaced_kind ")
    plain = _insert(store, base + 2, "s", "spaced_kind")
    blank = _insert(store, base + 3, "s", "   ")
    edge_source = _insert(store, base + 4, " source ", "k")
    plain_source = _insert(store, base + 5, "source", "k")
    queries = EvidenceQueries(store.conn, caller="test")

    def ids(**filters):
        return [e["event_id"] for e in queries.search_events(
            start_time=base, end_time=base + 60, **filters)["events"]]

    assert ids(kind=" spaced_kind ") == [spaced.event_id]
    assert ids(kind="spaced_kind") == [plain.event_id]
    assert ids(kind="   ") == [blank.event_id]
    assert ids(kind="k", source=" source ") == [edge_source.event_id]
    assert ids(kind="k", source="source") == [plain_source.event_id]
    assert len(ids()) == 5                       # what an accidentally empty kind would return


def test_catalog_searches_do_not_modify_stored_events(store):
    base = time.time() - 600
    for i in range(5):
        _insert(store, base + i, "journal", "ssh_login")
    snapshot = store.conn.execute(
        "SELECT id, event_id, source, kind, data, origin, trust FROM events ORDER BY id").fetchall()
    queries = EvidenceQueries(store.conn, caller="test")
    queries.search_events(start_time=base, end_time=base + 60,
                          **CatalogEntry("ssh_login", "journal").request_filters())
    assert store.conn.execute(
        "SELECT id, event_id, source, kind, data, origin, trust FROM events ORDER BY id"
    ).fetchall() == snapshot
