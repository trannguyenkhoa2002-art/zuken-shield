"""3.0.0a12: operator authorization, server-derived identity, helper guards, read-only UI database."""
import ast
import asyncio
import os
import re
import sqlite3
import stat
import struct
from pathlib import Path

import pytest

from shield.agent import authority
from shield.agent.authority import (
    CONFIGURE_COMMANDS, DISABLE_COMMANDS, OPEN_COMMANDS, RESPOND_COMMANDS, Decision, PolkitAuthorizer, guarded_command, process_start_time)
from shield.agent.store import DatabaseUnavailableError, Store
from shield.common.peer import require_trusted_server
from shield.privileged import guards

ROOT = Path(__file__).resolve().parent.parent
AGENT = (ROOT / "shield/agent/__main__.py").read_text(encoding="utf-8")


def peer(**changes):
    return {"client_id": "c", "pid": os.getpid(), "uid": 1000, "gid": 1000,
            "start_time": process_start_time(os.getpid()), **changes}


class FakeIpc:
    def __init__(self):
        self.sent = []

    async def send_to(self, client, kind, data):
        self.sent.append((client, kind, data))
        return True


def run(authorizer, msg, tmp_path):
    store, ipc, handled = Store(tmp_path / "s.db"), FakeIpc(), []

    async def handler(m):
        handled.append(m)
    asyncio.run(guarded_command(msg, handler, store=store, ipc=ipc, authorizer=authorizer))
    audit = store.recent_audit_logs(limit=5)
    store.close()
    return handled, ipc.sent, audit


def authorizer(code, calls=None):
    async def runner(argv):
        if calls is not None:
            calls.append(argv)
        if isinstance(code, BaseException):
            raise code
        return code
    return PolkitAuthorizer(runner, pkcheck="/usr/bin/pkcheck")


@pytest.mark.parametrize("cmd", sorted(RESPOND_COMMANDS | CONFIGURE_COMMANDS | DISABLE_COMMANDS))
def test_every_guarded_command_is_refused_without_polkit_and_is_a_real_command(cmd, tmp_path):
    handled, sent, audit = run(authorizer(1), {"cmd": cmd, "request_id": "r", "_peer": peer()}, tmp_path)
    assert handled == []
    assert sent[0][1] == "command_error" and sent[0][2]["code"] == "not_authorized"
    assert "ipc_command_refused" in str(audit)
    assert f'"{cmd}"' in AGENT


def test_authorized_command_runs_and_is_audited_with_the_kernel_identity(tmp_path):
    calls: list = []
    msg = {"cmd": "block_ip", "ip": "192.0.2.9", "principal": "forged", "request_id": "r", "_peer": peer()}
    handled, _sent, audit = run(authorizer(0, calls), msg, tmp_path)
    assert handled == [msg]
    assert f"uid=1000:pid={os.getpid()}" in str(audit) and "forged" not in str(audit)
    assert calls[0][calls[0].index("--process") + 1] == f"{os.getpid()},{process_start_time(os.getpid())},1000"


@pytest.mark.parametrize("bad", [
    {"start_time": 1}, {"start_time": None}, {"uid": None}, {"pid": 0}, {"pid": 2 ** 22 + 5}])
def test_a_wrong_or_reused_process_identity_is_refused_before_polkit(bad, tmp_path):
    calls: list = []
    handled, _s, _a = run(authorizer(0, calls), {"cmd": "block_ip", "_peer": peer(**bad)}, tmp_path)
    assert handled == [] and calls == []


@pytest.mark.parametrize("failure", [OSError("x"), TimeoutError(), 127])
def test_errors_fail_closed(failure, tmp_path):
    assert run(authorizer(failure), {"cmd": "pause_monitoring", "_peer": peer()}, tmp_path)[0] == []


def test_missing_pkcheck_fails_closed(monkeypatch):
    monkeypatch.setattr(authority.shutil, "which", lambda *a, **k: None)
    assert asyncio.run(PolkitAuthorizer().authorize("block_ip", peer())) == Decision(False, "polkit is not available")


def test_queries_need_no_authentication(tmp_path):
    calls: list = []
    msg = {"cmd": "expert_search_events", "_peer": peer()}
    assert run(authorizer(1, calls), msg, tmp_path)[0] == [msg] and calls == []


def test_no_client_supplied_identity_remains_and_the_socket_uses_the_guard():
    assert 'msg.get("principal")' not in AGENT
    assert re.search(r"on_command=lambda msg: guarded_command\(", AGENT)
    assert "authorizer = default_authorizer()" in AGENT


def test_policy_file_declares_both_actions_and_always_requires_an_administrator():
    policy = (ROOT / "packaging/assets/com.zuken.shield.policy").read_text(encoding="utf-8")
    for action in (authority.ACTION_RESPOND, authority.ACTION_CONFIGURE, authority.ACTION_DISABLE):
        assert f'<action id="{action}">' in policy
    assert set(re.findall(r"<allow_\w+>([^<]+)<", policy)) == {"auth_admin", "auth_admin_keep"}


def test_every_command_of_the_agent_is_in_exactly_one_set():
    tree = ast.parse(AGENT)
    handler = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "handle_command")
    handled = set()
    for node in ast.walk(handler):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "cmd":
            handled |= {c.value for c in ast.walk(node.comparators[0])
                        if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    sets = (RESPOND_COMMANDS, CONFIGURE_COMMANDS, DISABLE_COMMANDS, OPEN_COMMANDS)
    assert len(handled) > 70
    assert handled == set().union(*sets)
    assert sum(map(len, sets)) == len(handled)


def test_an_unknown_command_is_refused(tmp_path):
    calls: list = []
    assert run(authorizer(0, calls), {"cmd": "new_command", "_peer": peer()}, tmp_path)[0] == [] and calls == []


def test_the_dialog_names_the_command_and_the_target_in_plain_characters(tmp_path):
    calls: list = []
    run(authorizer(0, calls), {"cmd": "block_ip", "ip": "192.0.2.9\nOK <b>", "_peer": peer()}, tmp_path)
    shown = {calls[0][i + 1]: calls[0][i + 2] for i, a in enumerate(calls[0]) if a == "--detail"}
    assert shown["command"] == "block_ip" and shown["target"] == "192.0.2.9_OK__b_"
    policy = (ROOT / "packaging/assets/com.zuken.shield.policy").read_text(encoding="utf-8")
    assert policy.count("$(command)") == policy.count("<message") == policy.count("$(program)")


def test_silencing_protection_always_asks_again():
    policy = (ROOT / "packaging/assets/com.zuken.shield.policy").read_text(encoding="utf-8")
    assert "auth_admin_keep" not in policy[policy.index('id="com.zuken.shield.disable"'):]


def test_one_dialog_at_a_time_and_a_short_queue():
    async def scenario():
        running = peak = 0
        release = asyncio.Event()

        async def runner(_argv):
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            await release.wait()
            running -= 1
            return 0
        gate = PolkitAuthorizer(runner, pkcheck="/usr/bin/pkcheck")
        tasks = [asyncio.create_task(gate.authorize("block_ip", peer())) for _ in range(50)]
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        release.set()
        results = await asyncio.gather(*tasks)
        assert (await gate.authorize("block_ip", peer())).allowed, "the queue empties again"
        return peak, sum(r.allowed for r in results)
    assert asyncio.run(scenario()) == (1, authority.MAX_WAITING_PER_UID)


@pytest.mark.parametrize("uid,ok", [(0, True), (os.geteuid(), True), (os.geteuid() + 1, False)])
def test_only_root_or_the_same_user_can_be_the_server(uid, ok):
    class Sock:
        def getsockopt(self, *_):
            return struct.pack("3i", 1, uid, 1)

    class Writer:
        def get_extra_info(self, _name):
            return Sock()
    if ok:
        require_trusted_server(Writer())
    else:
        with pytest.raises(PermissionError):
            require_trusted_server(Writer())


def test_only_root_can_replace_a_socket():
    unit = lambda name: (ROOT / "systemd" / name).read_text(encoding="utf-8")  # noqa: E731
    assert "RuntimeDirectoryMode=0700" in unit("shield-privileged.service")
    for name in ("shield-agent.service", "shield-packet-collector.service",
                 "shield-packet-collector.service.d/10-shield-monitor.conf"):
        assert "RuntimeDirectoryMode=0750" in unit(name), name
    assert "10-shield-monitor.conf" in (ROOT / "packaging/build-deb.sh").read_text(encoding="utf-8")


# --- helper guards ------------------------------------------------------------------

LINKS = [{"address": "02:00:00:00:00:01", "addr_info": [{"local": "192.168.1.5", "broadcast": "192.168.1.255"}]}]


def network(monkeypatch, fail=False):
    async def fake(*args):
        if fail:
            raise ValueError("no state")
        return [{"gateway": "192.168.1.1"}] if "route" in args else LINKS
    monkeypatch.setattr(guards, "_ip_json", fake)


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255",
                                "192.168.1.5", "192.168.1.255", "192.168.1.1"])
@pytest.mark.parametrize("action", ["block_ip", "rate_limit_ip"])
def test_helper_refuses_addresses_that_cut_this_machine_off(action, ip, monkeypatch):
    network(monkeypatch)
    assert asyncio.run(guards.refuse_network_target(action, {"ip": ip}))


def test_helper_still_blocks_a_host_and_always_unblocks(monkeypatch):
    network(monkeypatch)
    assert asyncio.run(guards.refuse_network_target("block_ip", {"ip": "192.168.1.77"})) is None
    assert asyncio.run(guards.refuse_network_target("unblock_ip", {"ip": "192.168.1.1"})) is None
    assert asyncio.run(guards.refuse_network_target("block_mac", {"mac": "02:00:00:00:00:99"})) is None
    assert asyncio.run(guards.refuse_network_target("block_mac", {"mac": "02:00:00:00:00:01"}))
    assert asyncio.run(guards.refuse_network_target("block_mac", {"mac": "ff:ff:ff:ff:ff:ff"}))


def test_unreadable_network_state_is_not_permission(monkeypatch):
    network(monkeypatch, fail=True)
    with pytest.raises(ValueError):
        asyncio.run(guards.refuse_network_target("block_ip", {"ip": "192.168.1.77"}))


@pytest.mark.parametrize("unit,refused", [
    ("/system.slice/shield-agent.service", True), ("/system.slice/systemd-journald.service", True),
    ("/init.scope", True), ("/user.slice/user-1000.slice/session-2.scope", False),
    ("/system.slice/evil.service", False)])
def test_protected_units_cannot_be_stopped(tmp_path, unit, refused):
    proc = tmp_path / "4242"
    proc.mkdir()
    (proc / "stat").write_text("4242 (a) b) S 1 " + "0 " * 30)
    (proc / "cgroup").write_text(f"0::{unit}\n")
    assert bool(guards.refuse_process_target(4242, tmp_path)) is refused


# --- S-19: the UI connection --------------------------------------------------------

def test_the_agent_makes_state_group_readable_and_never_group_writable(tmp_path):
    state = tmp_path / "state"
    (state / "backups").mkdir(parents=True)
    store = Store(state / "shield.db", allow_migration=True)
    modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in (state, *state.iterdir())}
    store.close()
    assert modes["state"] == 0o750 and modes["backups"] == 0o700
    assert modes["shield.db"] == modes["shield.db-wal"] == modes["shield.db-shm"] == 0o640


def test_a_read_only_store_reads_live_data_and_cannot_write(tmp_path):
    path = tmp_path / "shield.db"
    agent = Store(path, allow_migration=True)
    for name in ("", "-wal", "-shm"):
        os.chmod(f"{path}{name}", 0o440)
    os.chmod(tmp_path, 0o550)
    try:
        ui = Store(path, read_only=True)
        agent.set_baseline("k", "v")
        assert ui.get_baseline("k") == "v"
        with pytest.raises(sqlite3.OperationalError):
            ui.set_baseline("k", "changed")
        ui.close()
        assert agent.get_baseline("k") == "v"
    finally:
        os.chmod(tmp_path, 0o750)
        agent.close()


def test_a_read_only_store_creates_nothing(tmp_path):
    with pytest.raises(DatabaseUnavailableError):
        Store(tmp_path / "none" / "shield.db", read_only=True)
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(ValueError):
        Store(tmp_path / "x.db", read_only=True, allow_migration=True)
