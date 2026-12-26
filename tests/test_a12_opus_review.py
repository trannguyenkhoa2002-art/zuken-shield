"""Findings of the independent Opus review of 3.0.0a12 (2026-12-26)."""
import ast
import asyncio
import json
import os
import socket
import stat
from pathlib import Path

import pytest

from shield.agent import authority, ipc as ipc_module, router_backends
from shield.agent.authority import (CONFIGURE_COMMANDS, DIALOG_FIELDS, DISABLE_COMMANDS, RESPOND_COMMANDS,
                                    guarded_command, request_details)
from shield.agent.ipc import IpcServer
from shield.agent.store import Store

ROOT = Path(__file__).resolve().parent.parent
GUARDED = RESPOND_COMMANDS | CONFIGURE_COMMANDS | DISABLE_COMMANDS


# --- F1: a client that never reads must not stop detection -------------------

def _client(path):
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(path))
    return s


def test_a_client_that_never_reads_neither_blocks_nor_grows_without_limit(tmp_path):
    async def scenario():
        server = IpcServer(tmp_path / "s.sock")
        await server.start()
        silent, good = _client(server.sock_path), _client(server.sock_path)
        good.setblocking(False)
        await asyncio.sleep(0.05)
        received = bytearray()
        loop = asyncio.get_running_loop()

        async def read():
            while chunk := await loop.sock_recv(good, 1 << 20):
                received.extend(chunk)
        reader = asyncio.create_task(read())
        blob = "x" * 100_000
        for i in range(100):                    # 10 MB, far more than the limit
            await asyncio.wait_for(server.broadcast("alert", {"i": i, "blob": blob}), 5)
            await asyncio.sleep(0.001)
        await asyncio.sleep(0.2)
        clients = len(server._writers)
        reader.cancel()
        silent.close()
        good.close()
        await asyncio.sleep(0.05)
        await server.close()
        return clients, received.count(b"\n")
    assert asyncio.run(scenario()) == (1, 100), "the reading client got everything, the silent one was dropped"


def test_a_silent_notification_client_does_not_hold_up_the_notifier(tmp_path):
    async def scenario():
        server = IpcServer(tmp_path / "s.sock")
        await server.start()
        s = _client(server.sock_path)
        s.sendall(json.dumps({"cmd": ipc_module.SUBSCRIBE_NOTIFICATIONS, "request_id": "1"}).encode() + b"\n")
        await asyncio.sleep(0.05)
        results = [await asyncio.wait_for(server.send_desktop_notification({"body": "x" * 100_000}), 5)
                   for _ in range(100)]
        s.close()
        await asyncio.sleep(0.05)
        await server.close()
        return results[0], results[-1]
    assert asyncio.run(scenario()) == (1, 0)


def test_one_large_answer_reaches_a_slow_reader(tmp_path):
    async def scenario():
        server = IpcServer(tmp_path / "s.sock")
        await server.start()
        s = _client(server.sock_path)
        s.setblocking(False)
        await asyncio.sleep(0.05)
        client = next(iter(server._clients))
        assert await server.send_to(client, "history", {"b": "y" * 8_000_000})
        await asyncio.sleep(0.1)
        got = 0
        loop = asyncio.get_running_loop()
        while got < 8_000_000:
            got += len(await asyncio.wait_for(loop.sock_recv(s, 1 << 20), 5))
        s.close()
        await asyncio.sleep(0.05)
        await server.close()
    asyncio.run(scenario())


def test_connections_of_one_user_are_limited(tmp_path):
    async def scenario():
        server = IpcServer(tmp_path / "s.sock")
        await server.start()
        clients = [_client(server.sock_path) for _ in range(ipc_module.MAX_CLIENTS_PER_UID + 5)]
        await asyncio.sleep(0.2)
        open_now = len(server._clients)
        for c in clients:
            c.close()
        await asyncio.sleep(0.1)
        again = _client(server.sock_path)
        await asyncio.sleep(0.05)
        after = len(server._clients)
        again.close()
        await asyncio.sleep(0.05)
        await server.close()
        return open_now, after
    assert asyncio.run(scenario()) == (ipc_module.MAX_CLIENTS_PER_UID, 1)


# --- F2: the dialog shows what the command will do ---------------------------

def _dispatched_fields() -> dict[str, set[str]]:
    """Fields read from `msg` in the branch of each command of `handle_command`."""
    tree = ast.parse((ROOT / "shield/agent/__main__.py").read_text(encoding="utf-8"))
    functions = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.AsyncFunctionDef, ast.FunctionDef))}

    def reads(nodes):
        calls = {n.args[0].value for body in nodes for n in ast.walk(body)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get"
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "msg"
                 and n.args and isinstance(n.args[0], ast.Constant)}
        return calls | {n.slice.value for body in nodes for n in ast.walk(body)
                        if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id == "msg"
                        and isinstance(n.slice, ast.Constant)}
    found: dict[str, set[str]] = {}
    for node in ast.walk(functions["handle_command"]):
        if not isinstance(node, ast.If):
            continue
        names = {c.value for c in ast.walk(node.test) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
        if any(isinstance(n, ast.Name) and n.id == "cmd" for n in ast.walk(node.test)):
            for name in names & GUARDED:
                found.setdefault(name, set()).update(reads(node.body))
    found["gray_zone_decide"] = reads(functions["gray_zone_decide_command"].body)
    return found


def test_the_dialog_table_matches_the_dispatcher():
    assert set(DIALOG_FIELDS) == GUARDED
    # Free text and values that do not change the target of the command.
    not_shown = {"request_id", "reason", "note", "token", "confirm", "certificate_pem"}
    dispatched = _dispatched_fields()
    assert set(dispatched) == GUARDED
    for cmd, fields in dispatched.items():
        assert fields - not_shown <= set(DIALOG_FIELDS[cmd]), cmd
        assert set(DIALOG_FIELDS[cmd]) <= fields, f"{cmd}: the dialog shows a field the command ignores"


@pytest.mark.parametrize("msg,must,must_not", [
    ({"cmd": "response_execute", "action": "quarantine_file", "params": {"path": "/etc/ssh/sshd_config"},
      "ip": "203.0.113.9"}, ["quarantine_file", "/etc/ssh/sshd_config"], ["203.0.113.9"]),
    ({"cmd": "suppression_add", "rule_pattern": "*", "hours": 720, "rule_id": "DEVICE_NEW"},
     ["rule_pattern=*", "hours=720", "subject_pattern=unspecified"], ["DEVICE_NEW"]),
    ({"cmd": "block_mac", "mac": "02:aa:bb:cc:dd:ee", "ip": "203.0.113.9"}, ["02:aa:bb:cc:dd:ee"], ["203"]),
    ({"cmd": "set_router_backend", "backend_type": "custom_script", "path": "/home/u/x.sh"},
     ["custom_script", "/home/u/x.sh"], []),
    ({"cmd": "block_ip"}, ["unspecified"], []),
])
def test_an_extra_field_cannot_present_a_false_target(msg, must, must_not):
    target = request_details(msg["cmd"], msg, os.getpid())["target"]
    assert all(m in target for m in must) and not any(m in target for m in must_not), target


@pytest.mark.parametrize("msg", [
    {"cmd": "response_execute", "action": "quarantine_file",
     "params": {"path:/home/u/malware.bin": "", "a": 1, "path": "/etc/hosts"}},
    {"cmd": "response_execute", "action": "quarantine_file", "params": {"path": "/a" * 200}},
    {"cmd": "response_execute", "action": "quarantine_file", "params": {"path": {"x": 1}}},
    {"cmd": "response_execute", "action": "x", "params": dict.fromkeys("abcdefg", 1)},
    {"cmd": "set_response_kill_switch", "enabled": "false"},
    {"cmd": "suppression_add", "rule_pattern": "X", "hours": float("nan")},
    {"cmd": "pause_monitoring", "scope": "all", "duration_s": "3600"},
    {"cmd": "set_tarpit", "enabled": True, "ports": list(range(10000, 10400))},
])
def test_what_the_dialog_cannot_show_truthfully_is_refused_without_a_dialog(msg, tmp_path):
    store, handled, sent, asked = Store(tmp_path / "s.db"), [], [], []

    class Ipc:
        async def send_to(self, _client, kind, data):
            sent.append((kind, data["code"]))

    async def handler(m):
        handled.append(m)

    async def runner(argv):
        asked.append(argv)
        return 0
    gate = authority.PolkitAuthorizer(runner, pkcheck="/usr/bin/pkcheck")
    asyncio.run(guarded_command({**msg, "_peer": {"client_id": "c", "uid": 1000, "pid": os.getpid()}}, handler,
                                store=store, ipc=Ipc(), authorizer=gate))
    store.close()
    assert (handled, asked, sent) == ([], [], [("command_error", "not_authorized")])


@pytest.mark.parametrize("msg,text", [
    ({"cmd": "pause_monitoring", "scope": "all"}, "scope=all,NO_END_TIME"),
    ({"cmd": "pause_monitoring", "scope": "all", "duration_s": 0}, "scope=all,NO_END_TIME"),
    ({"cmd": "pause_monitoring", "scope": "all", "duration_s": 3600}, "scope=all,duration_s=3600"),
    ({"cmd": "response_execute", "action": "stop_process", "params": {"pid": 5, "start_ticks": "77"}},
     "action=stop_process,params=pid:5+start_ticks:77"),
    ({"cmd": "set_scan_schedule", "enabled": True, "days": [1, 3], "time": "03:30"},
     "enabled=True,days=1+3,time=03:30"),
])
def test_ordinary_requests_of_the_ui_are_shown_in_full(msg, text):
    assert authority.request_problem(msg["cmd"], msg) == "" and authority.request_details(
        msg["cmd"], msg, os.getpid())["target"] == text


def test_a_value_cannot_imitate_another_field():
    target = request_details("trust_device", {"mac": "aa,hours=1 (safe)\n"}, os.getpid())["target"]
    assert target == "aa_hours_1__safe__"


def test_open_commands_that_change_state_are_recorded_with_the_kernel_identity(tmp_path):
    store, handled = Store(tmp_path / "s.db"), []

    async def handler(m):
        handled.append(m)
    peer = {"client_id": "c", "pid": 77, "uid": 1000}
    asyncio.run(guarded_command({"cmd": "untrust_device", "mac": "x", "_peer": peer}, handler, store=store,
                                ipc=None, authorizer=authority.PolkitAuthorizer(pkcheck="/bin/false")))
    row = store.recent_audit_logs(limit=1)[0]
    store.close()
    assert handled and "uid=1000:pid=77" in json.dumps(row)


# --- F3: a program run by root must not be writable by the user ---------------

def test_setting_the_router_program_always_asks():
    assert "set_router_backend" in DISABLE_COMMANDS


def _script(tmp_path, body='#!/bin/sh\necho "[]"\n'):
    folder = tmp_path / "bin"
    folder.mkdir(mode=0o755)
    script = folder / "poll.sh"
    script.write_text(body)
    script.chmod(0o755)
    return script


def _poll(path):
    return asyncio.run(router_backends.poll({"type": "custom_script", "path": str(path)}, None))


def test_a_protected_script_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(router_backends, "trusted_script", lambda p: (p, ""))
    assert _poll(_script(tmp_path))[0]


@pytest.mark.parametrize("weaken", ["file", "folder", "owner", "relative"])
def test_a_script_the_user_can_change_never_runs(tmp_path, monkeypatch, weaken):
    marker = tmp_path / "ran"
    script = _script(tmp_path, f"#!/bin/sh\ntouch {marker}\necho '[]'\n")
    if weaken == "file":
        script.chmod(0o777)
    elif weaken == "folder":
        script.parent.chmod(0o777)
    elif weaken == "owner":
        monkeypatch.setattr(router_backends.os, "geteuid", lambda: 0)
        if os.getuid() == 0:
            pytest.skip("needs an ordinary user")
    ok, message, _ = _poll(script if weaken != "relative" else "poll.sh")
    assert not ok and message and not marker.exists()


def test_ssh_options_cannot_be_injected():
    for key in ("host", "user", "key_path"):
        config = {"type": "ssh_conntrack", "host": "192.0.2.1", "user": "root", key: "-oProxyCommand=touch /tmp/x"}
        assert router_backends.config_problem(config)
        assert not asyncio.run(router_backends.poll(config, "192.0.2.0/24"))[0]


# --- F4: quarantined databases are evidence -----------------------------------

def test_quarantined_databases_lose_group_write_and_links_are_not_followed(tmp_path):
    names = ["shield.db.corrupt.1791242802", "shield.db.corrupt.1791242802-shm", "shield.db.corrupt.1791242802.salvaged"]
    for name in names:
        (tmp_path / name).write_bytes(b"x")
        (tmp_path / name).chmod(0o660)
    victim = tmp_path / "victim"
    victim.write_bytes(b"x")
    victim.chmod(0o666)
    (tmp_path / "shield.db.corrupt.5").symlink_to(victim)
    Store(tmp_path / "shield.db").close()
    assert {stat.S_IMODE((tmp_path / n).stat().st_mode) for n in names} == {0o640}
    assert stat.S_IMODE(victim.stat().st_mode) == 0o666
