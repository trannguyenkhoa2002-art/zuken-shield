"""Desktop notifications raised while no shield-notify session is connected.

Found on 2026-12-26 in a VM: `shield-notify` reconnects every 5 s, so an alert
raised in the first seconds after the agent started never reached the user.
"""

import asyncio
import json
import logging

from shield import notify_bridge
from shield.agent import ipc as ipc_module
from shield.agent import notifier
from shield.agent.ipc import SUBSCRIBE_NOTIFICATIONS, IpcServer
from shield.common.models import Alert


def _payload(name="SHIELD_FORENSIC_CHECKPOINT_INVALID"):
    return notifier.desktop_payload(Alert(1.0, name, "critical", f"{name} password=title-secret",
                                          "token=body-secret", "local"))


async def _subscribe(sock, *, settle=0.2):
    """Subscribe like shield-notify; return the notifications received, connection open."""
    reader, writer = await asyncio.open_unix_connection(str(sock))
    writer.write((json.dumps({"cmd": SUBSCRIBE_NOTIFICATIONS, "request_id": "r1"}) + "\n").encode())
    messages = []
    while True:
        try:
            messages.append(json.loads(await asyncio.wait_for(reader.readline(), settle)))
        except TimeoutError:
            break
    assert messages[0]["type"] == "notifications_subscribed"
    return [m["data"] for m in messages[1:] if m["type"] == "desktop_notification"], reader, writer


def _run(tmp_path, scenario):
    async def main():
        server = IpcServer(tmp_path / "shield.sock")
        await server.start()
        try:
            return await scenario(server)
        finally:
            await server.close()

    return asyncio.run(main())


def test_a_startup_alert_reaches_the_session_that_connects_later(tmp_path, monkeypatch, caplog):
    """Agent notifier -> IPC -> the real bridge; the not-delivered log stays truthful."""
    shown = []

    async def fake_send(title, body, urgency="critical"):
        shown.append((title, body))
        return True

    monkeypatch.setattr(notify_bridge, "run_notify_send", fake_send)
    monkeypatch.setattr(notifier.os, "geteuid", lambda: 0)
    monkeypatch.setattr(notifier, "_NOTIFY_LOG", notifier.RateLimiter(interval_s=600))

    async def scenario(server):
        notifier.set_desktop_relay(server.send_desktop_notification)
        try:
            await notifier.notify_desktop(Alert(1.0, "R", "critical", "Checkpoint is invalid",
                                                "token=body-secret", "local"))
        finally:
            notifier.set_desktop_relay(None)
        assert "desktop_notification_not_delivered" in caplog.text
        task = asyncio.create_task(notify_bridge.session(server.sock_path, notify_bridge.AgentWatch()))
        for _ in range(100):
            if shown:
                break
            await asyncio.sleep(0.02)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    with caplog.at_level(logging.INFO):
        _run(tmp_path, scenario)
    assert [title for title, _ in shown] == ["Shield: Checkpoint is invalid"]
    assert shown[0][1].startswith("[Báo muộn — xảy ra 0 giây trước]")
    assert "body-secret" not in str(shown)
    assert "desktop_notifications_delivered_late count=1" in caplog.text


def test_a_late_notification_is_delivered_once_and_in_order(tmp_path):
    async def scenario(server):
        for name in ("A", "B", "A"):                     # A repeats: one entry, the latest time
            assert await server.send_desktop_notification(_payload(name)) == 0
        first, _, writer = await _subscribe(server.sock_path)
        second, _, other = await _subscribe(server.sock_path)
        writer.close()
        other.close()
        return [n["rule_id"] for n in first], second

    assert _run(tmp_path, scenario) == (["B", "A"], [])


def test_a_live_notification_is_neither_kept_nor_marked_late(tmp_path):
    async def scenario(server):
        _, reader, writer = await _subscribe(server.sock_path)
        assert await server.send_desktop_notification(_payload()) == 1
        live = json.loads(await asyncio.wait_for(reader.readline(), 2))
        writer.close()
        return live["data"], len(server._pending_notifications)

    assert _run(tmp_path, scenario) == (_payload(), 0)


def test_waiting_notifications_are_bounded_in_number_and_age(tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(ipc_module, "_boot_clock", lambda: clock[0], raising=False)

    async def scenario(server):
        await server.send_desktop_notification(_payload("OLD"))
        clock[0] += ipc_module.PENDING_NOTIFICATION_MAX_AGE_S - 120
        await server.send_desktop_notification(_payload("RECENT"))
        clock[0] += 125
        received, _, writer = await _subscribe(server.sock_path)
        writer.close()
        for _ in range(100):                             # the server notices the disconnect
            if not server._notification_clients:
                break
            await asyncio.sleep(0.02)
        for i in range(ipc_module.PENDING_NOTIFICATIONS_MAX * 5):
            await server.send_desktop_notification(_payload(f"R{i}"))
        return received, [p["rule_id"] for _, p in server._pending_notifications]

    received, waiting = _run(tmp_path, scenario)
    assert [n["rule_id"] for n in received] == ["RECENT"], "an hour-old notification is not shown"
    assert received[0]["body"].startswith("[Báo muộn — xảy ra 2 phút trước]")
    limit = ipc_module.PENDING_NOTIFICATIONS_MAX
    assert waiting == [f"R{i}" for i in range(limit * 4, limit * 5)], "only the newest are kept"


def test_a_session_that_disappears_does_not_lose_what_was_waiting(tmp_path, monkeypatch):
    async def scenario(server):
        await server.send_desktop_notification(_payload())

        async def gone(*_):
            return False

        with monkeypatch.context() as patch:
            patch.setattr(server, "send_to", gone)
            await server._send_pending_notifications("gone")
        received, _, writer = await _subscribe(server.sock_path)
        writer.close()
        return received

    assert len(_run(tmp_path, scenario)) == 1
