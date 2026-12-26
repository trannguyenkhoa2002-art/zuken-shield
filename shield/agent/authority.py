"""Operator authorization for state-changing IPC commands (S-06 / S-07 / S-08).

Membership of group `shield` lets a process connect and READ. It is not
authorization to act: every process of the desktop session has that group, so
malware running as the user could otherwise block addresses, stop processes or
silence detection through the root agent.

A command listed below therefore needs a polkit decision (`auth_admin_keep`) for
the exact peer process: PID, UID and the process start time captured when it
connected. The decision is made by polkit, never by data in the message.

Fail closed: no pkcheck, a timeout, an unreadable peer identity or any error is a
refusal. Queries are not affected.
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable

logger = logging.getLogger("shield.authority")

ACTION_RESPOND = "com.zuken.shield.respond"
ACTION_CONFIGURE = "com.zuken.shield.configure"
ACTION_DISABLE = "com.zuken.shield.disable"
AUTH_TIMEOUT_S = 120.0
MAX_WAITING_PER_UID = 4

# Effects outside Shield (firewall, processes, neighbour table, isolation).
RESPOND_COMMANDS = frozenset({
    "block_ip", "unblock_ip", "block_mac", "unblock_mac", "pin_gateway_arp",
    "response_execute", "response_approve", "response_rollback", "renew_isolation",
    "set_evasion", "set_tarpit", "watch_device", "unwatch_device", "response_deny",
    # Hashes any file root can read when asked about a quarantine.
    "response_preview",
})
# Stops protection or silences it. Asked every time: no retained authorization.
DISABLE_COMMANDS = frozenset({
    "pause_monitoring", "shutdown_agent", "suppression_add",
    "set_response_kill_switch", "set_ai_kill_switch",
    # Names a program the agent then runs as root every 30 seconds.
    "set_router_backend",
})
# Silences or redirects protection, changes what is trusted, or reveals secrets.
CONFIGURE_COMMANDS = frozenset({
    "baseline_reset", "reset_scan_session", "set_gateway_baseline", "set_dns_baseline", "trust_device", "set_backup_policy",
    "set_log_export", "add_authorized_range", "fleet_enroll",
    "list_wifi_passwords", "incident_set_state", "gray_zone_decide", "case_state",
    "set_scan_schedule", "merge_devices", "split_device", "set_ai_explanation",
    "backup_now",       # rotates earlier manual backups away
    "snapshot_state",   # root writes a new file each time
})
# Everything else the agent understands: reads, analysis, additions, and changes in
# the safe direction. A command in no set is refused (`test_a12_authority`).
OPEN_COMMANDS = frozenset({
    "advanced_status_now", "ai_kill_switch_now", "analyze_alerts", "assessment_history_now",
    "assessment_run_default", "backup_status_now", "case_create", "case_note", "chat_history",
    "chat_open", "chat_send", "dashboard_summary_now", "detect_gateway_ip_now", "discover_deep",
    "discover_now", "dns_hijack_check", "dns_status_now", "evasion_status_now", "expert_get_event",
    "expert_search_events", "get_ai_explanation_state", "get_log_export_status", "gray_zone_list",
    "health_status_now", "investigate_incident", "monitoring_status_now", "poll_router_traffic_now",
    "remove_authorized_range", "response_job_detail", "response_jobs_now", "response_kill_switch_now",
    "resume_monitoring", "scan_authorized_range", "security_search", "self_port_scan",
    "tarpit_status_now", "untrust_device", "update_device_metadata", "workspace_groups",
    "workspace_history",
})


# The message fields each guarded command really uses: the dialog shows these and
# nothing else, so an extra field cannot present a false target. The test
# `test_the_dialog_table_matches_the_dispatcher` keeps it in step.
DIALOG_FIELDS: dict[str, tuple[str, ...]] = {
    "block_ip": ("ip",), "unblock_ip": ("ip",), "block_mac": ("mac",), "unblock_mac": ("mac",),
    "pin_gateway_arp": (), "response_execute": ("action", "params"), "response_preview": ("action", "params"),
    "response_approve": ("job_id",), "response_deny": ("job_id",), "response_rollback": ("job_id",),
    "renew_isolation": ("target", "ttl_s"), "set_evasion": ("enabled", "interval_s"),
    "set_tarpit": ("enabled", "ports"), "watch_device": ("ip", "mac"), "unwatch_device": ("ip",),
    "pause_monitoring": ("scope", "duration_s"), "shutdown_agent": (),
    "suppression_add": ("rule_pattern", "subject_pattern", "hours"),
    "set_response_kill_switch": ("enabled",), "set_ai_kill_switch": ("enabled",),
    "set_router_backend": ("backend_type", "path", "host", "user", "port", "key_path"),
    "baseline_reset": (), "reset_scan_session": ("older_than_days",),
    "set_gateway_baseline": ("gw_ip", "gw_mac"), "set_dns_baseline": (), "trust_device": ("mac",),
    "set_backup_policy": ("enabled",),
    "set_log_export": ("enabled", "directory", "max_mb", "include_events", "include_alerts"),
    "add_authorized_range": ("cidr",), "fleet_enroll": ("display_name", "role"), "list_wifi_passwords": (),
    "incident_set_state": ("incident_id", "state"), "gray_zone_decide": ("entry_id", "decision"),
    "case_state": ("case_id", "state"), "set_scan_schedule": ("enabled", "days", "time"),
    "merge_devices": ("primary_id", "secondary_id"), "split_device": ("device_id", "mac"),
    "set_ai_explanation": ("enabled",), "backup_now": (), "snapshot_state": (),
}
# Open commands that change something: recorded with the kernel identity as well.
AUDITED_OPEN_COMMANDS = frozenset({
    "remove_authorized_range", "resume_monitoring", "untrust_device", "update_device_metadata",
})


def required_action(cmd: object) -> str | None:
    if cmd in RESPOND_COMMANDS:
        return ACTION_RESPOND
    if cmd in CONFIGURE_COMMANDS:
        return ACTION_CONFIGURE
    if cmd in DISABLE_COMMANDS:
        return ACTION_DISABLE
    return None


MAX_SHOWN_VALUE = 200
MAX_SHOWN_TARGET = 700
_PARAMETER_NAME = re.compile(r"[a-z_]{1,32}")


def request_problem(cmd: str, msg: dict) -> str:
    """Why a guarded request cannot be shown truthfully, or "". It is refused, never
    shortened: whatever the dialog left out would be approved unseen."""
    def number(value: object) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    for key in DIALOG_FIELDS.get(cmd, ()):
        value = msg.get(key)
        if value is None:
            continue
        if key in ("enabled", "include_events", "include_alerts") and not isinstance(value, bool):
            return f"{key} must be true or false"
        if key == "duration_s" and not (number(value) and value >= 0):
            return "duration_s must be a number"
        if key == "hours" and not (number(value) and value > 0):
            return "hours must be a positive number"
        items: list = [value]
        if isinstance(value, dict):
            if key != "params" or len(value) > 6 or not all(
                    isinstance(k, str) and _PARAMETER_NAME.fullmatch(k) for k in value):
                return f"{key} has unexpected names"
            if not isinstance(value.get("preserve_dns", False), bool):
                return "preserve_dns must be true or false"
            items = list(value.values())
        elif isinstance(value, (list, tuple)):
            items = list(value)
        if any(not isinstance(item, (str, int, float, bool, type(None))) or len(str(item)) > MAX_SHOWN_VALUE
               for item in items):
            return f"{key} is too long or nested"
    if len(_shown_target(cmd, msg)) > MAX_SHOWN_TARGET:
        return "the request is too long to show"
    return ""


def _clean(text: str) -> str:
    return "".join(c if c.isascii() and (c.isalnum() or c in ".:/_-*") else "_" for c in text)


def _shown_target(cmd: str, msg: dict) -> str:
    def shown(value: object) -> str:
        if isinstance(value, dict):
            return "+".join(f"{_clean(str(k))}:{shown(v)}" for k, v in value.items()) or "none"
        if isinstance(value, (list, tuple)):
            return "+".join(shown(v) for v in value) or "none"
        return "unspecified" if value is None or value == "" else _clean(str(value))
    if cmd not in DIALOG_FIELDS:
        return "unknown"
    fields = DIALOG_FIELDS[cmd]
    if len(fields) == 1:
        return shown(msg.get(fields[0]))
    parts = []
    for key in fields:
        value = msg.get(key)
        if key == "duration_s" and not value:
            parts.append("NO_END_TIME")
        elif value is not None or cmd != "set_router_backend":
            parts.append(f"{key}={shown(value)}")
    return ",".join(parts) or "-"


def request_details(cmd: str, msg: dict, pid: int) -> dict[str, str]:
    """What the authentication dialog says. The target comes from the message: plain
    characters only, so it cannot imitate other text of the dialog."""
    target = _shown_target(cmd, msg)
    try:
        program = os.readlink(f"/proc/{int(pid)}/exe")
    except OSError:
        program = "?"

    return {"command": _clean(cmd)[:64], "target": target[:MAX_SHOWN_TARGET], "program": _clean(program)[:200], "pid": str(int(pid))}


def process_start_time(pid: int, proc_root: Path = Path("/proc")) -> int | None:
    """Field 22 of /proc/<pid>/stat: what polkit uses to detect PID reuse."""
    try:
        stat = (proc_root / str(int(pid)) / "stat").read_text(errors="replace")
        return int(stat[stat.rfind(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    detail: str


Runner = Callable[[list[str]], Awaitable[int]]


async def _run_pkcheck(argv: list[str]) -> int:
    process = await asyncio.create_subprocess_exec(
        *argv, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
    try:
        return await asyncio.wait_for(process.wait(), AUTH_TIMEOUT_S)
    except BaseException:
        if process.returncode is None:
            process.kill()
            await process.wait()
        raise


class PolkitAuthorizer:
    def __init__(self, runner: Runner = _run_pkcheck, pkcheck: str | None = None) -> None:
        self._runner = runner
        self._pkcheck = pkcheck or shutil.which("pkcheck", path="/usr/bin:/bin")
        # One dialog per user at a time and a short queue: a client cannot start
        # hundreds of pkcheck processes inside the agent's task limit.
        self._locks: dict[int, asyncio.Lock] = {}
        self._waiting: dict[int, int] = {}

    async def authorize(self, cmd: str, peer: dict, msg: dict | None = None) -> Decision:
        action = required_action(cmd)
        if action is None:
            return Decision(True, "query") if cmd in OPEN_COMMANDS else Decision(False, "unknown command")
        uid, pid, start = peer.get("uid"), peer.get("pid"), peer.get("start_time")
        if uid == 0:
            return Decision(True, "root")
        if not isinstance(uid, int) or not isinstance(pid, int) or not isinstance(start, int) or pid <= 1:
            return Decision(False, "peer identity unavailable")
        if process_start_time(pid) != start:
            return Decision(False, "peer process changed")
        if not self._pkcheck:
            return Decision(False, "polkit is not available")
        if self._waiting.get(uid, 0) >= MAX_WAITING_PER_UID:
            return Decision(False, "too many authentication requests are waiting")
        argv = [self._pkcheck, "--action-id", action, "--process", f"{pid},{start},{uid}", "--allow-user-interaction"]
        for key, value in request_details(cmd, msg or {}, pid).items():
            argv += ["--detail", key, value]
        self._waiting[uid] = self._waiting.get(uid, 0) + 1
        try:
            async with self._locks.setdefault(uid, asyncio.Lock()):
                code = await self._runner(argv)
        except (OSError, TimeoutError, asyncio.TimeoutError) as exc:
            return Decision(False, f"polkit check failed: {type(exc).__name__}")
        finally:
            self._waiting[uid] -= 1
        return Decision(True, action) if code == 0 else Decision(False, "administrator authentication refused")


def default_authorizer() -> PolkitAuthorizer | None:
    """Always polkit for the root agent. A development agent running as an ordinary
    user has no authority to protect, and polkit refuses its checks of others."""
    return PolkitAuthorizer() if os.geteuid() == 0 else None


async def guarded_command(msg: dict, handler: Callable[[dict], Awaitable[None]], *,
                          store, ipc, authorizer: PolkitAuthorizer | None) -> None:
    """The only path from the socket to `handle_command`."""
    cmd = str(msg.get("cmd", ""))
    action = required_action(cmd)
    if authorizer is not None and (action is not None or cmd not in OPEN_COMMANDS):
        raw = msg.get("_peer")
        peer: dict = raw if isinstance(raw, dict) else {}
        problem = request_problem(cmd, msg)
        decision = Decision(False, problem) if problem else await authorizer.authorize(cmd, peer, msg)
        principal = f"uid={peer.get('uid', '?')}:pid={peer.get('pid', '?')}:client={peer.get('client_id', '')}"
        record = {"cmd": cmd[:64], "principal": principal, "action": action,
                  "target": request_details(cmd, msg, 0)["target"]}
        if not decision.allowed:
            logger.warning("Từ chối lệnh %s của %s: %s", cmd, principal, decision.detail)
            store.add_audit_log("ipc_command_refused", record, decision.detail)
            await ipc.send_to(str(peer.get("client_id", "")), "command_error", {
                "cmd": cmd, "request_id": msg.get("request_id"),
                "error": f"not authorized: {decision.detail}", "code": "not_authorized"})
            return
        # Before the effect: an authorised silencing command is never unrecorded.
        store.add_audit_log("ipc_command_authorized", record, decision.detail)
    elif cmd in AUDITED_OPEN_COMMANDS:
        raw = msg.get("_peer")
        peer = raw if isinstance(raw, dict) else {}
        store.add_audit_log("ipc_command", {"cmd": cmd, "principal": (
            f"uid={peer.get('uid', '?')}:pid={peer.get('pid', '?')}:client={peer.get('client_id', '')}")}, "ok")
    await handler(msg)
