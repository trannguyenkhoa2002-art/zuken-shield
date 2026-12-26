"""Semantic limits of the root helper, independent of who asked (S-06).

The protocol validates syntax. These rules refuse targets that would cut this
machine off or disable its security services even for an authorised operator.
Removing a block is never refused.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
from pathlib import Path

PROTECTED_UNITS = frozenset({
    "shield-agent.service", "shield-privileged.service", "shield-guardian.service",
    "shield-packet-collector.service", "systemd-journald.service", "systemd-logind.service",
    "systemd-udevd.service", "systemd-resolved.service", "systemd-networkd.service",
    "NetworkManager.service", "wpa_supplicant.service", "dbus.service", "dbus-broker.service",
    "polkit.service", "auditd.service", "ssh.service", "init.scope",
})


async def _ip_json(*args: str) -> list[dict]:
    process = await asyncio.create_subprocess_exec(
        "ip", "-j", *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await process.communicate()
    if process.returncode != 0:
        raise ValueError(f"cannot read network state (ip {' '.join(args)})")
    return json.loads(out or b"[]")


async def refuse_network_target(action: str, params: dict) -> str | None:
    """Reason to refuse, or None. Unreadable network state refuses (fail closed)."""
    if action in ("block_ip", "rate_limit_ip"):
        address = ipaddress.ip_address(params["ip"])
        if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_reserved:
            return f"{address} is not a blockable host address"
        for link in await _ip_json("addr", "show"):
            for info in link.get("addr_info", []):
                if info.get("local") == str(address):
                    return f"{address} is an address of this machine"
                if info.get("broadcast") == str(address):
                    return f"{address} is a broadcast address"
        for route in await _ip_json(f"-{address.version}", "route", "show", "default"):
            hops = [route, *route.get("nexthops", [])]
            if any(hop.get("gateway") == str(address) for hop in hops):
                return f"{address} is the default gateway"
    elif action == "block_mac":
        mac = params["mac"]
        if int(mac[:2], 16) & 1:
            return f"{mac} is a group address"
        # Not "the gateway's MAC": during ARP spoofing the neighbour table names
        # the ATTACKER as the gateway, exactly the address that must be blockable.
        if any(link.get("address", "").lower() == mac for link in await _ip_json("link", "show")):
            return f"{mac} is an interface of this machine"
    return None


def refuse_process_target(pid: int, proc_root: Path = Path("/proc")) -> str | None:
    if pid <= 2 or pid == os.getpid():
        return "protected process"
    try:
        stat = (proc_root / str(pid) / "stat").read_text(errors="replace")
        if int(stat[stat.rfind(")") + 2:].split()[1]) == 2:
            return "kernel thread"
        cgroup = (proc_root / str(pid) / "cgroup").read_text(errors="replace")
    except FileNotFoundError:
        return None                      # gone: stop_process reports it
    except (OSError, ValueError, IndexError):
        return "process identity unreadable"
    for line in cgroup.splitlines():
        for part in line.split(":", 2)[-1].split("/"):
            if part in PROTECTED_UNITS:
                return f"process belongs to protected unit {part}"
    return None
