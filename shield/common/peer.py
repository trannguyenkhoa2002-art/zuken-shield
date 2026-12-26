"""Who is really listening on a local socket."""

from __future__ import annotations

import asyncio
import os
import socket
import struct


def require_trusted_server(writer: asyncio.StreamWriter) -> None:
    """Refuse a server that is neither root nor this user: a process that could
    replace the socket file could otherwise answer in the real server's place."""
    raw = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    uid = struct.unpack("3i", raw)[1]
    if uid not in (0, os.geteuid()):
        raise PermissionError(f"socket server runs as uid {uid}, not root")
