#!/usr/bin/env python3
"""Daemon: runs discovery, pairing, and the websocket channel, and serves the
CLI over a Unix socket (one JSON object per line, one JSON reply per line).

Request:  {"cmd": "list", "args": {...}}
Response: {"ok": true, ...}  or  {"ok": false, "error": "..."}
"""

import asyncio
import json
import logging
import os
import signal
import socket
import threading
from collections import deque
from datetime import datetime

from arcconnect_core import Channel, Discovery, Pairing, PairingError, Storage
from arcconnect_core.config import PAIRING_PORT, RUNTIME_DIR, SOCKET_PATH, WS_PORT

log = logging.getLogger("arcconnect.daemon")


class CommandError(Exception):
    """Expected error that becomes {"ok": false, "error": ...} for the CLI."""


class Daemon:
    def __init__(self):
        self.storage = Storage()
        self.local_id = self.storage.local_id
        self.local_name = self.storage.local_name

        self.pairing = Pairing(
            self.storage, self.local_id, self.local_name, PAIRING_PORT
        )
        self.channel = Channel(
            self.storage,
            self.local_id,
            WS_PORT,
            on_message=self._on_message,
            on_connect=lambda i: log.info("channel opened with %s", self._name(i)),
            on_disconnect=lambda i: log.info("channel closed with %s", self._name(i)),
        )
        # Discovery must announce the PERSISTENT local id; a new uuid on every
        # start would make paired peers unrecognizable after a restart.
        self.discovery = Discovery(
            self.local_name,
            id=self.local_id,
            extra={"ws_port": WS_PORT, "pairing_port": PAIRING_PORT},
            on_join=lambda d: self._loop.call_soon_threadsafe(self._on_join, d),
            on_leave=lambda d: self._loop.call_soon_threadsafe(self._on_leave, d),
        )

        self.messages = deque(maxlen=100)
        self._cancel_pairing = threading.Event()
        self._accepting = False
        self._accept_task = None
        self._last_pairing = None
        self._loop = None

    # ------------------------------------------------------------------
    # discovery events (arrive on the loop via call_soon_threadsafe)
    # ------------------------------------------------------------------
    def _on_join(self, device):
        log.info("discovered: %s (%s)", device["name"], device["ip"])
        self._connect_if_needed(device["id"])

    def _on_leave(self, device):
        log.info("left the network: %s", device["name"])
        self.channel.give_up(device["id"])

    def _connect_if_needed(self, peer_id: str):
        """Only paired peers, and only the lower id opens the connection."""
        if not self.storage.is_paired(peer_id) or not self.local_id < peer_id:
            return
        device = self.discovery.devices.get(peer_id)
        if device:
            self.channel.connect(peer_id, device["ip"], device.get("ws_port"))

    def _on_message(self, peer_id, message):
        self.messages.append({
            "time": datetime.now().strftime("%H:%M:%S"),
            "sender": self._name(peer_id),
            "type": message.get("type"),
            "body": message.get("body"),
        })
        log.info("message from %s: %s", self._name(peer_id), message)

    def _name(self, peer_id: str) -> str:
        peer = self.storage.get(peer_id)
        return peer["name"] if peer else peer_id[:8]

    # ------------------------------------------------------------------
    # CLI commands (cmd_<name>)
    # ------------------------------------------------------------------
    def _resolve(self, ref: str, only_discovered: bool = False) -> str:
        """Accepts a full id, an id prefix, or a name."""
        candidates = {i: d["name"] for i, d in list(self.discovery.devices.items())}
        if not only_discovered:
            for peer_id, peer in self.storage.paired().items():
                candidates.setdefault(peer_id, peer["name"])
        if ref in candidates:
            return ref
        found = [i for i, name in candidates.items() if i.startswith(ref) or name == ref]
        if len(found) == 1:
            return found[0]
        raise CommandError(
            f"'{ref}' is ambiguous" if found else f"device '{ref}' not found"
        )

    async def cmd_status(self, args):
        return {
            "id": self.local_id,
            "name": self.local_name,
            "discovered": len(self.discovery.devices),
            "paired": len(self.storage.paired()),
            "connected": [self._name(i) for i in self.channel.connected()],
            "awaiting_pairing": self._accepting,
            "last_pairing": self._last_pairing,
        }

    async def cmd_list(self, args):
        return {"devices": [
            {
                "id": peer_id,
                "name": device["name"],
                "ip": device["ip"],
                "paired": self.storage.is_paired(peer_id),
                "connected": self.channel.is_connected(peer_id),
            }
            for peer_id, device in list(self.discovery.devices.items())
        ]}

    async def cmd_paired(self, args):
        return {"paired": [
            {
                "id": peer_id,
                "name": peer["name"],
                "online": peer_id in self.discovery.devices,
                "connected": self.channel.is_connected(peer_id),
            }
            for peer_id, peer in self.storage.paired().items()
        ]}

    async def cmd_accept(self, args):
        """Side A: generate a PIN and wait (60 s) for someone to pair."""
        if self._accepting:
            raise CommandError("a pairing is already waiting")
        pin = self.pairing.new_pin()
        self._accepting = True
        self._cancel_pairing.clear()
        self._accept_task = asyncio.create_task(self._accept_mode(pin))
        return {"pin": pin, "expires_in": 60}

    async def _accept_mode(self, pin: str):
        try:
            peer = await asyncio.to_thread(
                self.pairing.accept, pin, 60, self._cancel_pairing
            )
            self._last_pairing = f"ok: paired with {peer['name']}"
            self._connect_if_needed(peer["id"])
        except PairingError as e:
            self._last_pairing = f"failed: {e}"
        finally:
            self._accepting = False
        log.info("pairing %s", self._last_pairing)

    async def cmd_pair(self, args):
        """Side B: connect to a discovered device using the PIN."""
        peer_id = self._resolve(args.get("ref", ""), only_discovered=True)
        device = self.discovery.devices.get(peer_id)
        if not device:
            raise CommandError("the device left the network")
        try:
            peer = await asyncio.to_thread(
                self.pairing.pair_with,
                device["ip"],
                str(args.get("pin", "")),
                device.get("pairing_port"),
            )
        except PairingError as e:
            raise CommandError(str(e)) from e
        self._connect_if_needed(peer["id"])
        return {"paired_with": peer["name"], "id": peer["id"]}

    async def cmd_unpair(self, args):
        peer_id = self._resolve(args.get("ref", ""))
        if not self.storage.remove_peer(peer_id):
            raise CommandError("that device is not paired")
        await self.channel.disconnect(peer_id)
        return {"removed": peer_id}

    async def cmd_send(self, args):
        peer_id = self._resolve(args.get("ref", ""))
        if not await self.channel.send(peer_id, "text", args.get("text", "")):
            raise CommandError("not connected to that device")
        return {}

    async def cmd_messages(self, args):
        return {"messages": list(self.messages)}

    # ------------------------------------------------------------------
    # Unix socket
    # ------------------------------------------------------------------
    async def _handle(self, request: dict) -> dict:
        cmd = request.get("cmd")
        handler = (
            getattr(self, f"cmd_{cmd}", None)
            if isinstance(cmd, str) and cmd.isidentifier()
            else None
        )
        if handler is None:
            raise CommandError(f"unknown command: {cmd}")
        return await handler(request.get("args") or {})

    async def _client(self, reader, writer):
        try:
            while line := await reader.readline():
                try:
                    result = await self._handle(json.loads(line))
                    reply = {"ok": True, **result}
                except CommandError as e:
                    reply = {"ok": False, "error": str(e)}
                except Exception as e:
                    log.exception("error while handling command")
                    reply = {"ok": False, "error": f"internal error: {e}"}
                writer.write((json.dumps(reply) + "\n").encode())
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    @staticmethod
    def _socket_in_use() -> bool:
        if not SOCKET_PATH.exists():
            return False
        sock = socket.socket(socket.AF_UNIX)
        try:
            sock.connect(str(SOCKET_PATH))
            return True
        except OSError:
            return False  # left over from a previous run
        finally:
            sock.close()

    # ------------------------------------------------------------------
    async def run(self):
        self._loop = asyncio.get_running_loop()

        RUNTIME_DIR.mkdir(parents=True, exist_ok=True)
        os.chmod(RUNTIME_DIR, 0o700)
        if self._socket_in_use():
            raise SystemExit("a daemon is already running")
        SOCKET_PATH.unlink(missing_ok=True)

        await self.channel.start()
        self.discovery.start()
        server = await asyncio.start_unix_server(self._client, path=str(SOCKET_PATH))
        os.chmod(SOCKET_PATH, 0o600)
        log.info(
            "daemon ready: %s (%s) | socket %s",
            self.local_name,
            self.local_id[:8],
            SOCKET_PATH,
        )

        stop = asyncio.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            self._loop.add_signal_handler(sig, stop.set)
        await stop.wait()

        log.info("shutting down...")
        self.discovery.stop()
        self._cancel_pairing.set()
        server.close()
        await self.channel.stop()
        if self._accept_task:
            await asyncio.gather(self._accept_task, return_exceptions=True)
        SOCKET_PATH.unlink(missing_ok=True)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s")
    asyncio.run(Daemon().run())


if __name__ == "__main__":
    main()
