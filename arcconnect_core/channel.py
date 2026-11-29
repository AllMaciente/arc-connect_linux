"""Bidirectional websocket channel between already paired devices.

- Every device runs the server (``start``) and accepts connections from peers.
- The caller decides who opens the connection (``connect``); the daemon uses
  the rule "lower id connects" so there is never a duplicate connection.
- Handshake: mutual HMAC challenge/response using the pairing secret.
- After that, either side can send at any time with ``send``.
- Ping/pong is handled automatically by the websockets library.

Callbacks (plain functions or coroutines):
  on_message(peer_id, msg)   msg = {"type": ..., "body": ...}
  on_connect(peer_id)
  on_disconnect(peer_id)

TODO: use wss:// with TLS; messages are not encrypted today, only the
handshake is authenticated.
"""

import asyncio
import inspect
import json
import logging
import secrets

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import WebSocketException

from .storage import Storage
from .config import WS_PORT
from .util import compare, hmac_hex

log = logging.getLogger("arcconnect.channel")

CONNECTION_ERRORS = (
    OSError,
    WebSocketException,
    asyncio.TimeoutError,
    ValueError,
    KeyError,
    TypeError,
)


class Channel:
    """Authenticated websocket channel with automatic reconnection."""

    def __init__(
        self,
        storage: Storage,
        local_id: str,
        port: int = WS_PORT,
        on_message=None,
        on_connect=None,
        on_disconnect=None,
    ):
        self.storage = storage
        self.local_id = local_id
        self.port = port
        self.on_message = on_message
        self.on_connect = on_connect
        self.on_disconnect = on_disconnect
        self._connections: dict[str, object] = {}  # peer_id -> open websocket
        self._tasks: dict[str, tuple] = {}         # peer_id -> (ip, port, task)
        self._server = None

    # ---------- lifecycle ----------
    async def start(self):
        self._server = await serve(self._server_handler, "", self.port)

    async def stop(self):
        tasks = [task for _, _, task in self._tasks.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()
        for websocket in list(self._connections.values()):
            await websocket.close()
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    # ---------- query ----------
    def connected(self) -> list:
        return list(self._connections)

    def is_connected(self, peer_id: str) -> bool:
        return peer_id in self._connections

    # ---------- open / close ----------
    def connect(self, peer_id: str, ip: str, port: int | None = None):
        """Start (unless already running) the loop that keeps the peer connected."""
        port = port or self.port
        current = self._tasks.get(peer_id)
        if current and current[:2] == (ip, port) and not current[2].done():
            return
        if current:
            current[2].cancel()
        task = asyncio.create_task(self._client_loop(peer_id, ip, port))
        self._tasks[peer_id] = (ip, port, task)

    def give_up(self, peer_id: str):
        """Stop reconnecting (leaves an open connection untouched)."""
        if peer_id in self._connections:
            return
        current = self._tasks.pop(peer_id, None)
        if current:
            current[2].cancel()

    async def disconnect(self, peer_id: str):
        """Close for good (used when unpairing)."""
        current = self._tasks.pop(peer_id, None)
        if current:
            current[2].cancel()
        websocket = self._connections.get(peer_id)
        if websocket:
            await websocket.close()

    # ---------- send ----------
    async def send(self, peer_id: str, type_: str, body=None) -> bool:
        websocket = self._connections.get(peer_id)
        if websocket is None:
            return False
        try:
            await websocket.send(json.dumps({"type": type_, "body": body}))
            return True
        except WebSocketException:
            return False

    # ---------- client side ----------
    async def _client_loop(self, peer_id: str, ip: str, port: int):
        while True:
            peer = self.storage.get(peer_id)
            if not peer:
                return  # unpaired
            try:
                async with connect(f"ws://{ip}:{port}", open_timeout=5) as websocket:
                    await self._authenticate_client(websocket, peer_id, peer["secret"])
                    await self._run(websocket, peer_id)
            except CONNECTION_ERRORS as e:
                log.debug("connection to %s failed: %s", peer_id[:8], e)
            await asyncio.sleep(3)  # wait before retrying

    async def _authenticate_client(self, websocket, peer_id: str, secret: str):
        server = json.loads(
            await asyncio.wait_for(websocket.recv(), 10)
        )  # {id, challenge}
        if server["id"] != peer_id:
            raise ValueError("the server is not the expected device")
        challenge_c = secrets.token_hex(16)
        await websocket.send(json.dumps({
            "id": self.local_id,
            "challenge": challenge_c,
            "response": hmac_hex(secret, "C", server["challenge"], challenge_c),
        }))
        reply = json.loads(await asyncio.wait_for(websocket.recv(), 10))
        expected = hmac_hex(secret, "S", challenge_c, server["challenge"])
        if not compare(expected, reply.get("response")):
            raise ValueError("the server did not prove it knows the secret")

    # ---------- server side ----------
    async def _server_handler(self, websocket):
        try:
            peer_id = await self._authenticate_server(websocket)
        except CONNECTION_ERRORS as e:
            log.warning("handshake rejected: %s", e)
            await websocket.close(4001, "not authenticated")
            return
        await self._run(websocket, peer_id)

    async def _authenticate_server(self, websocket) -> str:
        challenge_s = secrets.token_hex(16)
        await websocket.send(json.dumps({
            "id": self.local_id, "challenge": challenge_s
        }))
        reply = json.loads(
            await asyncio.wait_for(websocket.recv(), 10)
        )  # {id, challenge, response}
        peer = self.storage.get(reply["id"])
        if not peer:
            raise ValueError("device is not paired")
        expected = hmac_hex(peer["secret"], "C", challenge_s, reply["challenge"])
        if not compare(expected, reply["response"]):
            raise ValueError("invalid response")
        await websocket.send(json.dumps({
            "response": hmac_hex(
                peer["secret"], "S", reply["challenge"], challenge_s
            )
        }))
        return reply["id"]

    # ---------- authenticated channel (same on both sides) ----------
    async def _run(self, websocket, peer_id: str):
        previous = self._connections.get(peer_id)
        self._connections[peer_id] = websocket
        if previous is not None and previous is not websocket:
            await previous.close()  # old/duplicate connection
        await self._call(self.on_connect, peer_id)
        try:
            async for raw in websocket:  # receive
                try:
                    message = json.loads(raw)
                except ValueError:
                    continue
                await self._call(self.on_message, peer_id, message)
        except WebSocketException:
            pass
        finally:
            if self._connections.get(peer_id) is websocket:
                del self._connections[peer_id]
                await self._call(self.on_disconnect, peer_id)

    @staticmethod
    async def _call(callback, *args):
        if callback is None:
            return
        try:
            result = callback(*args)
            if inspect.isawaitable(result):
                await result
        except Exception:
            log.exception("error in callback")
