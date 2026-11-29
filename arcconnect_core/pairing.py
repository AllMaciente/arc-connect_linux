"""Pairing with a 6-digit PIN plus HMAC challenge/response.

The methods are BLOCKING (plain sockets). The daemon runs them with
``asyncio.to_thread``.

Side A (shows the PIN):   pin = Pairing.new_pin(); peer = p.accept(pin)
Side B (types the PIN):   peer = p.pair_with(ip, pin)

TODO: the secret is derived from the PIN, so an eavesdropper can brute-force
the 1,000,000 PINs offline. Move to SPAKE2 or TLS with certificates.
"""

import json
import secrets
import socket
import time

from .storage import Storage
from .config import PAIRING_PORT
from .util import compare, hmac_hex


class PairingError(Exception):
    """Any pairing failure (wrong PIN, timeout, network, etc.)."""


class Pairing:
    """Pairs two devices after they both prove they know the same PIN."""

    def __init__(
        self,
        storage: Storage,
        local_id: str,
        local_name: str,
        port: int = PAIRING_PORT,
    ):
        self.storage = storage
        self.local_id = local_id
        self.local_name = local_name
        self.port = port

    @staticmethod
    def new_pin() -> str:
        return f"{secrets.randbelow(10**6):06d}"

    # ---------- side A: wait for a single attempt ----------
    def accept(self, pin: str, wait: float = 60, cancel=None) -> dict:
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind(("", self.port))
            server.listen(1)
            server.settimeout(1)  # wake up each second to check deadline/cancel
            deadline = time.monotonic() + wait
            while True:
                if cancel is not None and cancel.is_set():
                    raise PairingError("cancelled")
                if time.monotonic() > deadline:
                    raise PairingError("timed out waiting for a pairing attempt")
                try:
                    conn, _ = server.accept()
                    break
                except socket.timeout:
                    continue
        except OSError as e:
            raise PairingError(f"could not bind port {self.port}: {e}") from e
        finally:
            server.close()  # only ONE attempt per PIN

        with conn:
            conn.settimeout(10)
            try:
                return self._handshake_a(conn, pin)
            except (OSError, KeyError, TypeError, ValueError) as e:
                raise PairingError(f"pairing failed: {e}") from e

    def _handshake_a(self, conn, pin: str) -> dict:
        stream = conn.makefile("rw", encoding="utf-8", newline="\n")
        nonce_a = secrets.token_hex(16)
        self._send(stream, {
            "id": self.local_id, "name": self.local_name, "nonce": nonce_a
        })
        reply = self._receive(stream)  # {id, name, nonce, proof}

        expected = hmac_hex(pin, "B", nonce_a, reply["nonce"])
        if not compare(expected, reply["proof"]):
            self._send(stream, {"ok": False})
            raise PairingError("wrong PIN")

        self._send(stream, {
            "ok": True, "proof": hmac_hex(pin, "A", reply["nonce"], nonce_a)
        })
        secret = hmac_hex(pin, "key", nonce_a, reply["nonce"])
        self.storage.save_peer(reply["id"], reply["name"], secret)
        return {"id": reply["id"], "name": reply["name"]}

    # ---------- side B: connect and use the typed PIN ----------
    def pair_with(self, ip: str, pin: str, port: int | None = None) -> dict:
        try:
            conn = socket.create_connection((ip, port or self.port), timeout=10)
        except OSError as e:
            raise PairingError(f"could not connect to {ip}: {e}") from e

        with conn:
            try:
                return self._handshake_b(conn, pin)
            except (OSError, KeyError, TypeError, ValueError) as e:
                raise PairingError(f"pairing failed: {e}") from e

    def _handshake_b(self, conn, pin: str) -> dict:
        stream = conn.makefile("rw", encoding="utf-8", newline="\n")
        peer = self._receive(stream)  # {id, name, nonce}
        nonce_b = secrets.token_hex(16)
        self._send(stream, {
            "id": self.local_id,
            "name": self.local_name,
            "nonce": nonce_b,
            "proof": hmac_hex(pin, "B", peer["nonce"], nonce_b),
        })

        reply = self._receive(stream)
        if not reply.get("ok"):
            raise PairingError("PIN rejected by the other device")
        if not compare(
            hmac_hex(pin, "A", nonce_b, peer["nonce"]), reply.get("proof")
        ):
            raise PairingError("the other device did not prove it knows the PIN")

        secret = hmac_hex(pin, "key", peer["nonce"], nonce_b)
        self.storage.save_peer(peer["id"], peer["name"], secret)
        return {"id": peer["id"], "name": peer["name"]}

    # ---------- protocol: one JSON object per line ----------
    @staticmethod
    def _send(stream, obj):
        stream.write(json.dumps(obj) + "\n")
        stream.flush()

    @staticmethod
    def _receive(stream) -> dict:
        line = stream.readline()
        if not line:
            raise PairingError("the other side closed the connection")
        try:
            return json.loads(line)
        except ValueError as e:
            raise PairingError("invalid response") from e
