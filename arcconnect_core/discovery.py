"""Local network device discovery over multicast UDP.

Each device announces ``{"id", "name", ...extra}`` every
``DISCOVERY_INTERVAL`` seconds and listens for other announcements. A peer is
removed after ``DISCOVERY_TIMEOUT`` seconds without news. Callbacks are
synchronous and run on the discovery threads; the daemon forwards them to its
asyncio loop with ``call_soon_threadsafe``.
"""

import json
import logging
import socket
import struct
import threading
import time
import uuid

from .config import (
    DISCOVERY_GROUP,
    DISCOVERY_INTERVAL,
    DISCOVERY_PORT,
    DISCOVERY_TIMEOUT,
)

log = logging.getLogger("arcconnect.discovery")


class Discovery:
    """Discovers peers on the network and keeps an ``id -> device`` map.

    - ``id`` should be the PERSISTENT local id; a temporary uuid is generated
      when omitted (useful when running the class standalone).
    - ``extra`` is included in every announcement (e.g. pairing/WS ports).
    - ``on_join``/``on_leave`` receive the device record, which contains
      ``id``, ``name``, ``ip``, ``last_seen`` and the fields from ``extra``.
    """

    def __init__(
        self,
        name: str,
        id: str | None = None,
        extra: dict | None = None,
        on_join=None,
        on_leave=None,
        *,
        group: str = DISCOVERY_GROUP,
        port: int = DISCOVERY_PORT,
        interval: float = DISCOVERY_INTERVAL,
        timeout: float = DISCOVERY_TIMEOUT,
    ):
        self.id = id or str(uuid.uuid4())
        self.name = name
        self.extra = dict(extra or {})
        self.on_join = on_join
        self.on_leave = on_leave
        self.group = group
        self.port = port
        self.interval = interval
        self.timeout = timeout
        self._devices: dict[str, dict] = {}
        self._lock = threading.RLock()
        self._stopped = threading.Event()
        self._threads: list[threading.Thread] = []

    # ---------- query ----------
    @property
    def devices(self) -> dict[str, dict]:
        """Shallow copy of the map, so callers cannot touch it under the lock."""
        with self._lock:
            return dict(self._devices)

    # ---------- lifecycle ----------
    def start(self):
        self._stopped.clear()
        for target in (self._announce, self._listen, self._cleanup):
            thread = threading.Thread(
                target=target, daemon=True, name=f"discovery-{target.__name__}"
            )
            thread.start()
            self._threads.append(thread)

    def stop(self):
        self._stopped.set()

    # ---------- threads ----------
    def _announce(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            message = json.dumps(
                {"id": self.id, "name": self.name, **self.extra}
            ).encode()
            while not self._stopped.is_set():
                sock.sendto(message, (self.group, self.port))
                if self._stopped.wait(self.interval):
                    break

    def _listen(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", self.port))
            request = struct.pack(
                "4sI", socket.inet_aton(self.group), socket.INADDR_ANY
            )
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, request)
            sock.settimeout(1)
            while not self._stopped.is_set():
                try:
                    data, (ip, _) = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    info = json.loads(data)
                except (ValueError, TypeError):
                    continue
                if not isinstance(info, dict):
                    continue
                peer_id = info.get("id")
                if not peer_id or peer_id == self.id or not info.get("name"):
                    continue
                device = {**info, "ip": ip, "last_seen": time.time()}
                with self._lock:
                    is_new = peer_id not in self._devices
                    self._devices[peer_id] = device
                if is_new:
                    self._call(self.on_join, dict(device))

    def _cleanup(self):
        while not self._stopped.wait(1):
            now = time.time()
            with self._lock:
                expired = [
                    peer_id
                    for peer_id, device in self._devices.items()
                    if now - device["last_seen"] > self.timeout
                ]
                removed = [self._devices.pop(peer_id) for peer_id in expired]
            for device in removed:
                self._call(self.on_leave, device)

    # ---------- callbacks ----------
    @staticmethod
    def _call(callback, *args):
        if callback is None:
            return
        try:
            callback(*args)
        except Exception:
            log.exception("error in discovery callback")


if __name__ == "__main__":
    discovery = Discovery(
        socket.gethostname(),
        on_join=lambda d: print(f"+ {d['name']} ({d['ip']})"),
        on_leave=lambda d: print(f"- {d['name']} ({d['ip']})"),
    )
    discovery.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        discovery.stop()
