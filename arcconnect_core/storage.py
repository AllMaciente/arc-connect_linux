"""Persistent identity and paired peers.

Files (mode 600 inside a 700 directory):
  identity.json -> {"id": ..., "name": ...}   (the id is PERSISTENT)
  paired.json   -> {peer_id: {"name": ..., "secret": ...}}
"""

import json
import os
import socket
import threading
import uuid
from pathlib import Path

from .config import CONFIG_DIR


class Storage:
    """Stores this device's identity and the peers it is paired with."""

    def __init__(self, directory=CONFIG_DIR):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self._lock = threading.Lock()
        self._identity_file = self.directory / "identity.json"
        self._paired_file = self.directory / "paired.json"
        self._identity = self._load_identity()

    # ---------- identity ----------
    @property
    def local_id(self) -> str:
        return self._identity["id"]

    @property
    def local_name(self) -> str:
        return self._identity["name"]

    def _load_identity(self) -> dict:
        with self._lock:
            identity = self._read(self._identity_file, None)
            if not identity:
                identity = {"id": str(uuid.uuid4()), "name": socket.gethostname()}
                self._write(self._identity_file, identity)
            return identity

    # ---------- paired peers ----------
    def paired(self) -> dict:
        with self._lock:
            return self._read(self._paired_file, {})

    def get(self, peer_id: str):
        return self.paired().get(peer_id)

    def is_paired(self, peer_id: str) -> bool:
        return peer_id in self.paired()

    def save_peer(self, peer_id: str, name: str, secret: str):
        with self._lock:
            data = self._read(self._paired_file, {})
            data[peer_id] = {"name": name, "secret": secret}
            self._write(self._paired_file, data)

    def remove_peer(self, peer_id: str) -> bool:
        with self._lock:
            data = self._read(self._paired_file, {})
            if peer_id not in data:
                return False
            del data[peer_id]
            self._write(self._paired_file, data)
            return True

    # ---------- disk ----------
    @staticmethod
    def _read(path: Path, default):
        if not path.exists():
            return default
        with open(path, encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def _write(path: Path, data):
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        tmp.replace(path)  # atomic swap: never leaves a half-written file
