"""Shared paths, ports, and discovery settings for the library, daemon, and CLI.

Every value can be overridden with an environment variable prefixed with
``ARCCONNECT_`` (handy when running two daemons on the same machine).
"""

import os
from pathlib import Path

APP_NAME = "arcconnect"
ENV_PREFIX = "ARCCONNECT_"


def _env(name: str, default=None):
    return os.environ.get(ENV_PREFIX + name, default)


# where identity and paired peers live (secrets!)
CONFIG_DIR = Path(
    _env("DIR")
    or Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / APP_NAME
)

# where the daemon's Unix socket lives
RUNTIME_DIR = Path(
    _env("RUNTIME")
    or Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / APP_NAME
)
SOCKET_PATH = RUNTIME_DIR / "daemon.sock"

PAIRING_PORT = int(_env("PAIRING_PORT", 50001))  # TCP
WS_PORT = int(_env("WS_PORT", 50002))            # TCP

# multicast UDP discovery
DISCOVERY_GROUP = _env("DISCOVERY_GROUP", "239.255.23.100")
DISCOVERY_PORT = int(_env("DISCOVERY_PORT", 50000))
DISCOVERY_INTERVAL = float(_env("DISCOVERY_INTERVAL", 2))
DISCOVERY_TIMEOUT = float(_env("DISCOVERY_TIMEOUT", DISCOVERY_INTERVAL * 3))
