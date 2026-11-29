#!/usr/bin/env python3
"""Project entry point: starts the daemon.

Equivalent to ``uv run arcconnect`` / ``python daemon.py``. Control it with
the CLI in ``cli.py`` (``uv run arcconnect-cli``).
"""

from daemon import main


if __name__ == "__main__":
    main()
