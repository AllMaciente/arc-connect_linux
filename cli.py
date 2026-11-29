#!/usr/bin/env python3
"""CLI: talks to the daemon over a Unix socket. Use: uv run arcconnect-cli --help"""
import argparse
import json
import socket
import sys

from arcconnect_core.config import SOCKET_PATH


def call(cmd: str, **args) -> dict:
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(90)  # pairing may take a few seconds
    try:
        sock.connect(str(SOCKET_PATH))
    except (FileNotFoundError, ConnectionRefusedError):
        sys.exit("the daemon is not running (start it with: uv run arcconnect)")
    with sock:
        sock.sendall((json.dumps({"cmd": cmd, "args": args}) + "\n").encode())
        line = sock.makefile("r", encoding="utf-8").readline()
    if not line:
        sys.exit("the daemon closed the connection without replying")
    reply = json.loads(line)
    if not reply.pop("ok", False):
        sys.exit(f"error: {reply.get('error', 'unknown')}")
    return reply


def table(rows, columns):
    if not rows:
        print("(none)")
        return
    widths = [max(len(c), *(len(str(row[i])) for row in rows)) for i, c in enumerate(columns)]
    print("  ".join(c.upper().ljust(w) for c, w in zip(columns, widths)))
    for row in rows:
        print("  ".join(str(value).ljust(w) for value, w in zip(row, widths)))


def mark(value) -> str:
    return "yes" if value else "-"


def cmd_status(a):
    r = call("status")
    print(f"me:          {r['name']} ({r['id'][:8]})")
    print(f"discovered:  {r['discovered']}")
    print(f"paired:      {r['paired']}")
    print(f"connected:   {', '.join(r['connected']) or '-'}")
    if r["awaiting_pairing"]:
        print("pairing:     waiting for someone to use the PIN")
    elif r["last_pairing"]:
        print(f"pairing:     {r['last_pairing']}")


def cmd_list(a):
    r = call("list")
    table(
        [
            (d["id"][:8], d["name"], d["ip"], mark(d["paired"]), mark(d["connected"]))
            for d in r["devices"]
        ],
        ["id", "name", "ip", "paired", "connected"],
    )


def cmd_paired(a):
    r = call("paired")
    table(
        [
            (p["id"][:8], p["name"], mark(p["online"]), mark(p["connected"]))
            for p in r["paired"]
        ],
        ["id", "name", "online", "connected"],
    )


def cmd_accept(a):
    r = call("accept")
    print(f"PIN: {r['pin']}   (valid for {r['expires_in']} s, single attempt)")
    print("On the other device:  uv run arcconnect-cli pair <name|id>")


def cmd_pair(a):
    pin = a.pin or input("PIN shown on the other device: ").strip()
    r = call("pair", ref=a.ref, pin=pin)
    print(f"paired with {r['paired_with']}")


def cmd_unpair(a):
    call("unpair", ref=a.ref)
    print("removed")


def cmd_send(a):
    call("send", ref=a.ref, text=" ".join(a.text))
    print("sent")


def cmd_messages(a):
    r = call("messages")
    if not r["messages"]:
        print("(no messages)")
    for m in r["messages"]:
        print(f"[{m['time']}] {m['sender']} ({m['type']}): {m['body']}")


def main():
    parser = argparse.ArgumentParser(description="controls the arcconnect daemon")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="daemon summary").set_defaults(fn=cmd_status)
    sub.add_parser("list", help="devices discovered on the network").set_defaults(fn=cmd_list)
    sub.add_parser("paired", help="paired devices").set_defaults(fn=cmd_paired)
    sub.add_parser(
        "accept", help="generate a PIN and wait for another device to pair"
    ).set_defaults(fn=cmd_accept)

    p = sub.add_parser("pair", help="pair with a discovered device")
    p.add_argument("ref", help="name, id, or id prefix")
    p.add_argument("--pin", help="PIN (prompted if omitted)")
    p.set_defaults(fn=cmd_pair)

    p = sub.add_parser("unpair", help="remove a pairing")
    p.add_argument("ref")
    p.set_defaults(fn=cmd_unpair)

    p = sub.add_parser("send", help="send text to a connected peer")
    p.add_argument("ref")
    p.add_argument("text", nargs="+")
    p.set_defaults(fn=cmd_send)

    sub.add_parser("messages", help="recent messages received").set_defaults(fn=cmd_messages)

    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
