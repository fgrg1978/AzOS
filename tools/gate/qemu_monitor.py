#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Send one command to a running QEMU through its machine monitor (QMP), and check what came of it.

    qemu_monitor.py SOCK [--log FILE --after REGEX] [--until EVENT[:REASON]] [--limit S] COMMAND [KEY=VALUE]...

SOCK is the unix socket of `-qmp unix:SOCK,server=on,wait=off`. With `--after` the command waits for
REGEX in the console log FILE. With `--until` it waits for the event the command must cause, and for
its reason when one is named (`SHUTDOWN:guest-shutdown`: the guest turned the machine off itself).
`--limit` bounds the whole run. Exit 0 when QEMU accepted the command and the event came, else 1 and why.
"""
import argparse
import json
import re
import socket
import sys
import time

POLL_S = 0.1


class Failed(Exception):
    pass


class Monitor:
    def __init__(self, path, deadline):
        self.deadline = deadline
        self.pending = b""
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        while True:
            try:
                self.sock.connect(path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                pause(deadline, f"no monitor answered at {path}")
        self.message("greeting", lambda m: "QMP" in m)
        self.execute("qmp_capabilities", {})

    def message(self, what, wanted):
        """The next message that `wanted` takes. The others are dropped."""
        while True:
            line, newline, rest = self.pending.partition(b"\n")
            if newline:
                self.pending = rest
                m = json.loads(line)
                if wanted(m):
                    return m
                continue
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise Failed(f"no {what} from QEMU within the limit")
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                continue
            except ConnectionResetError:
                data = b""
            if not data:
                raise Failed(f"QEMU closed the monitor before its {what}")
            self.pending += data

    def execute(self, command, arguments, event=None):
        self.sock.sendall(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
        seen = []

        def reply(m):
            seen.append(m)
            return "return" in m or "error" in m

        m = self.message(f"answer to {command}", reply)
        if "error" in m:
            raise Failed(f"QEMU refused {command}: {m['error'].get('desc', m['error'])}")
        # The event may come before the answer.
        if event and not any(is_event(m, event) for m in seen):
            self.message(f"event {event}", lambda m: is_event(m, event))


def is_event(message, wanted):
    name, _, reason = wanted.partition(":")
    return message.get("event") == name and (not reason or message.get("data", {}).get("reason") == reason)


def pause(deadline, why):
    if time.monotonic() >= deadline:
        raise Failed(why)
    time.sleep(POLL_S)


def wait_for_text(log, regex, deadline):
    pattern = re.compile(regex.encode(), re.M)
    while True:
        try:
            with open(log, "rb") as f:
                if pattern.search(f.read().replace(b"\r", b"")):
                    return
        except FileNotFoundError:
            pass
        pause(deadline, f"the console never said /{regex}/")


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("sock")
    p.add_argument("--log")
    p.add_argument("--after")
    p.add_argument("--until")
    p.add_argument("--limit", type=float, default=10.0)
    p.add_argument("command")
    p.add_argument("arguments", nargs="*", metavar="KEY=VALUE")
    a = p.parse_args(argv)
    if (a.log is None) != (a.after is None):
        p.error("--log and --after go together")
    if any("=" not in x for x in a.arguments):
        p.error("an argument is KEY=VALUE")
    deadline = time.monotonic() + a.limit
    try:
        if a.after is not None:
            wait_for_text(a.log, a.after, deadline)
        Monitor(a.sock, deadline).execute(a.command, dict(x.split("=", 1) for x in a.arguments), a.until)
    except (Failed, OSError, ValueError) as e:
        print(f"qemu monitor: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
