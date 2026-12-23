#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Commands to a QEMU monitor (tools/gate/qemu_monitor.py and the gate's `#mon` lines), against a fake
QEMU: no QEMU runs here.  Run: python3 tests/host/gate-tools-tests/test_qemu_monitor.py

`test_qemu_monitor.py --fake <QEMU arguments>` is that fake: it prints a shell prompt after each line
it reads and serves the socket of its `-qmp unix:PATH,...`."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_rows  # noqa: E402

POWERDOWN = {"event": "POWERDOWN", "data": {}}
GUEST_OFF = {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}
HOST_QUIT = {"event": "SHUTDOWN", "data": {"guest": False, "reason": "host-qmp-quit"}}
OK = {"return": {}}
REFUSED = {"error": {"class": "GenericError", "desc": "Device 'stick' not found"}}


class FakeQemu:
    """One QMP server: `script` maps a command to the messages it is answered with; None closes."""

    def __init__(self, path, script):
        self.script, self.got = script, []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(path)
        self.server.listen(1)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn = self.server.accept()[0]
            except OSError:
                return
            with conn, conn.makefile("rwb") as f:
                self.talk(f)

    def talk(self, f):
        def say(message):
            f.write(json.dumps(message).encode() + b"\r\n")
            f.flush()

        say({"QMP": {"version": {}, "capabilities": ["oob"]}})
        ready = False
        for line in f:
            m = json.loads(line)
            if m["execute"] == "qmp_capabilities":
                ready = True
                say(OK)
                continue
            assert ready, "a command before the capabilities"
            self.got.append((m["execute"], m["arguments"]))
            for message in self.script.get(m["execute"], [OK]):
                if message is None:
                    return
                say(message)


class QemuMonitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.sock = str(self.dir / "qmp")
        self.log = self.dir / "log"

    def fake(self, **script):
        q = FakeQemu(self.sock, script)
        self.addCleanup(q.server.close)
        return q

    def start(self, *args):
        return subprocess.Popen([sys.executable, str(REPO / "tools/gate/qemu_monitor.py"), self.sock, *args],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def run_it(self, *args):
        p = self.start(*args)
        out = p.communicate(timeout=30)[0]
        return p.returncode, out

    def test_command_waits_for_the_text(self):
        q = self.fake()
        self.log.write_bytes(b"booting\r\n")
        p = self.start("--log", str(self.log), "--after", r"^azos\$ ready$", "--limit", "20", "system_powerdown")
        time.sleep(1)
        self.assertEqual((q.got, p.poll()), ([], None), "sent before the text")
        with self.log.open("ab") as f:
            f.write(b"azos$ ready\r\n")
        self.assertEqual((p.communicate(timeout=20)[0], p.returncode), ("", 0))
        self.assertEqual(q.got, [("system_powerdown", {})])

    def test_text_that_never_comes(self):
        q = self.fake()
        rc, out = self.run_it("--log", str(self.log), "--after", "ready", "--limit", "0.5", "system_powerdown")
        self.assertEqual((rc, q.got), (1, []))
        self.assertIn("never said /ready/", out)

    def test_no_monitor_ends_in_time(self):
        t0 = time.monotonic()
        rc, out = self.run_it("--limit", "0.5", "system_powerdown")
        self.assertEqual(rc, 1)
        self.assertIn("no monitor answered", out)
        self.assertLess(time.monotonic() - t0, 10)

    def test_refused_command_fails(self):
        q = self.fake(device_del=[REFUSED])
        rc, out = self.run_it("device_del", "id=stick")
        self.assertEqual((rc, q.got), (1, [("device_del", {"id": "stick"})]))
        self.assertIn("Device 'stick' not found", out)

    def test_event_is_awaited(self):
        self.fake(system_powerdown=[POWERDOWN, OK, GUEST_OFF, None])
        self.assertEqual(self.run_it("--until", "SHUTDOWN:guest-shutdown", "system_powerdown"), (0, ""))
        self.assertEqual(self.run_it("--until", "POWERDOWN", "system_powerdown"), (0, ""), "before the answer")

    def test_event_missing_fails(self):
        self.fake(system_powerdown=[POWERDOWN, OK], quit=[OK, HOST_QUIT, None])
        rc, out = self.run_it("--limit", "0.5", "--until", "SHUTDOWN", "system_powerdown")
        self.assertEqual(rc, 1)
        self.assertIn("no event SHUTDOWN from QEMU within the limit", out)
        rc, out = self.run_it("--until", "SHUTDOWN:guest-shutdown", "quit")
        self.assertEqual(rc, 1, "another reason")
        self.assertIn("closed the monitor before its event", out)


ROW_STUBS = r"""
ok() { echo VERDICT ok; }
bad() { echo VERDICT bad; }
par_ready() { :; }
qemu_count() { echo 0; }
stall_setup() { :; }; stall_watch() { :; }; stall_settle() { :; }; stall_finish() { :; }; stall_report() { :; }
"""


class MonitorRows(unittest.TestCase):
    """`ushell_row` with the fake in QEMU's place."""

    @classmethod
    def setUpClass(cls):
        fns = {}
        for src in ("ci_check.sh.in", "area/gate-rows.sh"):
            fns.update(gate_rows.functions((REPO / "tools/gate/ci" / src).read_text()))
        cls.lib = ROW_STUBS + "\n".join(fns[f][2] for f in ("qemu_mon_open", "qemu_mon", "ushell_row"))

    def bash(self, script, env):
        run = subprocess.run(["bash", "-c", "set -u\n" + self.lib + "\n" + script], cwd=REPO, text=True, timeout=90,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={**os.environ, **env})
        return run.stdout

    def row(self, expect, mon, marker):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "build").mkdir()  # out-dir-lint: ok
            (out / "build/disk-sh.img.pristine").touch()  # out-dir-lint: ok
            (out / "kernel").touch()
            fake = out / "qemu"
            fake.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{Path(__file__).resolve()}" --fake "$@"\n')
            fake.chmod(0o755)
            said = self.bash(
                f'USH_MON=1 USH_KERNEL="{out}/kernel" ushell_row "mon" rv qemu {expect} "{mon}\necho after" 40 "{marker}"',
                {"AZOS_OUT": d, "CI_LOG_DIR": f"{d}/logs", "QEMU": str(fake), "QEMU_RV": str(fake), "TMPDIR": d})
            self.assertEqual(sorted(p.name for p in out.glob("azmon.*")), [], "the socket's directory stays")
        return said

    def test_row_sends_its_command(self):
        said = self.row("PASS", "#mon --until POWERDOWN system_powerdown", "pressed system_powerdown")
        self.assertIn("VERDICT ok", said)

    def test_refused_command_is_red(self):
        for expect in ("PASS", "FAIL"):
            said = self.row(expect, "#mon device_del id=stick", "no such marker")
            self.assertIn("VERDICT bad", said, expect)
            self.assertNotIn("VERDICT ok", said, expect)
            self.assertIn("Device 'stick' not found", said)

    def test_sockets_are_private(self):
        said = self.bash('for i in 1 2; do qemu_mon_open; ls -ld "$QEMU_MON_DIR" | cut -c1-10; echo "${QEMU_MON_ARGS[*]}";'
                         ' rmdir "$QEMU_MON_DIR"; done', {}).split("\n")
        self.assertEqual((said[0], said[2]), ("drwx------",) * 2)
        self.assertNotEqual(said[1], said[3])
        for args in (said[1], said[3]):
            path = args.split("unix:")[1].split(",")[0]
            self.assertLessEqual(len(path), 103, path)


def fake_main(argv):
    arg = argv[argv.index("-qmp") + 1]
    FakeQemu(arg.split(":", 1)[1].split(",")[0], Pressed())
    print("azos$ ", end="", flush=True)
    while True:
        line = b""
        while not line.endswith(b"\r"):
            c = os.read(0, 1)
            if not c:
                return
            line += c
        print("\r\nazos$ ", end="", flush=True)


class Pressed(dict):
    def get(self, command, default=None):
        print(f"pressed {command}\r", flush=True)
        return [REFUSED] if command == "device_del" else [OK, POWERDOWN]


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fake"]:
        fake_main(sys.argv[2:])
    else:
        unittest.main()
