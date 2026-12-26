#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The power-button rows (tools/gate/rows/arch-x86_64.d/power_button.sh) on a fake machine: each row's
verdict against a guest that does what it must and against one that does not. No QEMU runs here.
Run: python3 tests/host/gate-tools-tests/test_power_button_row.py"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate_rows  # noqa: E402
import test_qemu_monitor as monitor  # noqa: E402

STUBS = monitor.ROW_STUBS + r"""
RECOVERY_PROMPT_RE='robot> '; X86_SHELL="AzOS shell"
x86_kbuild() { : >"$2"; }
x86_kernel_check() { :; }
volume_stale() { return 1; }
"""
ANSWER = "[power] power key: powering off\n[POWER] shutdown by tid 9\n[ORDERLY] filesystems: 1\n"
REPLIES = {"echo after-press $?": "after-press 0\n"}


class PowerButtonRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fns, one_line = {}, []
        for src in ("ci/ci_check.sh.in", "ci/area/gate-core.sh", "ci/area/gate-rows.sh", "rows/arch-x86_64.d/power_button.sh"):
            text = (REPO / "tools/gate" / src).read_text()
            fns.update(gate_rows.functions(text))
            one_line += re.findall(r"^(?:log_lines|qgrep)\(\) \{.*\}$", text, re.M)
        rows = ("qemu_mon_open", "qemu_mon", "x86_qemu", "ushell_row", "x86_power_button_row", "x86_power_unanswered_row")
        cls.lib = STUBS + "\n".join(one_line + [fns[f][2] for f in rows])

    def verdict(self, call, guest, want):
        """The row's output, the machine's arguments and the configuration, with `guest` in QEMU's place."""
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "build").mkdir()  # out-dir-lint: ok
            (out / "build/disk-x86_64.img.pristine").touch()  # out-dir-lint: ok
            fake = out / "qemu"
            fake.write_text(f'#!/bin/sh\necho "$@" >"{out}/args"\n'
                            f'exec "{sys.executable}" "{Path(__file__).resolve()}" --fake "$@"\n')
            fake.chmod(0o755)
            env = {**os.environ, "AZOS_OUT": d, "CI_LOG_DIR": f"{d}/logs", "QEMU_X86": str(fake), "TMPDIR": d, "FAKE_GUEST": guest}
            run = subprocess.run(["bash", "-c", f"set -u\n{self.lib}\n{call}"], cwd=REPO, text=True, timeout=110, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            args = (out / "args").read_text()
            (config,) = [f.read_text() for f in (out / "logs").glob("*.defconfig")]
        self.assertEqual([x.split()[-1] for x in run.stdout.splitlines() if "VERDICT" in x], [want], run.stdout)
        return run.stdout, args, config

    def test_press_must_power_the_machine_off(self):
        _, args, config = self.verdict('x86_power_button_row "on" PASS', "answers", "ok")
        self.assertNotIn("CONFIG_ENERGY=y", config, "the service answers the button without it")
        self.assertIn("-M q35", args)
        self.assertNotIn("isa-debug-exit", args, "a power-off that did not go through ACPI")
        self.verdict('x86_power_button_row "on" PASS', "answers-stays", "bad")

    def test_canary_must_stay_up(self):
        _, _, config = self.verdict('x86_power_button_row "off" CANARY', "deaf", "ok")
        self.assertIn("# CONFIG_X86_POWER_KEY is not set\nCONFIG_POWER_SERVICE_START=y\n", config)
        self.verdict('x86_power_button_row "off" CANARY', "answers", "bad")

    def test_unanswered_press_changes_nothing(self):
        self.verdict('x86_power_unanswered_row "idle"', "armed", "ok")
        self.verdict('x86_power_unanswered_row "idle"', "armed-dies", "bad")
        self.lib = re.sub(r"(--limit|\"\$log\") 90 ", r"\1 15 ", self.lib)
        said, _, _ = self.verdict('x86_power_unanswered_row "idle"', "armed-hangs", "bad")
        self.assertIn("did not reach the shell", said)


class Guest(dict):
    """The monitor's side: what the machine named by FAKE_GUEST says to a press."""

    def __init__(self, kind):
        self.kind, self.pressed = kind, False

    def get(self, command, default=None):
        assert command == "system_powerdown"
        self.pressed = True
        messages = [monitor.OK, monitor.POWERDOWN]
        if self.kind.startswith("answers"):
            say(ANSWER)
            messages += [monitor.GUEST_OFF if self.kind == "answers" else monitor.HOST_QUIT, None]
        return messages


def say(text):
    print(text.replace("\n", "\r\n"), end="", flush=True)


def fake_main(argv):
    kind = os.environ["FAKE_GUEST"]
    guest = Guest(kind)
    arg = argv[argv.index("-qmp") + 1]
    monitor.FakeQemu(arg.split(":", 1)[1].split(",")[0], guest)
    if kind != "deaf":
        say("[POWER] power button on GSI 9\n")
    if kind.startswith("armed"):
        while not guest.pressed:
            time.sleep(0.05)
        time.sleep(0.5)
        if kind == "armed-dies":
            return
        if kind == "armed":
            say("AzOS shell\n")
        time.sleep(300)
    say("[power] profile performance: nothing to govern\nazos$ ")
    line = ""
    while True:
        c = os.read(0, 1).decode()
        if not c:
            return
        say(c)
        if c == "\r":
            say("\n" + REPLIES.get(line, "") + "azos$ ")
            line = ""
        else:
            line += c


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fake"]:
        fake_main(sys.argv[2:])
        os._exit(0)
    unittest.main()
