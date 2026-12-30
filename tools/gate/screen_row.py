#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""screen_row.py — gate rows of what a person at the machine reads on its screen and answers on its keyboard.

    screen_row.py <what> <riscv64|aarch64|x86_64> CONFIG      (AZOS_OUT set, the system of CONFIG built; CI_LOG_DIR optional)

  held          a machine with no source of random numbers, of a build that does not start without a seed: it waits, the screen
                says why and shows a code, that code opens safe mode with the recovery console, and the console obeys the keyboard
  held-seeded   the canary: the same machine with its source, which must not wait
  held-alone    the same machine of a build whose safe mode has nothing to open: it says so and asks nobody
  keyboard      a USB keyboard plugged in after the boot is heard once the code on the screen was typed on it, and not before
  keyboard-wrong  the canary: another code is typed on it
  keyboard-no-plane  the canary of the kernel's own lines on the screen: a build without them (HMI_TRUSTED_PLANE=n) tells the
                code on the serial line, and the screen has none

A code is read from the picture of the screen (tools/gate/screen_text.py): the serial line must not have it.
"""
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import screen_text  # noqa: E402
from debug_row import free_port  # noqa: E402
from install_row import REPO, Machine, Red, make  # noqa: E402
from qemu_monitor import Failed, Monitor  # noqa: E402
from qemu_sendkeys import key_names  # noqa: E402

ISAS = ("riscv64", "aarch64", "x86_64")
LIMIT_S = int(os.environ.get("SCREEN_ROW_LIMIT", "600"))
CODE = re.compile(r"\d(?: \d){5}")
HELD = "[ENTROPY] HELD: no seed"
ASKS = "[ENTROPY] the start waits for a seed, or for a yes at the machine"
OPENED = "[ENTROPY] a person at the machine opened safe mode without a seed"
CLOSED = "[ENTROPY] nothing can be opened at this machine while it waits"
PROGRAM = "[compmgr] start "
NETWORK = "[NET] Stack ready"
TOLD = "[TRUSTED]"
LET_IN = "[USB] an input device was let in"
ON_SERIAL = TOLD + " A new input device was plugged in on USB "
# A console whose first user is not made yet, and what it asks after Ctrl+Alt+Del.
SHUT, LOGIN = "press Ctrl+Alt+Del", "device code: "
NOT_HELD, NOT_HEARD = "the start did not wait", "its code did not let the keyboard in"
nap = time.sleep


class Hands:
    """The person: eyes on QEMU's screen, fingers on its keyboard."""

    def __init__(self, sock, picture):
        self.sock, self.file = sock, picture

    def tell(self, command, arguments):
        try:
            m = Monitor(self.sock, time.monotonic() + 20)
            try:
                m.execute(command, arguments)
            finally:
                m.sock.close()
        except (Failed, OSError) as e:
            raise Red("%s: %s" % (command, e))

    def look(self):
        self.tell("screendump", {"filename": self.file})
        with open(self.file, "rb") as f:
            return screen_text.read_ppm(f.read())

    def plane(self):
        return screen_text.plane(self.look())

    def console(self):
        return screen_text.console(self.look())

    def press(self, *chords):
        for chord in chords:
            self.tell("send-key", {"keys": [{"type": "qcode", "data": key} for key in chord.split("-")]})
            nap(0.2)

    def plug_keyboard(self):
        self.tell("device_add", {"driver": "usb-kbd", "bus": "xhci.0", "id": "late"})


def another(code):
    """`code` with each digit changed."""
    return "".join(str((int(d) + 1) % 10) for d in code)


def read_code(m, hands, heading, not_this=None):
    """The code under `heading` on the screen."""
    def shown(_):
        lines = hands.plane()
        if not lines or not re.search(heading, lines[0]):
            return None
        code = "".join(next((line for line in lines if CODE.fullmatch(line)), "").split())
        return None if code == not_this else code or None

    code = m.until("a code on the screen", shown)
    if code in m.text() or TOLD in m.text():
        raise Red("the serial line has the code that only the screen may show")
    return code


def must_not(m, *found):
    text = m.text()
    for what, why in found:
        if what in text:
            raise Red(why)


def held(m, hands):
    waits = m.until("the start that waits", lambda t: HELD if HELD in t else SHUT in t and "goes on")
    if waits != HELD:
        raise Red(NOT_HELD)
    nothing_ran = ((PROGRAM, "a program ran in a start that waits"), (NETWORK, "the network came up in a start that waits"))
    m.until("the question", lambda t: ASKS in t)
    heading = r"^START WAITS: no random numbers$"
    code = read_code(m, hands, heading)
    must_not(m, *nothing_ran)
    hands.press(*("ctrl-alt-" + d for d in another(code)))
    nap(3)
    must_not(m, (OPENED, "another code opened safe mode"))
    code = read_code(m, hands, heading)
    hands.press(*code)
    nap(3)
    must_not(m, (OPENED, "the code opened safe mode without Ctrl and Alt"), *nothing_ran)
    # Typed where a program could read it, that code is spent: the next question has another.
    code = read_code(m, hands, heading, not_this=code)
    hands.press(*("ctrl-alt-" + d for d in code))
    m.until("safe mode after the code", lambda t: OPENED in t)
    m.until("the recovery console", lambda t: "type 'help' for commands" in t)
    m.type("mem")
    nap(2)
    hands.press(*key_names("uptime\n"))
    m.until("the answer to an order from the keyboard", lambda t: re.search(r"^\[UPTIME\] \d+ ticks", t, re.M))
    must_not(m, ("[MEM] Total:", "the serial line gave an order"))
    hands.press(*key_names("ls\n"))
    m.until("the refusal of an order that repairs nothing", lambda t: "[RECOVERY] not in a start without random numbers" in t)
    m.until("the console's answer on the screen", lambda _: any(line.startswith("[UPTIME] ") for line in hands.console()))
    must_not(m, (NETWORK, "the network came up without a seed"))
    return "it waited, said why, and its console obeyed the keyboard alone"


def held_alone(m, _):
    m.until("the start that waits", lambda t: HELD in t)
    m.until("the word that nothing can be opened", lambda t: CLOSED in t)
    # Longer than the first question would take to come.
    nap(25)
    must_not(m, (ASKS, "it asked for a yes that opens nothing"), (TOLD, "it asked for a code that opens nothing"),
             (PROGRAM, "a program ran in a start that waits"), (NETWORK, "the network came up in a start that waits"))
    return "it waited and asked nobody"


def plug_late(m, hands):
    m.until("the shut console", lambda t: SHUT in t)
    # Past what counts as present at boot (USB_HID_BOOT_MS).
    nap(8)
    hands.plug_keyboard()


def keyboard_no_plane(m, hands):
    plug_late(m, hands)
    m.until("the code on the serial line", lambda t: ON_SERIAL in t)
    nap(3)
    if hands.plane():
        raise Red("the screen has the kernel's lines in a build without them")
    return "the code came on the serial line and not on the screen"


def keyboard(m, hands, right=True):
    plug_late(m, hands)
    heading = r"^New input device on USB \d+, port \d+\.$"
    code = read_code(m, hands, heading)
    hands.press("ctrl-alt-delete")
    nap(3)
    must_not(m, (LOGIN, "the keyboard was heard before its code"), (LET_IN, "the keyboard was let in before its code"))
    hands.press(*another(code), "ret")
    nap(3)
    must_not(m, (LET_IN, "another code let the keyboard in"))
    code = read_code(m, hands, heading, not_this=code)
    hands.press(*(code if right else another(code)), "ret")
    for _ in range(20):
        if LET_IN in m.text():
            break
        nap(1)
    else:
        raise Red(NOT_HEARD)
    hands.press("ctrl-alt-delete")
    m.until("the console's answer to the keyboard", lambda t: LOGIN in t)
    if any(CODE.fullmatch(line) for line in hands.plane() or []):
        raise Red("the code stayed on the screen")
    return "it was heard after its code and not before"


def without_source(argv, isa, work):
    """The machine with nothing that seeds the pool. The place of the kernel still gets its own numbers, which the build may not
    start without: from the device tree, and on x86_64 from RDRAND, which counts toward no seed."""
    argv = drop(argv, "-device", "virtio-rng-device") if isa != "x86_64" else argv
    cpu = argv.index("-cpu") + 1
    if isa == "x86_64":
        argv[cpu] += ",rdseed=off"
    elif isa == "aarch64":
        # Armv8.2, so no RNDR.
        argv[cpu] = "cortex-a76"
    else:
        argv[cpu] = argv[cpu].replace(",zkr=on", "")
        tree = os.path.join(work, "machine.dtb")
        machine = argv.index("-machine") + 1
        dump = argv[:machine] + [argv[machine] + ",dumpdtb=" + tree] + argv[machine + 1:]
        for step in (dump, ["fdtput", "-t", "bx", tree, "/chosen", "kaslr-seed"] + ["a5"] * 8, ["fdtput", "-d", tree, "/chosen", "rng-seed"]):
            r = subprocess.run(step, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60)
            if r.returncode:
                raise Red("no device tree without a seed: %s" % r.stdout.strip()[-300:])
        argv += ["-dtb", tree]
    return argv


def drop(argv, option, value):
    """`argv` without its one `option value`."""
    at = [i for i in range(len(argv) - 1) if argv[i:i + 2] == [option, value]]
    if len(at) != 1:
        raise Red("%d times `%s %s` in the QEMU command line" % (len(at), option, value))
    return argv[:at[0]] + argv[at[0] + 2:]


def late_usb(argv, isa):
    """The machine with a USB controller, no keyboard, and a screen."""
    if isa == "x86_64":
        # A PC has no virtio-mmio bus, so the preset's machine has no screen there. QEMU's own VGA card would be the one pictured.
        argv = argv + ["-vga", "none", "-device", "virtio-gpu-pci,disable-legacy=on,iommu_platform=on"]
    else:
        argv = drop(argv, "-device", "virtio-keyboard-device")
    return argv + ["-device", "qemu-xhci,id=xhci"]


ROWS = {
    # what: (the person, the system volume's bus, the red text that is this row's pass)
    "held": (held, "virtio", None),
    "held-seeded": (held, "virtio", NOT_HELD),
    "held-alone": (held_alone, "virtio", None),
    "keyboard": (keyboard, "nvme", None),
    "keyboard-wrong": (lambda m, hands: keyboard(m, hands, right=False), "nvme", NOT_HEARD),
    "keyboard-no-plane": (keyboard_no_plane, "nvme", None),
}


def run(what, isa, config):
    person, bus, red = ROWS[what]
    work = os.path.join(os.environ.get("CI_LOG_DIR") or os.path.join(os.environ["AZOS_OUT"], "build"), "screen-%s-%s" % (what, isa))
    os.makedirs(work, exist_ok=True)
    env = dict(os.environ, KCONFIG_CONFIG=config)
    volume = os.path.join(work, "volume.img")
    shutil.copyfile(os.path.join(REPO, make(env, "-s", "print-QEMU_MEDIUM")), volume)
    # Each device has a label of its own; with none the console could not ask for its code.
    subprocess.run([sys.executable, os.path.join(REPO, "tools/sign/companion_pin_provision.py"), volume, "random", "--user-code-out", os.devnull],
                   check=True, stdout=subprocess.DEVNULL)
    argv = shlex.split(make(env, "-s", "print-QEMU_SYSTEM_" + isa, "QEMU_SSH_PORT=%d" % free_port(), "QEMU_VOLUME=" + volume,
                            "QEMU_ACCEL=tcg", "QEMU_DISK=" + bus)) + ["-display", "none"]
    if bus == "nvme":
        argv = late_usb(argv, isa)
    elif what != "held-seeded":
        argv = without_source(argv, isa, work)
    # A socket's path has room for about a hundred bytes.
    with tempfile.TemporaryDirectory(prefix="azscr.") as short:
        sock = os.path.join(short, "qmp")
        argv += ["-qmp", "unix:%s,server=on,wait=off" % sock]
        with Machine(argv, os.path.join(work, "console.log"), LIMIT_S) as m:
            try:
                said = person(m, Hands(sock, os.path.join(work, "screen.ppm")))
            except Red as e:
                if red is None or str(e) != red:
                    raise
                said = "as it must, " + red
            else:
                if red is not None:
                    raise Red("the canary did not bite: " + said)
    shutil.rmtree(work)
    print("ok: " + said)
    return 0


def main(argv):
    if len(argv) != 3 or argv[0] not in ROWS or argv[1] not in ISAS:
        print(__doc__)
        return 2
    try:
        return run(*argv)
    except Red as e:
        print("%s\nlogs kept in screen-%s-%s/" % (e, argv[0], argv[1]))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
