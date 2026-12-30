#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The rows that read the machine's screen (tools/gate/screen_row.py, screen_text.py) against a machine made here: each row's
verdict on a kernel that does what it must and on ones that do not. No QEMU runs.
Run: python3 tests/host/gate-tools-tests/test_screen_row.py"""
import itertools
from pathlib import Path
import sys
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import screen_row as row  # noqa: E402
import screen_text as screen  # noqa: E402

LETTERS = {c: rows for rows, c in screen.glyphs().items()}


def draw(plane=None, console=(), w=800, h=600):
    """A screen as crates/drivers/fb draws it: the console's cells, and the plane over them."""
    rgb = bytearray(3 * w * h)

    def text(line, x, y, scale, ink):
        for c in line:
            for gy, bits in enumerate(LETTERS[c]):
                for gx in (gx for gx in range(8) if bits & 0x80 >> gx):
                    for py in range(y + gy * scale, y + (gy + 1) * scale):
                        at = 3 * (py * w + x + gx * scale)
                        rgb[at:at + 3 * scale] = ink * scale
            x += 8 * scale

    for n, line in enumerate(console):
        text(line, 0, 16 * n, 1, bytes((0xD8,) * 3))
    if plane is not None:
        cols, rows = 42 * 8, 6 * 16
        scale = next((s for s in (4, 3, 2) if cols * s <= w * 3 // 4 and rows * s <= h // 2), 1)
        x, y = (w - cols * scale) // 2, (h - rows * scale) // 8
        for py in range(y, y + rows * scale):
            rgb[3 * (py * w + x):3 * (py * w + x + cols * scale)] = screen.PAPER * (cols * scale)
        for n, line in enumerate(plane):
            text(line, x + 8 * scale, y + (16 * n + 8) * scale, scale, screen.INK)
    return screen.Picture(w, h, bytes(rgb))


class Kernel:
    """What the row's machine prints and shows. `bugs` names what it does wrong."""

    def __init__(self, *bugs):
        self.bugs, self.out, self.shown, self.lines = set(bugs), "", None, []
        self.codes = ("%06d" % n for n in itertools.count(204183, 111111))
        self.code, self.typed, self.chorded, self.order = None, "", "", ""

    def say(self, line):
        self.out += line + "\n"

    def ask(self, *lines):
        self.code = next(self.codes)
        self.shown = [*lines, " ".join(self.code)] if "no plane" not in self.bugs else None
        if self.bugs & {"code on the serial line", "no plane"}:
            self.say("[TRUSTED] A new input device was plugged in on USB 1, port 5. Type %s on it" % self.code)

    # The row's view of it.
    def text(self):
        return self.out

    def until(self, what, found):
        for _ in range(5):
            got = found(self.out)
            if got:
                return got
            self.beat()
        raise row.Red("no %s in time" % what)

    def beat(self):
        pass

    def plane(self):
        return screen.plane(draw(plane=self.shown))

    def console(self):
        return screen.console(draw(console=self.lines))

    def press(self, *chords):
        for chord in chords:
            self.key(*chord.rsplit("-", 1)) if "-" in chord else self.key("", chord)


class Held(Kernel):
    def __init__(self, *bugs):
        super().__init__(*bugs)
        self.safe = False
        if "not held" in bugs:
            return self.say("[AzOS] press Ctrl+Alt+Del")
        self.say("[ENTROPY] HELD: no seed, and this build does not start alone without one")
        if "a program runs" in bugs:
            self.say("[compmgr] start SH.ELF tid=9")
        if "nothing opens" in bugs:
            self.say(row.CLOSED)

    def beat(self):
        if not self.safe and self.code is None and "nothing opens" not in self.bugs:
            self.typed = self.chorded = ""
            self.ask("START WAITS: no random numbers", "It starts again once there are some.", "Open safe mode now, to look inside?", "Yes: type this with Ctrl+Alt held")
            self.say(row.ASKS + " to open safe mode")

    def type(self, line):
        if "serial line gives orders" in self.bugs:
            self.obey(line)

    def key(self, held, key):
        if self.safe:
            if key != "ret":
                self.order += key
                return
            order, self.order = self.order, ""
            return self.obey(order)
        if key.isdigit():
            self.typed = (self.typed + key)[-6:]
            self.chorded = (self.chorded + key)[-6:] if held == "ctrl-alt" else self.chorded
        said = self.typed if "no chord needed" in self.bugs else self.chorded
        if said == self.code or len(said) == 6 and "any code opens" in self.bugs:
            self.safe, self.shown = True, None
            self.say(row.OPENED + ", so no key is made")
            self.say("AzOS shell — type 'help' for commands")
        elif self.typed == self.code:
            self.code = self.shown = None

    def obey(self, order):
        self.say({"mem": "[MEM] Total: 9", "uptime": "[UPTIME] 7 ticks (~1 ms)"}.get(order, "[RECOVERY] not in a start without random numbers. What there is:"))
        if "nothing on the screen" not in self.bugs:
            self.lines += self.out.splitlines()[-1:]


class Usb(Kernel):
    let = False

    def __init__(self, *bugs):
        super().__init__(*bugs)
        self.say("[AzOS] press Ctrl+Alt+Del")

    def plug_keyboard(self):
        self.prompt()
        self.let = "heard at once" in self.bugs

    def prompt(self):
        self.typed = ""
        self.ask("New input device on USB 1, port 5.", "Type this code on it, then Enter, or", "on your keyboard with Ctrl+Alt held:")

    def key(self, held, key):
        if key == "delete" and held == "ctrl-alt":
            if self.let:
                self.say("AzOS has no user yet.\ndevice code: ")
        elif key != "ret":
            self.typed += key
        elif self.typed == self.code or "any code" in self.bugs:
            self.let = "never heard" not in self.bugs
            self.shown = self.shown if "code left on the screen" in self.bugs else None
            self.say(row.LET_IN)
        else:
            self.prompt()


class Rows(unittest.TestCase):
    def setUp(self):
        nap, row.nap = row.nap, lambda _: None
        self.addCleanup(setattr, row, "nap", nap)

    def red(self, person, kernel, *said):
        for bug, why in said:
            with self.subTest(bug=bug):
                k = kernel(bug)
                with self.assertRaisesRegex(row.Red, why):
                    person(k, k)

    def test_a_held_start_is_opened_by_its_code_and_obeys_the_keyboard(self):
        k = Held()
        self.assertIn("it waited", row.held(k, k))
        self.red(row.held, Held, ("not held", "^%s$" % row.NOT_HELD), ("a program runs", "a program ran"), ("any code opens", "another code"),
                 ("no chord needed", "without Ctrl and Alt"), ("serial line gives orders", "the serial line gave an order"),
                 ("code on the serial line", "the serial line has the code"), ("nothing on the screen", "answer on the screen"),
                 ("nothing opens", "no the question"))

    def test_a_held_start_with_nothing_to_open_asks_nobody(self):
        k = Held("nothing opens")
        self.assertIn("asked nobody", row.held_alone(k, k))
        self.red(row.held_alone, Held, ("", "nothing can be opened"))
        k = Held("nothing opens", "a program runs")
        with self.assertRaisesRegex(row.Red, "a program ran"):
            row.held_alone(k, k)
        k = Held("nothing opens")
        k.say(row.ASKS)
        with self.assertRaisesRegex(row.Red, "opens nothing"):
            row.held_alone(k, k)

    def test_a_late_keyboard_is_heard_after_its_code(self):
        k = Usb()
        self.assertIn("after its code", row.keyboard(k, k))
        self.red(row.keyboard, Usb, ("heard at once", "heard before its code"), ("any code", "another code let"), ("never heard", "console's answer"),
                 ("code on the serial line", "the serial line has the code"), ("code left on the screen", "stayed on the screen"))
        k = Usb()
        with self.assertRaisesRegex(row.Red, "^%s$" % row.NOT_HEARD):
            row.keyboard(k, k, right=False)

    def test_no_plane_code_on_serial(self):
        k = Usb("no plane")
        self.assertIn("on the serial line and not on the screen", row.keyboard_no_plane(k, k))
        self.red(row.keyboard_no_plane, Usb, ("code on the serial line", "in a build without them"), ("", "no the code on the serial line"))

    def test_the_plane_is_read_at_every_scale_and_not_half_drawn(self):
        lines = ["START WAITS: no random numbers", "", "~!@# {|} \\ `'\"", "Yes: type this with Ctrl+Alt held", "1 2 3 4 5 6"]
        for w, h in ((336, 96), (640, 480), (1024, 768), (1920, 1080)):
            with self.subTest(w=w):
                self.assertEqual(screen.plane(draw(lines, ["x" * (w // 8)] * (h // 16), w, h)), lines)
        whole = draw(lines, w=640, h=480)
        self.assertIsNone(screen.plane(screen.Picture(640, 480, whole.rgb[:3 * 640 * 104] + bytes(3 * 640 * 376))))
        self.assertIsNone(screen.plane(draw(console=["1 2 3 4 5 6"])))
        self.assertEqual(screen.console(draw(console=["[UPTIME] 7 ticks"]))[:2], ["[UPTIME] 7 ticks", ""])
        self.assertEqual(screen.read_ppm(b"P6\n336 96\n255\n" + draw(lines, w=336, h=96).rgb).w, 336)

    def test_a_machine_without_a_source_keeps_only_what_places_the_kernel(self):
        arm = ["qemu", "-cpu", "max,pauth=on", "-device", "virtio-rng-device", "-kernel", "k"]
        self.assertEqual(row.without_source(arm, "aarch64", ""), ["qemu", "-cpu", "cortex-a76", "-kernel", "k"])
        self.assertEqual(row.without_source(["qemu", "-cpu", "max"], "x86_64", ""), ["qemu", "-cpu", "max,rdseed=off"])
        with self.assertRaisesRegex(row.Red, "0 times"):
            row.without_source(["qemu", "-cpu", "max"], "aarch64", "")

    def test_no_digit_of_another_code_is_the_same(self):
        self.assertEqual(row.another("907264"), "018375")


if __name__ == "__main__":
    unittest.main()
