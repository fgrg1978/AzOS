#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/gate_out.py on a stand-in `make`: one gate per output directory, and the volumes rows share.
Run: python3 tests/host/gate-tools-tests/test_gate_out.py"""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
TOOL = REPO / "tools/gate/gate_out.py"
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_out  # noqa: E402

# Like make: an image is written when it is missing or older than a program or than the volume it is made from, and
# holds the configuration, the variables and what those hold.
MAKE = r"""#!/usr/bin/env python3
import os, sys, time
out = os.path.join(os.environ["AZOS_OUT"], "build")
base = {"disk-signed.img": "disk.img", "disk-sh.img": "disk-drvbase.img", "disk-aarch64-sh.img": "disk-aarch64-drvbase.img"}
variables = [w for w in sys.argv[1:] if not w.startswith("/")]
def build(path):
    name = os.path.basename(path)
    needs = [os.path.join(out, base[name])] if name in base else []
    for n in needs: build(n)
    folder = os.path.join(out, "aarch64") if "aarch64" in name else out
    needs += [os.path.join(folder, p) for p in os.listdir(folder) if p.endswith((".elf", ".sig"))]
    if os.path.exists(path) and all(os.stat(n).st_mtime_ns <= os.stat(path).st_mtime_ns for n in needs): return
    with open(os.environ["CALLS"], "a") as f: f.write(name + "\n")
    with open(path, "w") as f:
        f.write(open(os.environ["KCONFIG_CONFIG"]).read() + " ".join(variables) + "|" + "".join(open(n).read() for n in needs))
        f.flush()
        if os.environ.get("MAKE_DIES"): os.kill(os.getppid(), 9); os._exit(1)
        if os.environ.get("MAKE_FAILS"): sys.exit(2)
for w in sys.argv[1:]:
    if w.startswith("/"): build(w)
"""


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        work = self.work = Path(self.tmp.name)
        self.build = work / "out/build"  # out-dir-lint: ok (a scratch tree)
        for d in ("bin", "run", "out/build/aarch64"):
            (work / d).mkdir(parents=True)
        (work / "bin/make").write_text(MAKE)
        (work / "bin/make").chmod(0o755)
        (work / "config").write_text("A ")
        (self.build / "sh.elf").write_text("sh1 ")
        (self.build / "aarch64/sh.elf").write_text("arm1 ")
        self.env = {**os.environ, "AZOS_OUT": str(work / "out"), "KCONFIG_CONFIG": str(work / "config"),
                    "PATH": f"{work}/bin:{os.environ['PATH']}", "CALLS": str(work / "calls"), "CI_GATE_SRC": str(work / "run")}
        for name in ("CI_GATE_WAIT", "CI_DISK_LOCK_WAIT", "CI_DISK_LOCK_CANARY", "AZOS_OUT_HELD"):
            self.env.pop(name, None)

    def tool(self, *words, **env):
        words = [str(self.build / w) if w.endswith(".img") else w for w in words]
        return subprocess.run([sys.executable, "-B", str(TOOL), *words], env={**self.env, **env}, capture_output=True, text=True)

    def made(self):
        """The images written since the last call, in order."""
        calls = Path(self.env["CALLS"])
        names = calls.read_text().split() if calls.exists() else []
        calls.write_text("")
        return names

    def dirty(self, name):
        with open(self.build / name, "a") as f:
            f.write("BOOTED")


class SharedVolumes(Scratch):
    def test_a_copy_is_the_volume_as_built_and_one_make_serves_every_row_of_a_configuration(self):
        self.assertEqual(self.tool("take", "disk.img", "own-a.img").returncode, 0)
        self.dirty("disk.img")
        self.assertEqual(self.tool("take", "disk.img", "own-b.img").returncode, 0)
        self.assertEqual(self.made(), ["disk.img"])
        self.assertEqual((self.build / "own-a.img").read_text(), "A |sh1 ")
        self.assertEqual((self.build / "own-b.img").read_text(), "A |sh1 ")

    def test_a_volume_a_boot_wrote_to_is_put_back_and_not_made_again(self):
        self.tool("make", "disk-signed.img")
        self.assertEqual(self.made(), ["disk.img", "disk-signed.img"])
        built = (self.build / "disk-signed.img").read_text()
        self.dirty("disk.img")
        self.dirty("disk-signed.img")
        self.assertEqual(self.tool("make", "disk-signed.img").returncode, 0)
        self.assertEqual(self.made(), [])
        self.assertEqual((self.build / "disk-signed.img").read_text(), built)
        self.assertEqual((self.build / "disk.img").read_text(), "A |sh1 ")
        self.dirty("disk.img")
        self.assertEqual(self.tool("fresh", "disk.img").returncode, 0)
        self.assertEqual((self.build / "disk.img").read_text(), "A |sh1 ")

    def test_a_later_boot_of_one_group_finds_what_the_last_left_and_another_configuration_does_not(self):
        self.tool("ours", "disk.img")
        self.dirty("disk.img")
        self.assertEqual(self.tool("ours", "disk.img", "own.img").returncode, 0)
        self.assertEqual((self.build / "own.img").read_text(), "A |sh1 BOOTED")
        (self.work / "config").write_text("B ")
        self.assertEqual(self.tool("ours", "disk.img").returncode, 0)
        self.assertEqual((self.build / "disk.img").read_text(), "B |sh1 ")
        (self.build / "disk-a-gatekey.img").write_text("a helper's")
        self.assertEqual(self.tool("ours", "disk-a-gatekey.img", "own.img").returncode, 0)
        self.assertEqual((self.build / "own.img").read_text(), "a helper's")

    def test_what_a_boot_left_on_another_volume_stays(self):
        self.tool("make", "disk-a.img", "disk-b.img")
        self.dirty("disk-a.img")
        self.tool("make", "disk-b.img")
        self.assertTrue((self.build / "disk-a.img").read_text().endswith("BOOTED"))

    def test_another_configuration_never_gets_this_ones_volume(self):
        self.tool("take", "disk-sh.img", "own.img")
        self.made()
        (self.work / "config").write_text("B ")
        self.tool("take", "disk-sh.img", "own.img")
        self.assertEqual(self.made(), ["disk-drvbase.img", "disk-sh.img"])
        self.assertTrue((self.build / "own.img").read_text().startswith("B |"))
        self.tool("take", "disk-sh.img", "own.img", "TERMD_FEATURES=canary")
        self.assertIn("TERMD_FEATURES=canary", (self.build / "own.img").read_text())
        self.tool("take", "disk-sh.img", "own.img", "TERMD_FEATURES=")
        self.assertNotIn("canary", (self.build / "own.img").read_text())

    def test_a_volume_older_than_a_program_of_its_isa_is_made_again(self):
        self.tool("take", "disk.img", "own.img")
        self.tool("take", "disk-aarch64-sh.img", "arm.img")
        self.made()
        (self.build / "sh.elf").write_text("sh2 ")
        (self.build / "notes.txt").write_text("no program")
        self.tool("take", "disk-aarch64-sh.img", "arm.img")
        self.assertEqual(self.made(), [])
        self.tool("take", "disk.img", "own.img")
        self.assertEqual((self.build / "own.img").read_text(), "A |sh2 ")

    def test_a_volume_nobody_recorded_or_an_earlier_run_left_is_not_trusted(self):
        (self.build / "disk.img").write_text("by hand")
        (self.build / "disk-board-k1.img").write_text("the user's")
        self.tool("take", "disk.img", "own.img")
        self.assertEqual((self.build / "own.img").read_text(), "A |sh1 ")
        self.assertEqual((self.build / "disk-board-k1.img").read_text(), "the user's")
        (self.build / "sh.elf").write_text("sh2 ")
        self.tool("take", "disk.img", "own.img", CI_GATE_SRC="another run")
        self.assertEqual((self.build / "own.img").read_text(), "A |sh2 ")

    def test_a_run_asks_make_once_for_a_volume_whatever_the_last_run_left(self):
        self.tool("take", "disk.img", "own.img")
        (self.build / "policy.sig").write_text("sig2 ")
        self.tool("take", "disk.img", "own.img")
        self.assertNotIn("sig2", (self.build / "own.img").read_text())
        self.tool("take", "disk.img", "own.img", CI_GATE_SRC="another run")
        self.assertIn("sig2", (self.build / "own.img").read_text())

    def test_a_make_that_fails_or_dies_leaves_no_volume_to_boot(self):
        (self.build / "own.img").write_text("of an earlier run")
        self.assertNotEqual(self.tool("take", "disk.img", "own.img", MAKE_FAILS="1").returncode, 0)
        self.assertFalse((self.build / "disk.img").exists())
        self.assertFalse((self.build / "own.img").exists())
        self.tool("make", "disk.img")
        (self.build / "sh.elf").write_text("sh2 ")
        self.assertEqual(self.tool("make", "disk-signed.img", MAKE_DIES="1").returncode, -signal.SIGKILL)
        self.made()
        self.assertEqual(self.tool("take", "disk-signed.img", "own.img").returncode, 0)
        self.assertEqual(self.made(), ["disk.img", "disk-signed.img"])

    def test_the_volumes_an_image_is_made_from_are_read_from_the_makefile(self):
        names = {os.path.basename(p) for p in gate_out.with_bases(["/x/disk-lxthr.img"])}
        self.assertEqual(names, {"disk-lxthr.img", "disk-lxabi.img", "disk-sh.img", "disk-drvbase.img"})
        names = {os.path.basename(p) for p in gate_out.with_bases(["/x/disk-aarch64-badsig.img", "/x/disk-foo-signed.img"])}
        self.assertEqual(names, {"disk-aarch64-badsig.img", "disk-aarch64-signed.img", "disk-aarch64.img",
                                 "disk-foo-signed.img", "disk-foo.img"})


class OneGate(Scratch):
    def gate(self, run):
        """A stand-in gate that runs from <run> until it is killed."""
        source = self.work / run
        source.mkdir(exist_ok=True)
        gate = subprocess.Popen(["sleep", "300"])
        self.addCleanup(lambda: (gate.kill(), gate.wait()))
        return gate, source

    def hold(self, gate, source, **env):
        return self.tool("hold", str(gate.pid), CI_GATE_SRC=str(source), **env)

    def test_a_second_gate_is_refused_and_told_who_holds_the_directory(self):
        first, a = self.gate("ci_check.aaaaaa")
        second, b = self.gate("ci_check.bbbbbb")
        self.assertEqual(self.hold(first, a).returncode, 0)
        refused = self.hold(second, b)
        self.assertEqual(refused.returncode, 3)
        self.assertIn("pid %d (a gate)," % first.pid, refused.stdout)
        self.assertEqual(self.hold(second, b, AZOS_OUT=str(self.work / "other")).returncode, 0)

    def test_the_directory_is_free_when_the_gate_ends_or_is_killed(self):
        first, a = self.gate("ci_check.aaaaaa")
        self.hold(first, a)
        a.rmdir()
        second, b = self.gate("ci_check.bbbbbb")
        self.assertEqual(self.hold(second, b, CI_GATE_WAIT="5").returncode, 0)
        second.kill()
        second.wait()
        third, c = self.gate("ci_check.cccccc")
        start = time.monotonic()
        self.assertEqual(self.hold(third, c, CI_GATE_WAIT="10").returncode, 0)
        self.assertLess(time.monotonic() - start, 8)

    def test_a_job_a_killed_gate_left_still_holds_the_directory(self):
        first, a = self.gate("ci_check.aaaaaa")
        self.hold(first, a)
        job = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)", str(a / "ci_check.sh")])
        self.addCleanup(lambda: (job.kill(), job.wait()))
        first.kill()
        first.wait()
        time.sleep(1.5)
        second, b = self.gate("ci_check.bbbbbb")
        self.assertEqual(self.hold(second, b).returncode, 3)
        job.kill()
        job.wait()
        self.assertEqual(self.hold(second, b, CI_GATE_WAIT="10").returncode, 0)

    def process(self):
        p = subprocess.Popen(["sleep", "300"])
        self.addCleanup(lambda: (p.kill(), p.wait()))
        return p

    def by_hand(self, p, *how, **env):
        return self.tool("hold", str(p.pid), *how, CI_GATE_SRC="", **env).returncode

    def test_makes_go_together_and_never_beside_a_gate(self):
        first, second, gate = self.process(), self.process(), self.process()
        self.assertEqual(self.by_hand(first, "shared"), 0)
        self.assertEqual(self.by_hand(second, "shared"), 0)
        self.assertEqual(self.by_hand(gate), 3)
        for p in (first, second):
            self.assertEqual(self.by_hand(gate), 3)
            p.kill()
            p.wait()
        self.assertEqual(self.by_hand(gate), 0, "free at once when the last make ends")
        self.assertEqual(self.by_hand(self.process(), "shared"), 3)

    def test_what_the_holder_starts_takes_nothing_unless_a_make_starts_a_gate(self):
        gate, make = self.process(), self.process()
        out = self.env["AZOS_OUT"]
        self.assertEqual(self.by_hand(gate), 0)
        child = self.process()
        self.assertEqual(self.by_hand(child, AZOS_OUT_HELD=f"gate:{gate.pid}:{out}"), 0)
        self.assertEqual(self.by_hand(child, "shared", AZOS_OUT_HELD=f"gate:{gate.pid}:{out}"), 0)
        self.assertEqual(self.by_hand(child, AZOS_OUT_HELD=f"gate:{gate.pid}:{out}2"), 3, "another directory's holder")
        gate.kill()
        gate.wait()
        self.assertEqual(self.by_hand(make, "shared"), 0)
        self.assertEqual(self.by_hand(child, AZOS_OUT_HELD=f"shared:{make.pid}:{out}"), 3)
        self.assertEqual(self.by_hand(child, "shared", AZOS_OUT_HELD=f"shared:{make.pid}:{out}"), 0)

    def test_a_make_by_hand_is_refused_beside_a_gate_and_refuses_one(self):
        out, ready = self.work / "out", self.work / "ready"
        (self.work / "Makefile").write_text(
            f"AZOS_OUT := {out}\nSPACE_SAFE_GOALS := help\ninclude {REPO}/mk/lock.mk\n"
            "all build: ; @echo '$(AZOS_OUT_HELD)' && $(MAKE) -s inner\ninner: ; @echo inner\nhelp check0 print-A: ; @echo ran $@\n"
            f"wait: ; @echo x >{ready}; sleep 300\n")
        env = {k: v for k, v in self.env.items() if k not in ("CI_GATE_SRC", "MAKEFLAGS", "MAKELEVEL")}
        env["PATH"] = os.environ["PATH"]

        def make(*goals):
            return subprocess.run(["make", "-s", "-C", str(self.work), *goals], env=env, capture_output=True, text=True)

        built = make("build")
        self.assertRegex(built.stdout, r"^shared:\d+:%s\ninner\n$" % out, built.stderr)
        gate = self.process()
        self.assertEqual(self.by_hand(gate), 0)
        for goals in ((), ("build",)):
            refused = make(*goals)
            self.assertNotEqual(refused.returncode, 0, goals)
            self.assertIn("pid %d (a gate)" % gate.pid, refused.stderr)
            self.assertNotIn("inner", refused.stdout)
        for goal in ("help", "check0", "print-A"):
            self.assertEqual(make(goal).stdout, f"ran {goal}\n")
        self.assertIn("inner", make("-n", "build").stdout, "a dry run writes nothing")
        gate.kill()
        gate.wait()
        running = subprocess.Popen(["make", "-s", "-C", str(self.work), "wait"], env=env, start_new_session=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (os.killpg(running.pid, signal.SIGKILL), running.wait()))
        for _ in range(100):
            if ready.exists():
                break
            time.sleep(0.1)
        self.assertEqual(self.by_hand(self.process()), 3, "a gate beside a make that runs")

    def test_the_short_tests_and_make_take_the_directory_before_they_write_there(self):
        for script, first in (("tools/gate/gate_tier.sh", "seed_config config/"), ("tools/gate/check_fast.sh", "mkdir -p"),
                              ("tools/gate/ci_check.sh", 'mkdir -p "$AZOS_OUT')):
            text = (REPO / script).read_text()
            hold = text.index("gate_out.py hold $$ ||" if "ci_check" not in script else 'gate_out.py" hold $$ ||')
            self.assertLess(hold, text.index(first), script)
            self.assertLess(hold, text.index('export AZOS_OUT_HELD="gate:$$:$AZOS_OUT"'), script)
        makefile = (REPO / "Makefile").read_text()
        self.assertLess(makefile.index("include mk/vars.mk\ninclude mk/lock.mk"), makefile.index("include mk/userspace.mk"))
        unlocked = (REPO / "mk/lock.mk").read_text().replace("\\\n", " ").split("UNLOCKED_GOALS :=", 1)[1].splitlines()[0].split()
        lints = (REPO / "mk/lints.mk").read_text()
        for goal in ("ci", "check0", "check1", "check-compile", "check-contracts", "check-fast", "lint", "lint-touched"):
            self.assertIn(goal, unlocked, "its script would find the directory held by the make that runs it")
            self.assertRegex(lints, r"(?m)^%s:\n\t@env -u CARGO_TARGET_DIR bash tools/(gate|lint)/\w+\.sh" % goal)

    def test_the_gate_takes_the_directory_before_it_writes_there(self):
        script = (REPO / "tools/gate/ci_check.sh").read_text()
        hold = script.index('gate/gate_out.py" hold $$ || exit 2')
        self.assertLess(hold, script.index('mkdir -p "$AZOS_OUT'))
        self.assertLess(hold, script.index('rm -rf "$PAR_DIR"'))


if __name__ == "__main__":
    unittest.main()
