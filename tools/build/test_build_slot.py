#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Canaries of tools/build/build_slot.py: slots honoured, land before agent before l1, the land reserve, the load cap, a slot
freed by any kind of death.

No test decides on elapsed time: a job says it started by creating a file, and a job that waits says so on stderr."""
import fcntl
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SLOT = os.path.join(HERE, "build_slot.sh")
BUILDQ = os.path.join(HERE, "..", "dev", "buildq")
NO_CAP = {"BUILD_SLOT_LOAD_MAX_AGENT": "1e9", "BUILD_SLOT_LOAD_MAX_L1": "1e9"}
sys.path.insert(0, HERE)
import build_slot  # noqa: E402

HANG_GUARD = 60
NICE_MAX = 19
NICE_OF = [sys.executable, "-c", "import os; print(os.getpriority(os.PRIO_PROCESS, 0))"]


def until(cond):
    for _ in range(HANG_GUARD * 20):
        if cond():
            return True
        subprocess.run(["sleep", "0.05"])
    return False


class Slots(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.t = self.tmp.name
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("BUILD_SLOT", "BUILDQ", "CARGO_BUILD"))}
        self.env.update(BUILD_SLOT_DIR=os.path.join(self.t, "q"), BUILD_SLOT_SLOTS="2", BUILD_SLOT_CORES="10", **NO_CAP)
        self.procs = []
        self.addCleanup(self.reap)

    def reap(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()
            p.stderr.close()
        for name in os.listdir(self.t):
            if name.startswith("pid."):
                try:
                    with open(os.path.join(self.t, name)) as f:
                        os.kill(int(f.read()), signal.SIGKILL)
                except (OSError, ValueError):
                    pass

    def own_environ(self):
        """This process sees exactly self.env: a slot the caller already holds (BUILD_SLOT_HELD) would make hold() take none."""
        patch = mock.patch.dict(os.environ, self.env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def path(self, name):
        return os.path.join(self.t, name)

    def started(self, name):
        return os.path.exists(self.path("started." + name))

    def release(self, name):
        open(self.path("go." + name), "w").close()

    def job(self, cls, name, **env):
        """A job that notes it started and its pid, then waits for the go file."""
        script = 'echo $$ > "$1/pid.$2"; touch "$1/started.$2"; until [ -e "$1/go.$2" ]; do sleep 0.05; done'
        p = subprocess.Popen(["bash", SLOT, cls, "sh", "-c", script, "x", self.t, name], env=dict(self.env, **env),
                             stderr=subprocess.PIPE, text=True)
        self.procs.append(p)
        return p

    def waits(self, p):
        return "waits" in p.stderr.readline() if p.stderr else False

    def run_slot(self, *argv, **env):
        return subprocess.run(["bash", SLOT, *argv], env=dict(self.env, BUILD_SLOT_QUIET="1", **env), capture_output=True, text=True,
                              timeout=HANG_GUARD)

    def fill(self, *names):
        for n in names:
            self.job("agent", n)
        for n in names:
            self.assertTrue(until(lambda n=n: self.started(n)), n + " never started")

    def test_two_slots_honoured(self):
        self.fill("a", "b")
        c = self.job("agent", "c")
        self.assertTrue(self.waits(c), "the third job did not say it waits")
        self.assertFalse(self.started("c"))
        self.release("a")
        self.assertTrue(until(lambda: self.started("c")), "the third job never took the slot a freed")

    def test_third_job_runs_after_both_end(self):
        self.fill("a", "b")
        self.release("a")
        self.release("b")
        self.assertTrue(until(lambda: all(p.poll() == 0 for p in self.procs)))
        self.assertEqual(self.run_slot("agent", "true").returncode, 0)

    def test_land_before_agent(self):
        self.fill("a", "b")
        agents = [self.job("agent", "x%d" % i, BUILD_SLOT_POLL_S="0.05") for i in range(3)]
        for p in agents:
            self.assertTrue(self.waits(p))
        land = self.job("land", "l", BUILD_SLOT_POLL_S="0.3")
        self.assertTrue(self.waits(land))
        self.assertTrue(until(lambda: any(f.startswith("wait-land.") for f in os.listdir(os.path.join(self.t, "q")))))
        self.release("a")
        self.assertTrue(until(lambda: self.started("l")), "the landing job did not get the freed slot")
        self.assertFalse(any(self.started("x%d" % i) for i in range(3)), "an agent took the slot before the landing job")
        self.release("l")
        self.assertTrue(until(lambda: any(self.started("x%d" % i) for i in range(3))), "agents never ran after the landing job")

    def test_agent_yields_to_a_held_wait_lock(self):
        q = os.path.join(self.t, "q")
        os.makedirs(q)
        with open(os.path.join(q, "wait-land.1"), "w") as w:
            fcntl.flock(w, fcntl.LOCK_EX)
            a = self.job("agent", "a", BUILD_SLOT_POLL_S="0.05")
            self.assertTrue(self.waits(a), "an agent took a free slot while a landing job waited")
            self.assertFalse(self.started("a"))
            os.unlink(os.path.join(q, "wait-land.1"))
        self.assertTrue(until(lambda: self.started("a")), "the agent never ran once the landing job stopped waiting")

    def test_dead_landing_waiter_does_not_block(self):
        q = os.path.join(self.t, "q")
        os.makedirs(q)
        stale = os.path.join(q, "wait-land.999999")
        open(stale, "w").close()
        os.utime(stale, (1, 1))
        a = self.job("agent", "a")
        self.assertTrue(until(lambda: self.started("a")), "a wait-land file nobody holds blocked an agent")
        self.assertFalse(os.path.exists(stale))
        self.assertIsNotNone(a)

    def test_sigkill_frees_the_slot(self):
        self.fill("a", "b")
        c = self.job("agent", "c")
        self.assertTrue(self.waits(c))
        self.procs[0].kill()
        self.assertTrue(until(lambda: self.started("c")), "the slot of a killed holder was never freed")

    def test_sigterm_frees_the_slot_and_stops_the_job(self):
        self.fill("a", "b")
        c = self.job("agent", "c")
        self.assertTrue(self.waits(c))
        with open(self.path("pid.a")) as f:
            pid = int(f.read())
        self.procs[0].terminate()
        self.assertTrue(until(lambda: self.started("c")), "the slot of a terminated holder was never freed")
        self.assertTrue(until(lambda: self.procs[0].poll() is not None))
        self.assertTrue(until(lambda: not alive(pid)), "the job outlived its terminated slot")

    def test_environment_and_status(self):
        r = self.run_slot("agent", "sh", "-c", "echo $CARGO_BUILD_JOBS $BUILD_SLOT_HELD $BUILDQ_HELD")
        self.assertEqual(r.stdout.split(), ["5", "1", "1"])
        r = self.run_slot("land", "sh", "-c", "echo $CARGO_BUILD_JOBS", BUILD_SLOT_CORES="8")
        self.assertEqual(r.stdout.split(), ["4"])
        self.assertEqual(self.run_slot("agent", "sh", "-c", "exit 7").returncode, 7)
        self.assertEqual(self.run_slot("agent", "sh", "-c", "kill -9 $$").returncode, 137)

    def nice_of(self, run):
        """(nice the job printed, nice of this process before and after the run): the host lowers running gates from outside, and
        os.nice(0) is a read then a write that the kernel refuses (EPERM) after such a lowering or at nice 20, so it only reads."""
        before = os.getpriority(os.PRIO_PROCESS, 0)
        got = int(run().stdout)
        return got, before, os.getpriority(os.PRIO_PROCESS, 0)

    def assert_nice(self, got, low, high, offset):
        """A job is `offset` above its parent, capped at NICE_MAX, and never below its parent (a host can put one at 20)."""
        want = lambda parent: max(parent, min(NICE_MAX, parent + offset))
        self.assertTrue(want(low) <= got <= want(high), (got, low, high, offset))

    def test_agent_is_niced_and_land_is_not(self):
        got, low, high = self.nice_of(lambda: self.run_slot("agent", *NICE_OF))
        self.assert_nice(got, low, high, 10)
        got, low, high = self.nice_of(lambda: self.run_slot("land", *NICE_OF))
        self.assert_nice(got, low, high, 0)

    def test_jobs_start_under_a_parent_at_nice_20(self):
        for cls in ("agent", "l1"):
            r = subprocess.run(["bash", SLOT, cls, *NICE_OF], env=dict(self.env, BUILD_SLOT_QUIET="1"), capture_output=True,
                               text=True, timeout=HANG_GUARD, preexec_fn=lambda: os.setpriority(os.PRIO_PROCESS, 0, 20))
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "20"), r.stderr)

    def test_l1_runs_at_nice_19_through_buildq(self):
        def ni(cls):
            return lambda: subprocess.run(["bash", BUILDQ, *NICE_OF], env=dict(self.env, BUILDQ_CLASS=cls),
                                          capture_output=True, text=True, timeout=HANG_GUARD)
        got, low, high = self.nice_of(ni("l1"))
        self.assert_nice(got, low, high, NICE_MAX)
        got, low, high = self.nice_of(ni("land"))
        self.assert_nice(got, low, high, 0)
        got, low, high = self.nice_of(ni("other"))
        self.assert_nice(got, low, high, 10)

    def test_agent_waiter_file_lives_while_it_waits(self):
        self.job("land", "a", BUILD_SLOT_SLOTS="1")
        self.assertTrue(until(lambda: self.started("a")))
        q = os.path.join(self.t, "q")
        agent = self.job("agent", "b", BUILD_SLOT_SLOTS="1")
        l1 = self.job("l1", "c", BUILD_SLOT_SLOTS="1")
        self.assertTrue(self.waits(agent) and self.waits(l1))
        files = lambda: [f for f in os.listdir(q) if f.startswith("wait-")]
        self.assertTrue(until(lambda: files() == ["wait-agent.%d" % agent.pid]), files())
        self.assertTrue(build_slot.waiting(q, "agent"))
        self.release("a")
        self.assertTrue(until(lambda: self.started("b")), "the waiting agent never ran")
        self.assertFalse(self.started("c"), "l1 took the slot an agent waited for")
        self.assertEqual(files(), [])
        self.release("b")
        self.assertTrue(until(lambda: self.started("c")), "l1 never ran once the host was idle")

    def test_nested_call_takes_no_second_slot(self):
        r = self.run_slot("agent", "bash", SLOT, "agent", "echo", "inner", BUILD_SLOT_SLOTS="1")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "inner"))

    def test_directory_that_cannot_be_made_runs_the_command(self):
        open(self.path("file"), "w").close()
        r = self.run_slot("agent", "sh", "-c", "exit 5", BUILD_SLOT_DIR=self.path("file/q"))
        self.assertEqual(r.returncode, 5)

    def test_status_names_the_holder(self):
        self.fill("a")
        out = self.run_slot("--status").stdout
        self.assertIn('"class": "agent"', out)
        self.assertIn("slot.1 free", out)

    def test_python_hold(self):
        self.own_environ()
        with build_slot.hold("land", "t"):
            self.assertEqual(os.environ["CARGO_BUILD_JOBS"], "5")
            with build_slot.hold("land", "inner"):
                pass
            with open(os.path.join(self.t, "q", "waits.tsv")) as f:
                rows = f.readlines()
            self.assertEqual(len(rows), 1)
            self.assertIn("slot.1", rows[0])
        self.assertNotIn("BUILD_SLOT_HELD", os.environ)
        self.assertNotIn("CARGO_BUILD_JOBS", os.environ)
        self.assertEqual(self.run_slot("agent", "true").returncode, 0)


    def test_threads_share_one_slot_until_the_last_leaves(self):
        import threading
        self.own_environ()
        first_in, second_in, first_out, release = (threading.Event() for _ in range(4))

        def locked():
            fd = build_slot.try_lock(os.path.join(self.t, "q", "slot.1"))
            if fd is not None:
                os.close(fd)
            return fd is None

        def first():
            with build_slot.hold("land", "a"):
                first_in.set()
                second_in.wait()
            first_out.set()

        def second():
            first_in.wait()
            with build_slot.hold("land", "b"):
                second_in.set()
                first_out.wait()
                self.assertTrue(locked(), "the slot was dropped while a thread still held it")
                release.set()

        ts = [threading.Thread(target=first), threading.Thread(target=second)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(HANG_GUARD)
        self.assertTrue(release.is_set())
        self.assertFalse(locked(), "the slot was kept after the last thread left")
        with open(os.path.join(self.t, "q", "waits.tsv")) as f:
            self.assertEqual(len(f.readlines()), 1)


class Policy(unittest.TestCase):
    """Which slot take() grants, with real flocks in a temporary directory and three slots."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        env = {k: v for k, v in os.environ.items() if not k.startswith(("BUILD_SLOT", "BUILDQ"))}
        env.update(BUILD_SLOT_SLOTS="3")
        for p in (mock.patch.dict(os.environ, env, clear=True), mock.patch.object(build_slot.os, "getloadavg", lambda: (1.0, 1.0, 1.0))):
            p.start()
            self.addCleanup(p.stop)

    def take(self, cls):
        got = build_slot.take(self.d, cls, "t")
        if got is None:
            return None
        self.addCleanup(os.close, got[0])
        return got[1]

    def waiter(self, cls):
        f = open(os.path.join(self.d, "wait-%s.1" % cls), "w")
        self.addCleanup(f.close)
        fcntl.flock(f, fcntl.LOCK_EX)

    def load(self, value):
        p = mock.patch.object(build_slot.os, "getloadavg", value)
        p.start()
        self.addCleanup(p.stop)

    def test_land_takes_slot_1_first_and_agent_the_top(self):
        self.assertEqual(self.take("land"), 1)
        self.assertEqual(self.take("agent"), 3)
        self.assertEqual(self.take("land"), 2)

    def test_agent_leaves_the_reserve_to_a_waiting_landing_job(self):
        self.assertEqual(self.take("land"), 1)
        self.assertEqual(self.take("agent"), 3)
        self.waiter("land")
        self.assertIsNone(self.take("agent"), "an agent took reserved slot 2 while a landing job waited")
        self.assertIsNone(self.take("l1"))
        self.assertEqual(self.take("land"), 2)

    def test_agent_takes_the_slot_above_the_reserve_while_land_waits(self):
        self.assertEqual((self.take("land"), self.take("land")), (1, 2))
        self.waiter("land")
        self.assertEqual(self.take("agent"), 3)

    def test_reserve_follows_its_variable(self):
        self.assertEqual(self.take("agent"), 3)
        self.waiter("land")
        os.environ["BUILD_SLOT_LAND_RESERVE"] = "1"
        self.assertEqual(self.take("agent"), 2)

    def test_agent_takes_low_slots_when_no_landing_job_waits(self):
        self.assertEqual([self.take("agent") for _ in range(3)], [3, 2, 1])
        self.assertIsNone(self.take("land"))

    def test_l1_only_on_an_idle_host(self):
        self.waiter("agent")
        self.assertIsNone(self.take("l1"), "l1 took a slot while an agent waited")
        self.assertEqual(self.take("agent"), 3)

    def test_l1_takes_a_slot_when_nobody_waits(self):
        self.assertEqual(self.take("l1"), 3)

    def test_three_slots_by_default(self):
        del os.environ["BUILD_SLOT_SLOTS"]
        self.assertEqual([self.take("agent") for _ in range(4)], [3, 2, 1, None])

    def test_load_cap_blocks_agent_and_l1_never_land(self):
        self.load(lambda: (25.0, 0.0, 0.0))
        self.assertIsNone(self.take("agent"))
        self.assertIsNone(self.take("l1"))
        self.assertEqual(self.take("land"), 1)
        self.load(lambda: (15.0, 0.0, 0.0))
        self.assertIsNone(self.take("l1"), "l1 ran above its own cap")
        self.assertEqual(self.take("agent"), 3)
        os.environ["BUILD_SLOT_LOAD_MAX_AGENT"] = "14"
        self.assertIsNone(self.take("agent"), "the agent cap ignored its variable")

    def test_unreadable_load_is_no_cap(self):
        def boom():
            raise OSError("no load")
        self.load(boom)
        self.assertEqual(self.take("l1"), 3)


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


if __name__ == "__main__":
    unittest.main(verbosity=0)
