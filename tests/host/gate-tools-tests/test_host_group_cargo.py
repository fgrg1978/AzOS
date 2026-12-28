#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""host_group_cargo (tools/gate/ci/area/gate-rows.sh): the rows of one group of options build their test binaries
once per run, each row runs them with its own filters and gets its own output and status.
Run: python3 tests/host/gate-tools-tests/test_host_group_cargo.py"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PIECE = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
POOL = (REPO / "tools/gate/rows/actuation-domains.sh").read_text()


def fn(name, text=PIECE):
    return re.search(r"^%s\(\) \{.*?^\}\n" % name, text, re.S | re.M).group(0)


BIN = """#!/bin/sh
echo "$0 ran: $*"
case "$*" in *red*) echo "test result: FAILED. 0 passed; 1 failed"; exit 101 ;; esac
echo "test result: ok. $# passed; 0 failed"
"""

# host_cargo stands for cargo: it counts its starts and says where the binaries are, as `cargo test --no-run` does.
STUBS = r"""
host_cargo() {
    echo "$*" >>"$T/cargo.calls"
    sleep "${STUB_SLOW:-0}"
    printf -v "$1" '%s' "$(cat "$T/cargo.out")"
    return "$(cat "$T/cargo.rc")"
}
"""


class Group(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        for d in ("par", "pg", "suite"):
            (self.t / d).mkdir()
        for name in ("bin1", "suite/bin2"):
            (self.t / name).write_text(BIN)
            os.chmod(self.t / name, 0o755)
        self.cargo("   Compiling x\n     Executable unittests src/lib.rs (%s/bin1)\n" % self.t)

    def tearDown(self):
        self.tmp.cleanup()

    def cargo(self, out, rc=0):
        (self.t / "cargo.out").write_text(out)
        (self.t / "cargo.rc").write_text(str(rc))

    def run_rows(self, script, **env):
        lib = (STUBS + (REPO / "tools/gate/gate_pgroup.sh").read_text() + fn("host_group_cargo")
               + 'PAR_DIR="$T/par" GATE_PGROUP_DIR="$T/pg"\n')
        e = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "T": str(self.t)}
        e.update(env)
        out =subprocess.run(["bash", "-c", "set -uo pipefail\n" + lib + script], text=True, capture_output=True,
                             env=e, stdin=subprocess.DEVNULL, timeout=60)
        return out

    def calls(self):
        p = self.t / "cargo.calls"
        return p.read_text().splitlines() if p.exists() else []

    def test_one_build_for_rows_run_together(self):
        out = self.run_rows('for f in a b c; do (host_group_cargo o g "$T/suite" "$f" "$f-2"; echo "rc=$? $o") >"$T/$f.out" & done; wait; '
                            'cat "$T/a.out" "$T/b.out" "$T/c.out"',
                            STUB_SLOW="1")
        self.assertEqual(self.calls(), ["__out %s/suite test --release --no-run" % self.t], out.stderr)
        for f in ("a", "b", "c"):
            self.assertIn("bin1 ran: %s %s-2\ntest result: ok. 2 passed; 0 failed" % (f, f), out.stdout)
        self.assertEqual(out.stdout.count("rc=0 "), 3)

    def test_each_group_builds_once(self):
        out = self.run_rows('host_group_cargo o g "$T/suite" a; host_group_cargo o g "$T/suite" b; '
                            'host_group_cargo o h "$T/suite" c; echo "$o"')
        self.assertEqual(len(self.calls()), 2, out.stderr)
        self.assertIn("bin1 ran: c", out.stdout)

    def test_a_row_gets_its_own_status(self):
        out = self.run_rows('host_group_cargo o g "$T/suite" red; echo "rc=$?"; host_group_cargo o g "$T/suite" fine; '
                            'echo "rc=$? $o"')
        self.assertIn("rc=101", out.stdout)
        self.assertIn("rc=0 ", out.stdout)
        self.assertIn("bin1 ran: fine", out.stdout)

    def test_every_binary_runs_and_a_relative_one_is_the_suites(self):
        self.cargo("  Executable unittests src/lib.rs (%s/bin1)\n  Executable tests/x.rs (bin2)\n" % self.t)
        out = self.run_rows('host_group_cargo o g "$T/suite" a; echo "rc=$?"; echo "$o"')
        self.assertIn("rc=0", out.stdout)
        self.assertIn("/bin1 ran: a", out.stdout)
        self.assertIn("suite/bin2 ran: a", out.stdout)

    def test_a_failed_build_fails_every_row_with_its_output(self):
        self.cargo("error[E0425]: cannot find value\n", rc=101)
        out = self.run_rows('for f in a b; do host_group_cargo o g "$T/suite" "$f"; echo "rc=$? $o"; done')
        self.assertEqual(out.stdout.count("rc=101 error[E0425]"), 2, out.stdout)
        self.assertEqual(len(self.calls()), 1)

    def test_no_binary_in_the_output_is_a_failure(self):
        self.cargo("   Finished release\n")
        out = self.run_rows('host_group_cargo o g "$T/suite" a; echo "rc=$? $o"')
        self.assertIn("rc=1 ", out.stdout)
        self.assertIn("no test binary", out.stdout)

    def test_a_build_that_never_ends_is_a_failure(self):
        (self.t / "par/host-groups/g").mkdir(parents=True)
        out = self.run_rows('host_group_cargo o g "$T/suite" a; echo "rc=$? $o"', HOST_GROUP_WAIT="1")
        self.assertIn("rc=1 host_group_cargo: the g build never ended", out.stdout, out.stderr)
        self.assertEqual(self.calls(), [])


class PoolRows(unittest.TestCase):
    def test_the_pool_rows_share_one_build(self):
        body = fn("zpool_host_row", POOL)
        self.assertIn("host_group_cargo out zpool", body)
        self.assertNotIn("host_cargo ", body)
        self.assertIn('test result: ok\\. $# passed; 0 failed', body)


if __name__ == "__main__":
    unittest.main()
