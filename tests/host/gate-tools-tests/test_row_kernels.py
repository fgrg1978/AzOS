#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A CI_TIER=rows run has the image table of every kernel its rows build, for each ISA, and an x86_64
row whose kernel did not build says why.
Run: python3 tests/host/gate-tools-tests/test_row_kernels.py"""
import contextlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import azos_tools  # noqa: E402
import gate_rows  # noqa: E402
import row_kernels  # noqa: E402

TEXT = azos_tools.gate_text()
SHIPPED = gate_rows.rows(TEXT)
FNS = row_kernels.functions(TEXT, gate_rows.functions(TEXT))
TOY = '''
kbuild() {
    echo riscv64
}
a64_kbuild() {
    echo aarch64
}
x86_kbuild() {
    make x86_64 X86_64_SELECT="$1"
}
ternary_row() {
    local isa="$2"
    [ "$isa" = rv ] && kbuild "qemu" || a64_kbuild "qemu"
}
if_row() {
    local isa="$2"
    if [ "$isa" = rv ]; then kbuild "$3" || return; fi
    if [ "$isa" = rv ]; then
        echo volume
    elif [ "$isa" = arm ]; then
        a64_kbuild "$3"
    else
        x86_kbuild "$3"
    fi
}
case_row() {
    case "$2" in
        rv) kbuild "qemu" ;;
        arm|aarch64) a64_kbuild "qemu" ;;
        *) x86_kbuild "" ;;
    esac
}
cargo_row() {
    if [ "$2" = rv ]; then
        "$CARGO" build --release --select "qemu"
    else
        env -u RUSTFLAGS "$CARGO" build --release \\
            --target aarch64-unknown-none-softfloat -p azos_kernel --select "qemu"
    fi
}
always_rv_row() {
    kbuild "qemu"
}
other_isa_row() {
    if_row "$1" rv "qemu"
}
wrapped_row() { TAG=x if_row "$@"; }
crate_row() {
    "$CARGO" build --release -p azos_topology --target "$3"
}
'''
ROWS = '''
par "t (rv)" ternary_row "t (rv)" rv
par "t (arm)" ternary_row "t (arm)" arm
par "i (rv)" if_row "i (rv)" rv "fence-arm-canary"
par "i (arm)" if_row "i (arm)" arm "qemu"
par "i (x86)" if_row "i (x86)" x86 "qemu"
par "c (rv)" case_row "c (rv)" rv
par "c (arm)" case_row "c (arm)" arm
par "c (x86)" case_row "c (x86)" x86
par "g (rv)" cargo_row "g (rv)" rv
par "g (arm)" cargo_row "g (arm)" arm
par "w (arm)" wrapped_row "w (arm)" arm "qemu"
par "k (arm)" crate_row "k (arm)" arm thumbv7
par "bad: riscv64 kernel (arm)" always_rv_row "bad: riscv64 kernel (arm)"
par "bad: called for rv (x86)" other_isa_row "bad: called for rv (x86)"
par -h "host (arm)" case_row "host (arm)" arm
par -h "host suite" crate_row "host suite" x
'''


def toy(isa_of=gate_rows.isa_of):
    text = TOY + ROWS
    return gate_rows.rows(text), row_kernels.functions(text, gate_rows.functions(text)), isa_of


def shell_function(piece, name):
    text = (REPO / "tools/gate/ci" / piece).read_text()
    return re.search(r"^( *)" + name + r"\(\) \{.*?^\1\}\n", text, re.S | re.M).group(0)


def bash(script, env=None):
    base = {"PATH": "/usr/bin:/bin:" + str(Path(shutil.which("python3")).parent)}
    return subprocess.run(["bash", "-c", script], env={**base, **(env or {})}, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


class Reader(unittest.TestCase):
    def tables(self, *keys):
        return row_kernels.tables(keys, *toy())

    def test_each_isa_of_a_shared_row_function_needs_its_own_table_alone(self):
        for row in "tic":
            for isa in ("rv", "arm") + (() if row == "t" else ("x86",)):
                self.assertEqual(self.tables("%s (%s)" % (row, isa)), {isa}, "%s (%s)" % (row, isa))

    def test_a_cargo_call_and_a_one_line_wrapper_are_read(self):
        self.assertEqual(self.tables("g (rv)"), {"rv"})
        self.assertEqual(self.tables("g (arm)"), {"arm"})
        rows, fns, _ = toy()
        w = next(r for r in rows if r["key"] == "w (arm)")
        self.assertEqual(row_kernels.Reader(fns).of_row(w, "arm"), {"arm"})

    def test_a_run_has_the_table_of_a_kernel_the_row_does_not_declare(self):
        self.assertEqual(self.tables("bad: riscv64 kernel (arm)"), {"arm", "rv"})
        self.assertEqual(self.tables("bad: called for rv (x86)"), {"x86", "rv"})

    def test_a_host_job_has_the_riscv64_table_and_that_of_the_kernel_it_builds(self):
        self.assertEqual(self.tables("host suite"), {"rv"})
        self.assertEqual(self.tables("host (arm)"), {"rv", "arm"})

    def test_a_key_no_par_call_names_has_both(self):
        self.assertEqual(self.tables("a lint"), {"rv", "arm"})

    def test_a_key_no_par_call_names_has_the_table_of_the_isa_in_its_label(self):
        self.assertEqual(self.tables("aarch64 file mapping: revoke ends it"), {"arm"})
        self.assertEqual(self.tables("x86_64: make check"), {"x86"})
        self.assertEqual(self.tables("vf2: aarch64 and riscv64 agree"), {"rv", "arm"})

    def test_undeclared_names_only_the_rows_that_build_another_isa(self):
        self.assertEqual(row_kernels.undeclared(*toy()),
                         [("bad: riscv64 kernel (arm)", "arm", "rv"), ("bad: called for rv (x86)", "x86", "rv")])

    def test_an_isa_read_from_a_feature_name_is_found(self):
        def by_word(r):  # `fence-arm-canary` is a riscv64 row's feature
            return "arm" if re.search(r"\barm\b", " ".join([r["key"]] + r["args"])) else gate_rows.isa_of(r)
        self.assertIn(("i (rv)", "arm", "rv"), row_kernels.undeclared(*toy(by_word)))


class Gate(unittest.TestCase):
    def test_every_shipped_row_declares_the_isa_whose_kernel_it_builds(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = gate_rows.check_kernels(TEXT)
        self.assertEqual((rc, out.getvalue()), (0, ""))
        self.assertIn("| check_kernels()", (REPO / "tools/gate/gate_rows.py").read_text())

    def test_the_reader_sees_the_kernels_of_each_isa(self):
        reader, seen = row_kernels.Reader(FNS), dict.fromkeys(("rv", "arm", "x86"), 0)
        for r in SHIPPED:
            if "-h" not in r["flags"]:
                for isa in reader.of_row(r, gate_rows.isa_of(r)):
                    seen[isa] += 1
        self.assertTrue(all(n >= 200 for n in seen.values()), seen)

    def test_rows_that_lacked_their_table(self):
        for key, want in (("geofence: no-fence canary (rv)", ["rv"]), ("lat: riscv64 periodic-arm canary", ["rv"]),
                          ("foreign off: Linux without the family (arm)", ["arm", "rv"])):
            self.assertEqual(sorted(row_kernels.tables([key], SHIPPED, FNS, gate_rows.isa_of)), want, key)

    def test_the_gate_makes_the_tables_the_rows_need(self):
        fn = shell_function("area/gate-rows.sh", "ci_table_wanted")
        for tier, need, isa, want in (("rows", "x86", "rv", 1), ("rows", "rv x86", "rv", 0), ("rows", "arm", "rv", 1),
                                      ("rows", "arm", "arm", 0), ("full", "", "arm", 0)):
            r = bash(fn + 'ci_table_wanted "$1"; echo $?'.replace("$1", isa), {"CI_TIER": tier, "CI_ROWS_TABLES": need})
            self.assertEqual(r.stdout.strip(), str(want), (tier, need, isa))
        template = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
        self.assertRegex(template, r'CI_ROWS_TABLES="\$\(printf .*gate_rows\.py" --tables\)"')
        for isa, table in (("rv", "image_hashes.rs"), ("arm", "image_hashes_aarch64.rs")):
            self.assertRegex(template, r'if ! ci_table_wanted %s; then\n    ci_table_dropped "\$AZOS_OUT/build/%s"' % (isa, re.escape(table)))


class X86Build(unittest.TestCase):
    def build(self, make):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "make").write_text("#!/bin/sh\n" + make)
            Path(d, "make").chmod(0o755)
            Path(d, "build").mkdir()  # out-dir-lint: ok (a scratch tree)
            pieces = [shell_function("ci_check.sh.in", "x86_kbuild"), shell_function("area/gate-core.sh", "x86_cell"),
                      *(shell_function("area/gate-ledger.sh", f) for f in ("ok", "bad", "ci_fail_note", "logged"))]
            script = ("PASS=0; FAIL=0; par_shared() { :; }; gate_defc() { echo generic; }; ci_console_judge() { :; }\n"
                      "ci_console_drop() { :; }; ci_time_row() { :; }\n" + "\n".join(pieces) +
                      '\nx86_kbuild "" "$AZOS_OUT/k" && ok || { bad; echo "      did not build"; }; bad\n'
                      '[ -f "$AZOS_OUT/k" ] && echo KERNEL; [ -f "$AZOS_OUT/build-setup.log" ] && echo LOG; exit 0')
            r = bash(script, {"AZOS_OUT": d, "CI_LOG_DIR": d, "GATE_CELLS": d, "PATH": d + ":/usr/bin:/bin"})
        return r.stdout

    def test_a_failed_build_shows_the_compiler_error_once(self):
        out = self.build("echo Compiling; echo \"error: couldn't read image_hashes_x86_64.rs\"; exit 2\n")
        self.assertRegex(out, r"^FAIL\n      build failed \(exit 2\): make x86_64 .*\n      \| error: couldn't read image_hashes_x86_64.rs\n"
                              r"      build log: .*/build-setup\.log\n      did not build\nFAIL\nLOG\n$")
        self.assertNotIn("Compiling", out)

    def test_a_failed_make_goal_shows_makes_line(self):
        self.assertIn("make: *** [mk/images.mk:1055: x] Error 1", self.build("echo 'make: *** [mk/images.mk:1055: x] Error 1'; exit 2\n"))

    def test_a_built_kernel_leaves_no_note(self):
        self.assertEqual(self.build('echo elf >"$AZOS_OUT/build/kernel-x86_64.elf"\n'), "ok\nFAIL\nKERNEL\nLOG\n")


if __name__ == "__main__":
    unittest.main()
