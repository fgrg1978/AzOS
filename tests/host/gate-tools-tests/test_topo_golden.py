#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/lint/topo_golden.py: a build that emits nothing is an error, and what it builds is every row of the gate."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
sys.path[:0] = [os.path.join(REPO, "tools/lib"), os.path.join(REPO, "tools/lint"), os.path.join(REPO, "tools/build")]
import topo_golden as tg  # noqa: E402

# Stands for the emitter's build: like the topology crate's build script, it needs AZOS_OUT.
EMITTER = """#!/bin/sh
if [ -z "$AZOS_OUT" ]; then
    printf '%s\\n' 'error: failed to run a build script' "thread 'main' panicked at build.rs:169:5:" 'builtin-images needs AZOS_OUT' 'note: a hint' >&2
    exit 101
fi
while [ "$1" != -- ]; do shift; done
printf caps >"$2"; printf sched >"$3"
"""


def row(isa, blob, select="qemu"):
    return tg.digest_row(isa, "generic", select, ["dev-key"], blob, blob)


def settle(rows, update, table, refused=(), only=None):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        return tg.settle(rows, refused, update, only, table), out.getvalue()


class TopoGolden(unittest.TestCase):
    def test_a_missing_row_is_an_error(self):
        good = [row(isa, b"x") for isa in tg.ISAS]
        with tempfile.TemporaryDirectory() as d:
            table = os.path.join(d, "golden.tsv")
            self.assertEqual(settle(good, True, table)[0], 0)
            self.assertEqual(settle(good, False, table)[0], 0)
            with open(table, "rb") as fh:
                written = fh.read()
            changed = [row(isa, b"y") for isa in tg.ISAS]
            broken = [(changed[1:], (), None, f"{tg.ISAS[0]} has no row"), ([], (), "riscv65", "--only riscv65 names no row"),
                      (changed, ("riscv64/lx/odd: no such option",), None, "riscv64/lx/odd: no such option (not a row)")]
            broken += [(changed + [row(isa, None, "odd")], (), None, f"{isa}/generic/odd did not emit") for isa in tg.ISAS]
            broken += [([row("riscv64", None)], (), "riscv64", "riscv64/generic/qemu did not emit")]
            for rows, refused, only, word in broken:
                for update in (True, False):
                    with self.subTest(word=word, update=update):
                        code, out = settle(rows, update, table, refused, only)
                        self.assertEqual(code, 1, out)
                        self.assertIn(word, out)
                        with open(table, "rb") as fh:
                            self.assertEqual(fh.read(), written, "the table was written from a broken build")
            self.assertEqual(settle([row("riscv64", b"y")], True, table, only="riscv64")[0], 0)
            self.assertEqual(len(tg.read_table(table)), len(tg.ISAS), "one part is written and the rest kept")

    def test_a_refused_build_is_said(self):
        for only, want in ((None, 1), ("riscv64", 1), ("x86_64", 0)):
            m = tg.Matrix.__new__(tg.Matrix)
            m.only, m.refused, m.robot, m.linux, m.cells = only, [], set(), set(), {}
            m.add_gate("riscv64", "qemu")
            self.assertEqual(len(m.refused), want)

    def test_emitter_gets_output_root(self):
        with tempfile.TemporaryDirectory() as d:
            stub = os.path.join(d, "emitter")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(EMITTER)
            os.chmod(stub, 0o755)
            env = {k: v for k, v in os.environ.items() if k != "AZOS_OUT"}
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(tg.cn, "cargo", lambda: stub), \
                    mock.patch.object(tg, "WORK", d), mock.patch.object(tg, "TARGET", d):
                self.assertEqual(tg.emit("riscv64", ["dev-key"], os.path.join(d, "c"), None), (b"caps", b"sched"))

    def test_failure_names_its_cause(self):
        panic = "error: failed\nthread 'main' panicked at build.rs:1:\nneeds AZOS_OUT\nnote: a hint\n"
        self.assertEqual(tg.why(panic), "needs AZOS_OUT")
        self.assertEqual(tg.why("warning: w\nerror: no such file\nerror: could not compile `x`\n"), "error: no such file")
        self.assertEqual((tg.why("last words\n"), tg.why("")), ("last words", "no output"))

    def test_dropin_rows_are_read(self):
        with tempfile.TemporaryDirectory() as d:
            for path, text in (("tools/gate/ci_check.sh", 'kbuild "qemu,a"\n'), ("tools/gate/rows/x.sh", 'a64_kbuild "qemu,$v"\n'),
                               ("tools/gate/rows/x.d/y.sh", 'a64_kbuild "qemu,b"\n')):
                os.makedirs(os.path.dirname(os.path.join(d, path)), exist_ok=True)
                with open(os.path.join(d, path), "w", encoding="utf-8") as fh:
                    fh.write(text)
            with mock.patch.object(tg, "ROOT", d):
                self.assertEqual(tg.gate_selections(), ({("riscv64", "a,qemu"), ("aarch64", "b,qemu")}, 1))


if __name__ == "__main__":
    unittest.main()
