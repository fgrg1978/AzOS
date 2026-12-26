# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/gate/kernel_variants.py: the kernels it reads out of the rows, and the verdict of its type check (no compiler runs)."""
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/gate"))
import kernel_variants as kv  # noqa: E402

PLANTED = '''
plain_row() { # plain_row <label> <features>
    local feats="qemu,thermal-smoke"
    [ -n "$2" ] && feats="$feats,$2"
    kbuild "$feats" || return
}
own_row() {
    local cfg="$CI_LOG_DIR/own.config"
    cp "${REPO_ROOT}/config/defconfigs/robot-sbc-aarch64-dev+qemu+native+gui.config" "$cfg"
    printf '# CONFIG_KLOG is not set\\nCONFIG_MAX_MEMOBJS=512\\n' >>"$cfg"
    AARCH64_CONFIG="$cfg" a64_kbuild "qemu,$2" || return
}
stray_row() {
    local seen; seen="$(/usr/bin/touch "$REPO_ROOT/../stray"; echo yes)"
    x86_kbuild "sup-smoke" || return
}
unread_row() {
    return 0
    kbuild "qemu,$3"
}
par "thermal" plain_row "thermal" ""
par "thermal canary" plain_row "thermal canary" "fan-canary"
par "own" own_row "own" "captest-row"
par "stray" stray_row "stray"
par "unread" unread_row "unread" x y
build "phase" --release --select dhcp-smoke,CONFIG_KLOG=y
'''
A, B, X = (kv.Build(isa, ("fan",), "", ()) for isa in ("aarch64", "riscv64", "x86_64"))


def quiet(call, *args, **kw):
    out = StringIO()
    with redirect_stdout(out):
        code = call(*args, **kw)
    return code, out.getvalue()


class ReadRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.builds, cls.unread, cls.rows = kv.read_rows(PLANTED)

    def test_an_argument_reaches_the_selection(self):
        want = {kv.Build("riscv64", ("thermal-smoke",), "", ()), kv.Build("riscv64", ("fan-canary", "thermal-smoke"), "", ())}
        self.assertEqual(self.rows["thermal"] | self.rows["thermal canary"], want)

    def test_a_row_configuration_keeps_its_base_and_lines(self):
        (own,) = self.rows["own"]
        self.assertEqual(own, kv.Build("aarch64", ("captest-row",), "defconfig:robot-sbc-aarch64-dev+qemu+native+gui",
                                       ("CONFIG_KLOG=n", "CONFIG_MAX_MEMOBJS=512")))

    def test_the_build_phase_is_read(self):
        self.assertIn(kv.Build("riscv64", ("CONFIG_KLOG=y", "dhcp-smoke"), "", ()), self.builds)

    def test_a_call_no_row_reaches_is_told(self):
        self.assertEqual(self.unread, ["unread_row: qemu,$3"])

    def test_a_row_starts_no_program(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(kv.tempfile, "TemporaryDirectory") as made:
            made.return_value.__enter__.return_value = work
            _, _, rows = kv.read_rows(PLANTED)
            self.assertEqual({b.isa for b in rows["stray"]}, {"x86_64"})
            self.assertFalse(os.path.exists(os.path.join(work, "stray")))


class TheGate(unittest.TestCase):
    """The rows of this tree."""
    @classmethod
    def setUpClass(cls):
        cls.builds, cls.unread, cls.rows = kv.read_rows(kv.azos_tools.gate_text())

    def test_the_key_chain_rows_build_with_key_rotation(self):
        feats = kv.k2c.cargo_features(kv.k2c.KERNEL_CARGO_TOML)
        for isa in kv.ISAS:
            built = self.rows[f"{isa}: key set chain, cut chain refused"]
            alone = kv.Build(isa, ("CONFIG_KEY_ROTATION=y",), "", ())
            with self.subTest(isa=isa), tempfile.TemporaryDirectory() as work:
                self.assertNotIn(alone, built)
                found, refused = kv.variants(built | {alone}, work, [], feats)
                self.assertEqual([b for b, _ in refused], [alone], "rotation needs an update that must be signed")
                self.assertEqual({b.isa for b in built}, {isa})
                for _, config, _ in found:
                    for line in ("CONFIG_KEY_ROTATION=y", "CONFIG_OTA_SIG_MANDATORY=y", "CONFIG_BOOT_SLOTS=y"):
                        self.assertIn(line + "\n", config)

    def test_every_build_call_is_read(self):
        self.assertEqual(self.unread, [])

    def test_the_kernels_of_the_gate_are_there(self):
        have = {(b.isa, b.tokens) for b in self.builds}
        for isa in kv.ISAS:
            self.assertIn((isa, ()), have)
            self.assertIn((isa, ("captest-row",)), have)
        for one in (("riscv64", ("fan", "fan-tach", "thermal-smoke")), ("aarch64", ("fan", "fan-tach", "thermal-smoke")),
                    ("x86_64", ("mce-cr4-canary", "mce-smoke", "use-robot")),
                    ("riscv64", ("blk-discard-smoke", "blk-discard-unmap-canary")),
                    ("riscv64", ("CONFIG_OTA_SIG_MANDATORY=y", "secure-boot-enforced"))):
            self.assertIn(one, have)


    def test_a_selection_is_judged_on_the_cell_its_row_builds(self):
        feats = kv.k2c.cargo_features(kv.k2c.KERNEL_CARGO_TOML)
        hard = kv.Build("x86_64", ("ktest", "page-owner", "use-robot"), "", ())
        soft = hard._replace(tokens=("CONFIG_RT_SOFT=y", *hard.tokens))
        again = hard._replace(tokens=("CONFIG_RT_SOFT=y", "ktest", "page-owner", "use-robot"), base="cell:generic-sbc-x86_64-dev+qemu+native+gui")
        with tempfile.TemporaryDirectory() as work:
            found, refused = kv.variants({hard, soft, again}, work, [], feats)
        self.assertEqual([b for b, _ in refused], [hard])
        self.assertEqual([len(builds) for builds in found.values()], [2])


class SelectionLint(unittest.TestCase):
    def test_a_build_of_configuration_lines_alone_is_judged(self):
        feats = kv.k2c.cargo_features(kv.k2c.KERNEL_CARGO_TOML)
        text = 'x86_kbuild "CONFIG_KEY_ROTATION=y" "$kimg"\nrow "CONFIG_KLOG=y"\n'
        self.assertEqual(kv.cells.selections(text, feats), ["CONFIG_KEY_ROTATION=y"])


class Check(unittest.TestCase):
    def check(self, answers, refused=(), unread=(), isas=kv.ISAS):
        """The check of one variant per answer (exit code, output), with a stand-in for cargo."""
        found = {(b.isa, f"config {i}", ()): [b] for i, (b, _, _) in enumerate(answers)}
        said = {k: a[1:] for k, a in zip(found, answers)}
        ran = []

        def run(variant, lane, env):
            ran.append(variant)
            self.assertEqual((env["AZOS_TYPECHECK"], env["CARGO_INCREMENTAL"]), ("1", "0"))
            return said[variant]
        with tempfile.TemporaryDirectory() as out:
            code, text = quiet(kv.check, isas, out, run, (found, list(refused), list(unread), {}))
        self.assertEqual(len(ran), len(set(ran)))
        return code, text

    def test_green_when_every_variant_passes(self):
        code, text = self.check([(A, 0, ""), (B, 0, "    Finished"), (X, 0, "")])
        self.assertEqual(code, 0, text)
        self.assertIn("3 of 3 variants checked", text)

    def test_an_error_is_red_and_printed_once(self):
        code, text = self.check([(A, 101, "error[E0425]: no `x`\n --> kernel/src/a.rs:1"), (B, 101, "error[E0425]: no `x`\n --> kernel/src/a.rs:1")])
        self.assertEqual(code, 1)
        self.assertEqual((text.count("RED "), text.count("error[E0425]")), (2, 1))

    def test_a_failure_without_an_error_line_is_red(self):
        self.assertEqual(self.check([(A, 101, "signal: 9")])[0], 1)

    def test_a_warning_is_red_but_for_the_known_ones(self):
        self.assertEqual(self.check([(A, 0, "warning: unused variable: `x`")])[0], 1)
        self.assertEqual(self.check([(A, 0, "warning: azos_ota@0.1.0: embedding prod pubkey"), (X, 0, "warning: unused")])[0], 0)

    def test_a_refused_selection_is_red(self):
        code, text = self.check([(A, 0, "")], refused=[(B, "CONFIG_X=y does not hold")])
        self.assertEqual(code, 1)
        self.assertIn("REFUSED riscv64", text)

    def test_an_unread_call_is_red(self):
        self.assertEqual(self.check([(A, 0, "")], unread=["row: $f"])[0], 1)

    def test_an_empty_plan_is_red(self):
        self.assertEqual(self.check([])[0], 1)

    def test_one_isa_checks_only_its_variants(self):
        self.assertIn("1 of 1 variants checked (x86_64)", self.check([(A, 101, ""), (X, 0, "")], isas=["x86_64"])[1])

    def test_cargo_gets_the_configuration_and_the_hooks(self):
        with tempfile.TemporaryDirectory() as work:
            fake, config, lane = (os.path.join(work, n) for n in ("cargo", "base.config", "lane"))
            os.mkdir(lane)
            with open(fake, "w", encoding="utf-8") as f:
                f.write('#!/bin/sh\necho "$*"; echo "config=$KCONFIG_CONFIG target=$CARGO_TARGET_DIR flags=$RUSTFLAGS"\n')
            os.chmod(fake, 0o755)
            kv.expand("defconfig:generic-sbc-x86_64-dev+qemu+native+gui", ("CONFIG_MAX_MEMOBJS=512",), [], config)
            with open(config, encoding="utf-8") as f:
                variant = ("x86_64", f.read(), ("sup-canary",))
            code, out = kv.type_check(variant, lane, dict(os.environ, CARGO=fake))
            self.assertEqual(code, 0)
            self.assertIn("--target x86_64-unknown-none", out)
            self.assertRegex(out, r"--features \S*\bqemu\b\S*,sup-canary\n")
            self.assertIn("-C target-cpu=x86-64-v2", out)
            self.assertIn(f"config={lane}/kernel.config target={lane}/cargo", out)
            with open(os.path.join(lane, "kernel.config"), encoding="utf-8") as f:
                self.assertIn("CONFIG_MAX_MEMOBJS=512\n", f.read())

    def test_the_short_tier_calls_the_check(self):
        self.assertIn("make --no-print-directory check-variants", (ROOT / "tools/gate/ci/gate_tier.sh.in").read_text())
        self.assertIn("tools/gate/kernel_variants.py check $(VARIANTS_ISA)", (ROOT / "mk/lints.mk").read_text())


if __name__ == "__main__":
    unittest.main()
