# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the Linux-off rows (tools/gate/rows/lx-personality.sh, mk/lints.mk): the presets hold what
the rows ask of them, and a red row names its step and its log.  Run: python3 tests/host/gate-tools-tests/test_linux_off_rows.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / p) for p in ("tools/lib", "tools/build", "tools/lint")]
import azos_tools  # noqa: E402,F401  (the vendored kconfiglib)
import kconfig_to_cargo as k2c  # noqa: E402
import linux_off_proof  # noqa: E402

ROWS = (ROOT / "tools/gate/rows/lx-personality.sh").read_text()
ENGINE = (ROOT / "tools/gate/ci/ci_check.sh.in").read_text()
LINTS = (ROOT / "mk/lints.mk").read_text()
SECTION = re.search(r"^gate_rows_foreign_off_row\(\) \{\n.*?^\}", ROWS, re.S | re.M)[0]
ISAS = {"rv": ("riscv64", "RV"), "arm": ("aarch64", "A64"), "x86": ("x86_64", "X86")}
NAMES = ("CONFIG_PERSONALITY_LINUX", "CONFIG_PERSONALITY_FOREIGN", "CONFIG_FOREIGN_DRIVERS_LX")


def first(pattern, text):
    return re.search(pattern, text, re.M)[1]


def selected(preset, tokens, d):
    """The configuration a build of `preset` with the selection `tokens` reads."""
    base, out = os.path.join(d, "base.config"), os.path.join(d, "out.config")
    Path(base).write_text((ROOT / f"config/defconfigs/{preset}.config").read_text())
    subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=ROOT, env=dict(os.environ, KCONFIG_CONFIG=base),
                   check=True, capture_output=True)
    k2c.select(base, tokens.split(","), out)
    return Path(out).read_text()


def on(text):
    return [f"{n}=y" in text.splitlines() for n in NAMES]


class Presets(unittest.TestCase):
    def test_the_proof_presets_hold_both_sides_and_off_sets_no_linux_option(self):
        off, on_ = (first(rf"^LXOFF_{s}\s*:= (\S+)$", LINTS) for s in ("OFF", "ON"))
        for isa, _ in ISAS.values():
            with self.subTest(isa=isa), tempfile.TemporaryDirectory() as d:
                text = selected(f"microvm-sbc-{isa}-dev+qemu", off, d)
                self.assertEqual((on(text), linux_off_proof.kconfig_hits(text)), ([False] * 3, []))
                self.assertEqual(on(selected(f"microvm-sbc-{isa}-dev+qemu", on_, d)), [True] * 3)

    def test_the_gate_presets_hold_each_mode_of_the_foreign_rows(self):
        modes = {m: first(rf"^        {re.escape(p)}\)\s+sel=(\S+)", SECTION) for m, p in (("on", "on"), ("foff", "foff"), ("fonly", "*"))}
        for mode, cell, want in (("on", "GATE_LX_DEFC", [True, True]), ("foff", "GATE_LX_DEFC", [True, False]),
                                 ("fonly", "GATE_DEFC", [False, True])):
            for _, col in ISAS.values():
                with self.subTest(mode=mode, isa=col), tempfile.TemporaryDirectory() as d:
                    text = selected(first(rf"^{cell}_{col}=(\S+)$", ENGINE), modes[mode], d)
                    self.assertEqual(on(text)[:2], want)


STUBS = r"""
ok() { echo OK; }; bad() { echo RED; }
rustc() { echo host; }
kernel() { # kernel <target dir> <elf>
    case "$1" in *"${NO_BUILD:-none}"*) echo "kconfig_to_cargo: --select: does not hold on the preset"; return 1 ;; esac
    mkdir -p "${2%/*}"; echo "$1" >"$2"
}
cargo_stub() {
    local t=riscv64imac-unknown-none-elf
    case " $* " in *" aarch64-unknown-none-softfloat "*) t=aarch64-unknown-none-softfloat ;; esac
    kernel "$CARGO_TARGET_DIR" "$CARGO_TARGET_DIR/$t/release/kernel"
}
make() {
    local a img= dir=
    for a in "$@"; do case "$a" in
        *linux-vdso-*) [ -z "${NO_VDSO:-}" ] || { echo "make: *** no vdso"; return 2; }; return 0 ;;
        X86_64_IMG=*) img="${a#*=}" ;; X86_64_TARGET_DIR=*) dir="${a#*=}" ;;
    esac; done
    kernel "$dir" "$img"
}
env() { while :; do case "$1" in -u) shift 2 ;; *=*) local -x "$1"; shift ;; *) break ;; esac; done; "$@"; }
nm_stub() {
    [ -z "${NO_SYMBOLS:-}" ] || return 0
    local k; k="$(cat "$2")"; echo "0 T kernel::main"
    case "$k" in *linux-on-*|*linux-foff-*|*"${LINUX_LEFT:-none}"*) [ -n "${BLIND:-}" ] || echo "0 T azos_syscall::linux::call" ;; esac
    case "$k" in *linux-on-*|*linux-fonly-*|*"${FOREIGN_LEFT:-none}"*) echo "0 T azos_sched::foreign::enter" ;; esac
}
CARGO=cargo_stub
gate_rows_foreign_off_row
lo_nm=nm_stub
[ -z "${NO_VERDICT:-}" ] || lo_verdict() { return 0; }
foreign_off_row label "$ISA" "$MODE"
"""


def row(isa, mode, **env):
    with tempfile.TemporaryDirectory() as d:
        names = ("LX_PRIMARY_CONFIG", "LX_AARCH64_CONFIG", "PRIMARY_CONFIG", "GATE_AARCH64_CONFIG", "GATE_LX_DEFC_X86", "GATE_DEFC_X86")
        full = dict(os.environ, **{n: n for n in names}, AZOS_OUT=d, ROW_DIR=d, REPO_ROOT=str(ROOT), ISA=isa, MODE=mode, **env)
        r = subprocess.run(["bash", "-c", SECTION + STUBS], env=full, capture_output=True, text=True)
        log = re.search(r"\(log: (\S+)\)", r.stdout)
        return r.stdout + r.stderr, bool(log and os.path.exists(log[1]))


class Rows(unittest.TestCase):
    def verdict(self, text):
        return re.search(r"\b(OK|RED)\b", text)[1]

    def test_each_isa_passes_every_mode_on_clean_kernels(self):
        for isa in ISAS:
            for mode in ("foff", "fonly", "FAIL"):
                self.assertEqual(self.verdict(row(isa, mode)[0]), "OK", (isa, mode))

    def test_a_symbol_left_behind_is_red_and_named(self):
        for isa in ISAS:
            out, _ = row(isa, "foff", FOREIGN_LEFT="linux-foff-")
            self.assertIn("RED", out)
            self.assertIn("azos_sched::foreign::enter", out)
            out, _ = row(isa, "fonly", LINUX_LEFT="linux-fonly-")
            self.assertIn("RED", out)
            self.assertIn("azos_syscall::linux::call", out)

    def test_the_canary_row_is_red_when_the_verdict_accepts_everything(self):
        self.assertIn("RED", row("rv", "FAIL", NO_VERDICT="1")[0])

    def test_a_blind_query_is_red(self):
        for mode in ("foff", "fonly", "FAIL"):
            out, _ = row("rv", mode, BLIND="1")
            self.assertIn("RED", out)
            self.assertIn("blind", out)

    def test_a_step_that_fails_names_itself_and_its_log(self):
        for isa in ISAS:
            for env, step in (({"NO_BUILD": "linux-on-"}, "on kernel (%s), the build with qemu," % isa),
                              ({"NO_BUILD": "linux-foff-"}, "foff kernel (%s), the build with qemu," % isa),
                              ({"NO_VDSO": "1"}, "on kernel (%s), the vDSO object" % isa),
                              ({"NO_SYMBOLS": "1"}, "on kernel (%s), llvm-nm on" % isa)):
                out, log = row(isa, "foff", **env)
                self.assertIn("RED", out, (isa, env))
                self.assertIn(step, out)
                self.assertTrue(log, (isa, env, out))
            self.assertIn("does not hold on the preset", row(isa, "foff", NO_BUILD="linux-foff-")[0])


if __name__ == "__main__":
    unittest.main()
