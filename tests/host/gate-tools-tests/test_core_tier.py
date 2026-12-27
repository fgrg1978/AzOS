#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""CI_TIER=core runs the rows of tools/gate/core_rows.tsv, all of them, and a rows run makes only what its rows read.
Run: python3 tests/host/gate-tools-tests/test_core_tier.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import core_rows  # noqa: E402
import gate_rows  # noqa: E402

TEMPLATE = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()


def function(path, name):
    """The definition of a shell function, whatever its indent."""
    text = (REPO / path).read_text()
    m = re.search(r"^( *)%s\(\) \{.*?^\1\}\n" % name, text, re.S | re.M)
    assert m, f"{path} defines no {name}"
    return m[0]


def bash(script, *args, **env):
    return subprocess.run(["bash", "-c", script, "x", *map(str, args)], text=True, stdin=subprocess.DEVNULL,
                          env={"PATH": os.environ["PATH"], **env}, capture_output=True)


class Selection(unittest.TestCase):
    KEEPS = "".join(function("tools/gate/ci/area/gate-rows.sh", n) for n in (
        "row_table_load", "row_table_has", "fast_keeps", "fast_keeps_list", "fast_keeps_load"))
    LISTED = "a row (arm)\nb: 100% [x]* row\n"

    def keeps(self, key, tier="rows", **env):
        env.setdefault("CI_ROWS", self.LISTED)
        return bash(self.KEEPS + '\nfast_keeps "$1"', key, CI_TIER=tier, **env).returncode == 0

    def test_a_listed_key_is_kept_whatever_characters_it_has(self):
        self.assertTrue(self.keeps("a row (arm)"))
        self.assertTrue(self.keeps("b: 100% [x]* row"))

    def test_part_of_a_key_a_pattern_and_nothing_are_not_keys(self):
        for key in ("a row", "row (arm)", "b: *", "", "a row (arm)\nb: 100% [x]* row"):
            self.assertFalse(self.keeps(key), key)

    def test_the_fast_tier_reads_its_own_list(self):
        self.assertTrue(self.keeps("f", tier="fast", FAST_ROWS="\ne\nf\n"))
        self.assertFalse(self.keeps("a row (arm)", tier="fast", FAST_ROWS="\ne\nf\n"))


class OptIn(unittest.TestCase):
    LIB = Selection.KEEPS + function("tools/gate/ci/layers.sh", "ci_opt_in") + """
ci_ledger() { :; }; ci_tier_skips() { return 1; }; skip_row() { echo "SKIPROW $1"; }
ci_opt_in CI_PKGUP "aarch64: pkg" "aarch64: floor"; echo "rc=$?"
"""

    def out(self, **env):
        return bash(self.LIB, CI_TIER="rows", **env).stdout

    def test_the_core_tier_runs_an_opt_in_row_it_lists(self):
        out = self.out(CI_CORE="aarch64", CI_ROWS="aarch64: pkg\n")
        self.assertIn("rc=0", out)
        self.assertNotIn("SKIPROW", out)

    def test_an_opt_in_row_it_does_not_list_stays_out(self):
        self.assertIn("rc=1", self.out(CI_CORE="aarch64", CI_ROWS="other\n"))
        self.assertIn("rc=1", self.out(CI_ROWS="aarch64: pkg\n"))


class Volumes(unittest.TestCase):
    LIB = function("tools/gate/ci/disk.sh", "ci_disks_unread") + function("tools/gate/ci/area/gate-rows.sh", "ci_table_wanted")

    def unread(self, *names, **env):
        with tempfile.TemporaryDirectory() as d:
            paths = [Path(d, n) for n in names]
            for p in paths:
                p.write_text("old")
                Path(str(p) + ".pristine").write_text("old")
            env.setdefault("CI_TIER", "rows")
            rc = bash(self.LIB + '\nci_disks_unread "$@"', *paths, **env).returncode
            left = [p for p in Path(d).iterdir()]
        self.assertEqual(bool(left), rc != 0, "an image that is not made must not stay behind")
        return rc == 0

    def test_the_volume_of_an_isa_with_no_kept_row_is_not_made(self):
        self.assertTrue(self.unread("disk-abitest.img", CI_ROWS_TABLES="arm"))
        self.assertTrue(self.unread("disk-aarch64-sh.img", CI_ROWS_TABLES="rv x86"))
        self.assertTrue(self.unread("disk-x86_64.img", CI_ROWS_TABLES="arm rv"))

    def test_the_volume_of_a_kept_row_is_made(self):
        self.assertFalse(self.unread("disk-abitest.img", CI_ROWS_TABLES="arm rv"))
        self.assertFalse(self.unread("disk-aarch64-sh.img", CI_ROWS_TABLES="arm"))
        self.assertFalse(self.unread("disk-x86_64.img", CI_ROWS_TABLES="x86"))
        self.assertFalse(self.unread("disk-abitest.img", "disk-aarch64-sh.img", CI_ROWS_TABLES="arm"))

    def test_a_row_of_its_own_and_the_other_tiers_always_make_it(self):
        for env in ({"PAR_JOB": "3"}, {"PAR_KEY": "a row"}, {"CI_IN_ROW": "1"}, {"CI_TIER": "full"}, {"CI_TIER": "fast"}):
            self.assertFalse(self.unread("disk-abitest.img", CI_ROWS_TABLES="arm", **env), env)

    def test_both_ways_to_make_a_volume_ask(self):
        for name in ("make_disk", "fresh_disk"):
            self.assertRegex(function("tools/gate/ci/disk.sh", name), r'\n    if ci_disks_unread "\$[@1]"; then return 0; fi\n')


class Tier(unittest.TestCase):
    BLOCK = (REPO / "tools/gate/ci/core.sh").read_text()

    def start(self, **env):
        return bash(self.BLOCK + 'echo "tier=$CI_TIER file=$CI_ROWS_FILE core=$CI_CORE"; echo "$CI_ROWS"',
                    REPO_ROOT=str(REPO), CI_TIER="core", **env)

    def test_the_core_tier_is_a_rows_run_of_its_table(self):
        for isa in core_rows.ISAS:
            run = self.start(CI_CORE_ISA=isa, CI_ROWS_FILE="/other", CI_ROWS="other")
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            head, *keys = run.stdout.splitlines()
            self.assertEqual(head, f"tier=rows file= core={isa}")
            self.assertEqual(keys, core_rows.rows_of(isa, core_rows.table(core_rows.ROWS, 4)))

    def test_no_isa_an_unknown_one_and_a_run_without_qemu_are_refused(self):
        for env in ({}, {"CI_CORE_ISA": "arm"}, {"CI_CORE_ISA": "aarch64", "CI_SKIP_QEMU": "1"}):
            run = self.start(**env)
            self.assertEqual(run.returncode, 2, env)
            self.assertIn("CI_CORE_ISA" if "CI_SKIP_QEMU" not in env else "CI_SKIP_QEMU", run.stdout)

    def test_it_is_set_before_anything_reads_the_tier(self):
        self.assertLess(TEMPLATE.index('\n. "$CI_GATE_SRC/ci/core.sh"'), TEMPLATE.index('if [ "${CI_TIER:-full}" = rows ]; then'))

    def test_every_row_is_a_par_row_and_its_run_is_judged_after_the_last_one(self):
        rows = {r["key"] for r in gate_rows.rows()}
        for isa in core_rows.ISAS:
            for key in core_rows.rows_of(isa, core_rows.table(core_rows.ROWS, 4)):
                self.assertIn(key, rows)
        self.assertLess(TEMPLATE.index("\npar_drain\nif [ "), TEMPLATE.index("#@slot core_tier_rows_ran"))

    def test_the_whole_desktop_and_server_boot_on_every_isa(self):
        lines = core_rows.table(core_rows.ROWS, 4)
        for isa in core_rows.ISAS:
            for preset in ("desktop", "server"):
                self.assertIn(f"preset boot: {preset} {isa}", core_rows.rows_of(isa, lines))
                without = [line for line in lines if line[:2] != [preset, isa]]
                self.assertTrue(any(p.startswith(f"{preset} on {isa}: no line")
                                    for p in core_rows.row_problems(without, {line[2] for line in lines})))

    def test_a_skipped_row_turns_the_tier_red(self):
        keys = core_rows.rows_of("aarch64", core_rows.table(core_rows.ROWS, 4))
        with tempfile.TemporaryDirectory() as d:
            ledger, times = Path(d, "ledger.tsv"), Path(d, "rows.tsv")
            times.write_text("row\tstage\tbuild_s\trun_s\tverdict\tprep_s\n%s\t[1/4]\t60\t30\tok\t65\n" % keys[0])

            def ran(records):
                ledger.write_text("".join(f"{k}\t{v}\t{s}\n" for k, v, s in records))
                return subprocess.run([sys.executable, str(REPO / "tools/gate/core_rows.py"), "ran", "aarch64", str(ledger), str(times)],
                                      text=True, capture_output=True)
            good = ran([(k, 1, 0) for k in keys])
            self.assertEqual(good.returncode, 0, good.stdout)
            self.assertIn("   90 s  " + keys[0], good.stdout)
            skipped = ran([(keys[0], 0, 1)] + [(k, 1, 0) for k in keys[1:]])
            self.assertEqual(skipped.returncode, 1)
            self.assertIn(keys[0] + ": skipped", skipped.stdout)
            self.assertEqual(ran([(k, 1, 0) for k in keys[1:]]).returncode, 1)

    def test_a_lint_a_rows_run_leaves_out_runs_in_the_lints_tier(self):
        tier = (REPO / "tools/gate/gate_tier.sh").read_text()
        for path, label, tool in (("arch-hal", "arch cfg lint (ratchet)", "arch_cfg_lint.py"),
                                  ("arch-hal", "boot seq lint (ratchet)", "boot_seq_lint.py"),
                                  ("gate", "gate rows manifest", "gate_rows.py --check")):
            rows = (REPO / f"tools/gate/rows/{path}.sh").read_text()
            self.assertIn(f'if ci_row_begin "{label}"; then\nprintf "  %-26s" "{label}..."\n', rows)
            self.assertRegex(tier, r'(?m)^(?:if )?lint "[^"]+"[^\n]*(?:\n[^\n]+)*?' + re.escape(tool))


class NewRows(unittest.TestCase):
    WHY = function("tools/gate/rows/block.d/boot_disks.sh", "boot_disks_why")
    LOGS = {"nvme": "[FS] FAT32 mounted at /fat\n[NVME] controller 00:01.0 ns1 65544 sectors mode=irq depth=8\n"
                    "[NVME] by interrupt: 12 taken, 9 waits slept (read ok, flush Ok(()), sig 55aa)\n[NVME] prp selftest PASS: 64\n",
            "sata": "[FS] FAT32 mounted at /fat\n[AHCI] port 0 QEMU: 65544 sectors mode=irq fua=y\n"
                    "[AHCI] by interrupt: 12 taken, 9 waits slept (read ok, flush Ok(()), sig 55aa)\n"
                    "[AHCI] controller 00:1f.2 not used: Taken\n[AHCI] by interrupt, busy: 40 taken\n"
                    "[AHCI] queue: 32 slot(s); scratch file write ok remove ok\n"}

    def why(self, disk, text):
        with tempfile.NamedTemporaryFile("w", suffix=".log") as log:
            log.write(text)
            log.flush()
            return bash(self.WHY + '\nboot_disks_why "$1" "$2"', disk, log.name).stdout.strip()

    def test_a_disk_at_work_passes_and_the_other_disk_does_not(self):
        for disk, other in (("nvme", "sata"), ("sata", "nvme")):
            self.assertEqual(self.why(disk, self.LOGS[disk]), "")
            self.assertIn(disk + ": no line", self.why(disk, self.LOGS[other]))

    def test_each_line_is_needed_and_a_panic_after_them_is_seen(self):
        for disk, text in self.LOGS.items():
            for line in text.splitlines(True):
                self.assertNotEqual(self.why(disk, text.replace(line, "")), "", line)
            self.assertIn("KERNEL PANIC", self.why(disk, text + "!!! KERNEL PANIC !!!\n"))
            self.assertNotEqual(self.why(disk, text.replace("mode=irq", "mode=poll")), "")

    def test_the_boots_of_the_update_and_package_rows_start_their_isa(self):
        lib = function("tools/gate/ci/area/gate-core.sh", "free_tcp_port") + "".join(
            function("tools/gate/ci/area/gate-rows.sh", n) for n in ("volume_vm", "otae2e_qemu", "otabun_qemu"))
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d, "qemu")
            stub.write_text('#!/bin/sh\necho "ran $0 $*"\nsleep 2\n')
            stub.chmod(0o755)
            for isa, var, machine in (("x86_64", "QEMU_X86", "-M microvm"), ("aarch64", "QEMU_A64", "-M virt,gic-version=3"),
                                      ("riscv64", "QEMU_RV", "-machine virt")):
                env = dict({"QEMU_X86": "/none", "QEMU_RV": "/none", "QEMU_A64": "/none"}, **{var: str(stub)})
                for call in (f"otae2e_qemu {isa} K D {d}/log net", f"otabun_qemu {isa} K D {d}/log /dev/null {d}/tftp"):
                    run = bash(lib + f'{call}; echo "rc=$?"; wait', **env)
                    self.assertIn("rc=0", run.stdout, run.stderr)
                    args = Path(d, "log").read_text()
                    for part in (machine, "-kernel K", "file=D,", "virtio-net-device", "-no-reboot"):
                        self.assertIn(part, args)


if __name__ == "__main__":
    unittest.main()
