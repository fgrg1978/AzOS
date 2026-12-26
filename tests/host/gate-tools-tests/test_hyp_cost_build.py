#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


REPO = Path(__file__).resolve().parents[3]
DEGRADED = "[SMP] WARNING: only 1/4 harts started — degraded to 1 online CPU(s)\n"


class CostBuildTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT"))
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.row_env = {**os.environ, "REPO_ROOT": str(self.work), "AZOS_OUT": str(self.work),
                        "CI_LOG_DIR": str(self.work), "ROW_DIR": str(self.work), "HYP_MON_ROWS": "1"}

    def test_split_rejects_stale_monitor(self):
        helper = self.work / "tools/build/hyp_mon.sh"
        helper.parent.mkdir(parents=True)
        helper.write_text("#!/bin/sh\nexit 23\n")
        stale = self.work / "build/aarch64/hyp-mon-mmu-off.bin"  # out-dir-lint: ok
        stale.parent.mkdir(parents=True)
        stale.touch()
        functions = []
        for path, name in (("ci_check.sh", "hyp_mon_blob"), ("rows/fs.sh", "hyp_monitor_row")):
            text = (REPO / "tools/gate" / path).read_text()
            start = text.index(f"\n{name}() {{")
            functions.append(text[start:text.index("\n}\n", start) + 2])
        run = subprocess.run(
            ["bash", "-uo", "pipefail", "-c", "\n".join(functions) + """
bad() { echo FAIL; }
logged() { "$@"; }
a64_kbuild() { echo kernel; return 1; }
hyp_monitor_row split hyp-mmu-off canary
"""],
            capture_output=True, text=True,
            env=self.row_env,
        )
        self.assertEqual(run.returncode, 23, run.stdout + run.stderr)
        self.assertIn("monitor blob", run.stdout)
        self.assertNotIn("kernel", run.stdout)

    def test_failed_monitor_build_cannot_use_stale_blob(self):
        sources = [REPO / "tools/gate/ci_check.sh", *sorted((REPO / "tools/gate/rows").glob("*.sh"))]
        script = next(t for t in (p.read_text() for p in sources) if "\nhyp_cost_row() {" in t)
        start = script.index("\nhyp_cost_row() {") + 1
        row = script[start:script.index("\n}\n", start) + 2]
        old_blob = self.work / "blobs/hyp-mon-entry-count.bin"
        old_blob.parent.mkdir(parents=True)
        old_blob.touch()
        stubs = """
hyp_mon_blob() { [ -f "$AZOS_OUT/blobs/hyp-mon-entry-count.bin" ] && echo stale; return 1; }
a64_kbuild() { echo kernel; return 1; }
bad() { echo red; }
"""
        run = subprocess.run(
            ["bash", "-uc", stubs + row + '\nhyp_cost_row test "hyp-monitor-row,hyp-cost-probe" "" split pass tvm'],
            check=True, capture_output=True, text=True,
            env=self.row_env,
        )
        self.assertIn("stale", run.stdout)
        self.assertIn("monitor blob", run.stdout)
        self.assertNotIn("kernel", run.stdout)

    def test_leaked_slot_canary_needs_its_named_lines(self):
        qemu = self.work / "qemu"
        qemu.write_text('#!/bin/sh\nset -eu\nwhile [ "$1" != -kernel ]; do shift; done\n'
                        'if grep -q leak "$2"; then cat "$CANARY_LOG"; else cat "$PASS_LOG"; fi\n')
        qemu.chmod(0o755)
        script = ("ok() { echo OK; }\nbad() { echo BAD; }\nskip_row() { :; }\npar() { shift; \"$@\"; }\n"
                  "par_ready() { :; }\nhyp_mon_blob() { :; }\na64_kbuild() { echo \"$1\" >\"$A64_IMG\"; }\n"
                  '. "$1/fs.sh"\n. "$1/sched.sh"\ngate_rows_hyp_monitor_row\n'
                  "gate_rows_hyp_m_2_refused_cpu_ons_leave_no_slot_behind_arm\n")
        refused = "[HYP] cpu_on: 8 bogus targets refused\n"
        passing = refused + "[SMP] hart 3 online\n"
        failures = [f"[SMP] hart {hart} PSCI CPU_ON failed: InvalidParams\n" for hart in range(1, 4)]
        degraded = "".join(failures) + DEGRADED
        for name, console, want in (("bites", refused + degraded, "OK"), ("empty console", "", "BAD"),
                                    ("slots not leaked", passing, "BAD"), ("no probe line", degraded, "BAD"),
                                    ("no warning", refused + "".join(failures), "BAD"),
                                    ("hart 2 started past a dead hart", refused + failures[0] + failures[2] + DEGRADED, "BAD"),
                                    ("hart online despite warning", passing + degraded, "BAD")):
            with self.subTest(name), tempfile.TemporaryDirectory(dir=self.work) as row_dir:
                canary_log, pass_log = self.work / "canary.log", self.work / "pass.log"
                canary_log.write_text(console)
                pass_log.write_text(passing)
                run = subprocess.run(
                    ["bash", "-uc", script, "--", REPO / "tools/gate/rows"], capture_output=True, text=True,
                    env={**self.row_env, "ROW_DIR": row_dir, "QEMU_A64": str(qemu), "A64_IMG": str(self.work / "kernel.src"),
                         "CANARY_LOG": str(canary_log), "PASS_LOG": str(pass_log)},
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                got = {m.group(1): m.group(2) for m in re.finditer(r"hyp: M-2 (.+?) \(arm\)\.\.\.\s*(OK|BAD)", run.stdout)}
                self.assertEqual(got.get("refused CPU_ONs leave no slot behind"), "OK", run.stdout)
                self.assertEqual(got.get("leaked slot canary"), want, run.stdout)

    def test_leaked_slot_canary_waits_for_the_warning_marker(self):
        script = """
. "$1"
par() { if [ "$5" = canary ]; then grep -E "$HYP_WAIT"; fi; }
gate_rows_hyp_m_2_refused_cpu_ons_leave_no_slot_behind_arm
"""
        # Two snapshots of the same UART line, taken on successive polls.
        partial = "[SMP] WARNING: only 1/4 harts starte"
        run = subprocess.run(["bash", "-uc", script, "--", REPO / "tools/gate/rows/sched.sh"],
                             input=partial + "\n" + DEGRADED, capture_output=True, text=True, check=True)
        self.assertEqual(run.stdout, DEGRADED, run.stderr)

    def test_lint_and_extraction_use_the_callers_elf(self):
        # Model the other Cargo build replacing the shared ELF before disassembly.
        fake_tool = r"""
case "${0##*/}" in
    cargo)
        while [ "$#" -gt 0 ]; do
            if [ "$1" = --artifact-dir ]; then artifact="$2"; shift; fi
            shift
        done
        mkdir -p "$(dirname "$SHARED_ELF")"
        echo counted >"$SHARED_ELF"
        if [ -n "${artifact:-}" ]; then cp "$SHARED_ELF" "$artifact/hyp-mon"; fi
        ;;
    rustc)
        if [ "$1" = -vV ]; then echo "host: test"; else echo "$AZOS_OUT"; fi
        ;;
    llvm-objdump)
        echo plain >"$SHARED_ELF"
        echo '<_hyp_sync_lower>:'
        ;;
    llvm-objcopy) cp "$5" "$6" ;;
    python3) [ "${1##*/}" = a53_843419.py ] && grep -qx counted "$2" && [ "$2" != "$SHARED_ELF" ] ;;
esac
"""
        tools = self.work / "lib/rustlib/test/bin"
        tools.mkdir(parents=True)
        for name in ("cargo", "rustc", "python3", "llvm-nm", "llvm-readobj", "llvm-objdump", "llvm-objcopy"):
            executable = tools / name
            executable.write_text("#!/usr/bin/env bash\n" + fake_tool)
            executable.chmod(0o755)
        target = self.work / "cargo-target"
        shared_elf = target / "aarch64-unknown-none-softfloat/release/hyp-mon"
        output = self.work / "hyp-mon-entry-count.bin"
        run = subprocess.run(
            ["bash", REPO / "tools/build/hyp_mon.sh", "aarch64", output, "entry-count"],
            capture_output=True, text=True,
            env={**os.environ, "AZOS_OUT": str(self.work), "HYP_MON_TARGET_DIR": str(target),
                 "SHARED_ELF": str(shared_elf), "PATH": f"{tools}:{os.environ['PATH']}"},
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(shared_elf.read_text(), "plain\n")
        self.assertEqual(output.read_text(), "counted\n")

    def test_canary_blob_selection_with_and_without_entry_count(self):
        source = (REPO / "kernel/src/entry/aarch64/ext/hyp_monitor.rs").read_text()
        macros = source[source.index("macro_rules! hyp_blob"):source.index("/// Issue a monitor call")]
        input_file = self.work / "embed.rs"
        input_file.write_text(macros)
        blobs = self.work / "build/aarch64"  # out-dir-lint: ok
        blobs.mkdir(parents=True)
        for counted in (False, True):
            with self.subTest(counted=counted):
                suffix = "-entry-count" if counted else ""
                blob = blobs / f"hyp-mon-tsc-off{suffix}.bin"
                blob.touch()
                command = ["rustc", "--crate-type=lib", "--emit=metadata", "--out-dir", str(self.work),
                           "--cfg", 'feature="hyp-tsc-off-canary"']
                if counted:
                    command += ["--cfg", 'feature="hyp-cost-probe"']
                run = subprocess.run(
                    [*command, str(input_file)], cwd=REPO, capture_output=True, text=True,
                    env={**os.environ, "AZOS_OUT": str(self.work)},
                )
                blob.unlink()
                self.assertEqual(run.returncode, 0, run.stderr)

    def test_vsbench_split_without_its_linux_pair_names_what_is_missing(self):
        image = self.work / "Image"
        initramfs = self.work / "initramfs"
        for have_image, have_initramfs in ((False, False), (False, True), (True, False)):
            with self.subTest(image=have_image, initramfs=have_initramfs):
                for path, present in ((image, have_image), (initramfs, have_initramfs)):
                    if present:
                        path.touch()
                    else:
                        path.unlink(missing_ok=True)
                run = subprocess.run(
                    ["bash", REPO / "tools/bench/vsbench_split.sh"], capture_output=True, text=True,
                    env={**os.environ, "AZOS_OUT": str(self.work), "VSBENCH_SPLIT_LINUX_IMAGE": str(image),
                         "VSBENCH_SPLIT_LINUX_INITRAMFS": str(initramfs)},
                )
                self.assertEqual(run.returncode, 3, run.stderr)
                self.assertIn("vsbench_split: the Linux pair needs ", run.stderr)
                self.assertEqual(str(image) in run.stderr, not have_image)
                self.assertEqual(str(initramfs) in run.stderr, not have_initramfs)
                self.assertFalse((self.work / "build/vsbench-split").exists())  # out-dir-lint: ok

    def test_vsbench_split_path_error_is_a_failure_even_with_a_missing_peer(self):
        parent = self.work / "regular-file"
        parent.touch()
        run = subprocess.run(
            ["bash", REPO / "tools/bench/vsbench_split.sh"], capture_output=True, text=True,
            env={**os.environ, "AZOS_OUT": str(self.work), "VSBENCH_SPLIT_LINUX_IMAGE": str(self.work / "missing"),
                 "VSBENCH_SPLIT_LINUX_INITRAMFS": str(parent / "initramfs")},
        )
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn(str(parent / "initramfs"), run.stderr)

    def test_vsbench_split_row_skips_only_for_the_missing_pair(self):
        text = (REPO / "tools/gate/rows/arch-aarch64.sh").read_text()
        start = text.index("\nhyp_vsbench_split_row() {") + 1
        row = text[start:text.index("\n}\n", start) + 2]
        script = self.work / "tools/bench/vsbench_split.sh"
        script.parent.mkdir(parents=True)
        for rc, want in ((0, "ok"), (3, "skip_row\nskip (the Linux pair needs /x)"), (1, "bad")):
            with self.subTest(rc=rc):
                script.write_text(f"echo 'vsbench_split: the Linux pair needs /x' >&2\nexit {rc}\n")
                run = subprocess.run(
                    ["bash", "-uc", "ok() { echo ok; }\nbad() { echo bad; }\nskip_row() { echo skip_row; }\n"
                     + row + "\nhyp_vsbench_split_row"],
                    capture_output=True, text=True,
                    env={**self.row_env, "QEMU_A64": "qemu"},
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn(want, run.stdout.replace("  hyp: F11 vsbench split vs hosted (arm)...", ""))
                self.assertEqual("skip_row" in run.stdout, rc == 3)


if __name__ == "__main__":
    unittest.main()
