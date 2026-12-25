# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/lint"))
import gate_select_lint as gate  # noqa: E402
import gate_literals_lint as literals  # noqa: E402
import user_entry_lint as entry  # noqa: E402


class BuildRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = gate.azos_tools.gate_text()

    def function(self, name, source=None):
        source = self.script if source is None else source
        start = re.search(rf"^( *){name}\(\) \{{", source, re.M)
        end = f"\n{start[1]}}}"
        return source[start.start():source.index(end, start.end()) + len(end)]

    def shell(self, script, **env):
        return subprocess.run(["bash", "-uo", "pipefail", "-c", script], cwd=ROOT,
                              env={**os.environ, **env}, check=True, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout

    def test_build_and_boot_selections(self):
        rows = re.findall(r'^(?:NO_ML_SELECT=.*|build\s+"(?:no-ml|hdmi)".*| *par "boot: no-ml".*)$',
                          self.script, re.M)
        selected = self.shell('build() { echo "$1 $4"; }\npar() { echo "boot $3"; }\n'
                              + "\n".join(rows))
        selections = dict(line.split(" ", 1) for line in selected.splitlines())
        self.assertEqual(set(selections), {"no-ml", "hdmi", "boot"})
        with tempfile.TemporaryDirectory() as work:
            base = gate.base(work, "generic", "riscv64", gate.gate_extra(self.script))
            self.assertEqual(gate.k2c.read_dot_config(base)["CONFIG_USERSPACE_MLSRV"], "y")
            for row, tokens in selections.items():
                with self.subTest(row=row):
                    config = Path(work) / "row.config"
                    gate.k2c.select(base, tokens.split(","), str(config))
                    cfg = gate.k2c.read_dot_config(config)
                    if row == "hdmi":
                        self.assertEqual(cfg["CONFIG_SOC_STARFIVE"], "y")
                        self.assertEqual(cfg["CONFIG_DRV_DISPLAY_HDMI"], "y")
                    else:
                        self.assertEqual(cfg["CONFIG_BOARD_QEMU"], "y")
                        self.assertEqual(cfg.get("CONFIG_USERSPACE_MLSRV", "n"), "n")

    def test_smoke_compile_checks_the_whole_selection_on_each_isa(self):
        feats = gate.k2c.cargo_features(gate.k2c.KERNEL_CARGO_TOML)
        plan = gate.smoke_plan('par_row thermal_row "thermal: riscv64 fan" rv "qemu,thermal-smoke,fan,fan-tach" PASS\n'
                               'par_row thermal_row "thermal: aarch64 fan" arm "qemu,thermal-smoke,fan,fan-tach" PASS\n', feats)
        expected = [("aarch64", "fan,fan-tach,thermal-smoke"), ("riscv64", "fan,fan-tach,thermal-smoke")]
        self.assertEqual(plan, expected)
        cells = [(arch, "generic", b"config", sel, "/stub.config") for arch, sel in expected]
        with mock.patch.object(gate, "smoke_cells", return_value=(cells, [])), \
                mock.patch.object(gate.subprocess, "run") as run, redirect_stdout(StringIO()):
            run.side_effect = [subprocess.CompletedProcess([], 0, stdout=""), subprocess.CompletedProcess([], 1, stdout="error")]
            self.assertEqual(gate.compile_smokes(plan, "/tmp", [], feats), 1)
        self.assertEqual(run.call_count, 2)
        for (arch, sel), call in zip(expected, run.call_args_list):
            cmd = call.args[0]
            self.assertIn(f"ARCH={arch}", cmd)
            self.assertIn(f"CHECK_SELECT={sel}", cmd)
            self.assertIn("KCONFIG_CONFIG=/stub.config", cmd)
            self.assertEqual(cmd[-1], "check")
        self.assertIn("--compile-smokes", (ROOT / "tools/gate/ci/gate_tier.sh.in").read_text())

    def test_build_prints_selector_error(self):
        output = self.shell(self.function("build") + """
ci_tier_skips() { return 1; }
bad() { echo FAIL; }
ok() { echo PASS; }
cargo() { echo 'kconfig_to_cargo: selection refused' >&2; return 2; }
build hdmi --release
""", CARGO="cargo")
        self.assertIn("FAIL", output)
        self.assertIn("cargo exited 2", output)
        self.assertIn("kconfig_to_cargo: selection refused", output)

    def test_arm_build_first_warning(self):
        with tempfile.TemporaryDirectory() as work:
            config = gate.base(work, "generic", "aarch64", [])
            # The real build checker sees cargo succeed with one allowed and one rejected warning.
            with tempfile.NamedTemporaryFile(mode="w", dir=work, delete=False) as cargo:
                cargo.write("#!/bin/sh\necho 'warning: embedding prod pubkey' >&2\n"
                            "echo 'warning: unused import in arm kernel' >&2\n"
                            "echo 'warning: second diagnostic' >&2\n")
            os.chmod(cargo.name, 0o755)
            noise = re.search(r"^A64_KNOWN_NOISE=.*$", self.script, re.M).group()
            common = "\n".join([noise, self.function("a64_first_diagnostic"),
                                self.function("ci_kflush"), self.function("a64_kbuild_out"), """
a64_kbuild() { a64_kbuild_out "$@"; }
ci_row_begin() { return 0; }
ci_row_end() { :; }
bad() { echo FAIL; FAIL=$((FAIL + 1)); }
CI_KPEND_A64=qemu
CI_KB_ENV0_SH=
FAIL=0
"""])
            row = self.function("gate_rows_aarch64_kernel_build", (ROOT / "tools/gate/rows/gate.sh").read_text())
            for call in ("ci_kflush a64", row + "\ngate_rows_aarch64_kernel_build"):
                with self.subTest(call=call.splitlines()[-1]):
                    output = self.shell(common + "\n" + call + '\necho "failures=$FAIL"',
                                        CARGO=cargo.name, AARCH64_CONFIG=config,
                                        A64_KERNEL_OUT=f"{work}/kernel", A64_IMG_OUT=f"{work}/kernel.img",
                                        A64_KERNEL=f"{work}/kernel")
                    self.assertIn("did NOT build", output)
                    self.assertIn("failures=1", output)
                    self.assertIn("warning: unused import in arm kernel", output)
                    self.assertNotIn("embedding prod pubkey", output)
                    self.assertNotIn("second diagnostic", output)

    def test_pci_ecam_from_config(self):
        script = "\n".join([self.function("kconf_val"), self.function("x86_pci_row"), """
logged() { "$@"; }
make() {
    for arg; do
        case "$arg" in
            X86_64_KCONFIG=*) printf '%s\n' 'CONFIG_X86_PCI_ECAM_BASE=0xABC00000' >"${arg#*=}" ;;
            X86_64_IMG=*) touch "${arg#*=}" ;;
        esac
    done
}
row_disk() { touch "$2"; }
par_ready() { :; }
bad() { echo FAIL; }
ok() { echo PASS; }
x86_qemu() {
    cat >"$2" <<EOF
[PCI] host bridge: ECAM $ECAM_LOG (kconfig)
[PCI] bus 0 enumeration: 2 function(s) found
 1b36:0010 PCI
[NVME] controller 00:01.0 ns1
[NVME] completions by interrupt
[NVME] by interrupt: 1 taken
[FS] Block device OK
[FS] FAT32 mounted at /fat
[NVME] prp selftest PASS
EOF
}
mkdir -p "$AZOS_OUT/build"
x86_pci_row pci "" PASS
"""])
        with tempfile.TemporaryDirectory() as work:
            for value, verdict in (("0xabc00000", "PASS"), ("0xe0000000", "FAIL")):
                with self.subTest(value=value):
                    output = self.shell(script, AZOS_OUT=work, CI_LOG_DIR=work, ECAM_LOG=value)
                    self.assertIn(verdict, output.splitlines()[0])

    def test_stall_dump_judge(self):
        parser = self.function("stall_dump_paths")
        checker = parser + "\n" + self.function("stall_check")
        report = ("stalled: 20 s of console silence before the marker; state dumped twice: "
                  "/home/box/azos-out/AzOS-317060d6a0-a66e9548/build/ci-logs/stall-stall-attach-rv-boot.stall-a.txt "
                  "/home/box/azos-out/AzOS-317060d6a0-a66e9548/build/ci-logs/stall-stall-attach-rv-boot.stall-b.txt")
        call = checker + '\nstall_check "$REPORT"; echo "rc=$?"'
        result = self.shell(parser + '\nstall_dump_paths "$REPORT"', REPORT=report)
        self.assertEqual(result.splitlines(), report.split("dumped twice: ", 1)[1].split())
        with tempfile.TemporaryDirectory(prefix="stall+row-") as work:
            a = Path(work, "stall-a.txt")
            b = Path(work, "stall-b.txt")
            output = f"stalled: state dumped twice: {a} {b}\r"
            result = self.shell(call, REPORT=output)
            self.assertIn(f"stall dump missing: {a}", result)
            self.assertIn("rc=2", result)
            a.write_text("==== dump a  23:59:55  isa riscv64\n"
                         "approximate: this build has no frame pointers\n"
                         "hart 0: pc=0x1234 kernel+0x4\n"
                         "task table (1)\nBlocked\ninterrupt controller:\n")
            b.touch()
            result = self.shell(call, REPORT=output)
            self.assertIn(f"stall dump empty: {b}", result)
            self.assertIn("rc=2", result)
            b.write_text("==== dump b  00:00:05  isa riscv64\n")
            self.assertEqual(self.shell(call, REPORT=output).strip(), "rc=0")
            b.write_text("==== dump b  23:59:56  isa riscv64\n")
            self.assertIn("dumps not 10 s apart", self.shell(call, REPORT=output))
            self.assertIn("rc=1", self.shell(call, REPORT="canary failed as it must"))
            produce = self.function("stall_report")
            b.unlink()
            result = self.shell(produce + "\nSTALL_VERDICT=stalled; stall_report", STALL_PREFIX=work + "/stall")
            self.assertIn("attach incomplete", result)
            self.assertNotIn("dumped twice:", result)
            self.assertIn("rc=2", self.shell(call, REPORT=result))
            result = self.shell(produce + "\nSTALL_VERDICT=failed; stall_report", STALL_PREFIX=work + "/stall")
            self.assertIn("watcher did not write a verdict", result)
            self.assertIn("rc=2", self.shell(call, REPORT=result))

    def test_behavior_engine_judge(self):
        checker = self.function("behave_engine_verdict")
        still = "[BEHAVESMOKE] PASS: no motion without upstream command\n"
        enabled = "[behave] L1 switch read: enabled\n"
        disabled = "[behave] L1 switch read: disabled\n"
        turn = "[behave] L1 chose limit (60,20) at front mm=300 ml=turn\n"
        stop = "[behave] L1 chose limit (0,0) at front mm=100 ml=stop\n"
        with tempfile.TemporaryDirectory() as work:
            log = Path(work, "engine.log")
            for want, body, rc in (
                ("PASS", enabled + turn + stop + still, 0), ("FAIL", disabled + still, 0),
                ("PASS", enabled + still, 1), ("PASS", enabled + turn + still, 1),
                ("PASS", enabled + stop + turn + still, 1),
                ("PASS", enabled + turn.replace("ml=turn", "ml=off") + stop + still, 1),
                ("FAIL", disabled + turn + still, 1),
                ("FAIL", enabled + still, 1), ("PASS", disabled + still, 1),
                ("FAIL", still, 1), ("FAIL", disabled, 1),
                ("FAIL", disabled + enabled + still, 1),
                ("FAIL", disabled + still + "[FATAL] kernel fault\n", 1),
                ("FAIL", "[BEHAVESMOKE] FAIL: turn at 300 mm false, stop at 100 mm true\n", 1),
            ):
                with self.subTest(want=want, body=body):
                    log.write_text(body)
                    output = self.shell(checker + '\nbehave_engine_verdict "$LOG" "$WANT"; echo "rc=$?"',
                                        LOG=str(log), WANT=want)
                    self.assertIn(f"rc={rc}", output)

    def test_behavior_engine_binds_its_robot_image_table(self):
        checker = self.function("behave_engine_verdict")
        row = self.function("behave_engine_row")
        stubs = r"""
make_disk() {
    local target
    for target; do
        printf '%s\n' "$KCONFIG_CONFIG" >"$target"
    done
}
row_disk() { [ "$(cat "$1")" = "$KCONFIG_CONFIG" ] && cp "$1" "$2"; }
kbuild() {
    [ "$(cat "$AZOS_OUT/build/image_hashes.rs")" = "$ROBOT_PRIMARY_CONFIG" ] || return 1
    printf '%s\n' "$KCONFIG_CONFIG" >"$KERNEL"
}
a64_kbuild() {
    [ "$(cat "$AZOS_OUT/build/image_hashes_aarch64.rs")" = "$ROBOT_AARCH64_CONFIG" ] || return 1
    printf '%s\n' "$AARCH64_CONFIG" >"$A64_IMG"
}
boot_stub() {
    local kernel disk arg
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -kernel) kernel="$2"; shift ;;
            -drive) disk="${2#file=}"; disk="${disk%%,*}"; shift ;;
        esac
        shift
    done
    [ "$(cat "$kernel")" = "$(cat "$disk")" ] || return 1
    [ "$(cat "$kernel")" = "$EXPECTED" ] || return 1
    [ "$(cat "$TABLE")" = "$KCONFIG_CONFIG" ] || return 1
    echo '[behave] L1 switch read: enabled'
    echo '[behave] L1 chose limit (60,20) at front mm=300 ml=turn'
    echo '[behave] L1 chose limit (0,0) at front mm=100 ml=stop'
    echo '[BEHAVESMOKE] PASS: no motion without upstream command'
}
ok() { echo ok; }
bad() { echo FAIL; }
mkdir -p "$AZOS_OUT/build"
behave_engine_row "engine" "$ISA" behave-smoke PASS
"""
        for isa, config, table in (("rv", "robot-rv", "image_hashes.rs"),
                                   ("arm", "robot-arm", "image_hashes_aarch64.rs")):
            with self.subTest(isa=isa), tempfile.TemporaryDirectory() as work:
                output = self.shell(checker + "\n" + row + "\n" + stubs,
                                    ISA=isa, AZOS_OUT=work, CI_LOG_DIR=work, KCONFIG_CONFIG="generic",
                                    ROBOT_PRIMARY_CONFIG="robot-rv", ROBOT_AARCH64_CONFIG="robot-arm",
                                    EXPECTED=config, TABLE=f"{work}/build/{table}",
                                    KERNEL=f"{work}/rv-kernel", A64_IMG=f"{work}/arm-kernel",
                                    QEMU="boot_stub", QEMU_RV="boot_stub", QEMU_A64="boot_stub")
                self.assertIn("ok", output)
                self.assertNotIn("FAIL", output)
                self.assertEqual(Path(work, "build", table).read_text().strip(), "generic")  # out-dir-lint: ok

    def test_literal_baseline_rejects_growth(self):
        with tempfile.TemporaryDirectory() as work, redirect_stdout(StringIO()):
            source = Path(work) / gate.azos_tools.GATE_TEMPLATE
            source.parent.mkdir(parents=True)
            existing = "grep -F '[MM] 32 MiB at 0x80000000' log\n"
            source.write_text(existing)
            baseline = Path(work) / literals.BASELINE
            baseline.parent.mkdir(parents=True)
            self.assertEqual(literals.check(work, write=True), 0)
            self.assertEqual(literals.check(work), 0)
            for marker in ('"[MM] RAM 64 MiB"', '"[MM] base 0x90000000"', '"[MM] 2 pages"'):
                with self.subTest(marker=marker):
                    source.write_text(existing + f"expect {marker}\n")
                    self.assertEqual(literals.check(work), 1)

    def test_image_requires_elf(self):
        run = subprocess.run([sys.executable, entry.__file__, "--image"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("at least one ELF", run.stderr)
        with tempfile.TemporaryDirectory() as work:
            image = Path(work) / "native.elf"
            image.write_bytes(entry.crafted(entry.REALIGN))
            self.assertEqual(subprocess.run([sys.executable, entry.__file__, "--image", image]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
