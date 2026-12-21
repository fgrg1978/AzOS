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
make() {
    for arg; do
        case "$arg" in
            X86_64_KCONFIG=*) printf '%s\n' 'CONFIG_X86_PCI_ECAM_BASE=0xABC00000' >"${arg#*=}" ;;
            X86_64_IMG=*) touch "${arg#*=}" ;;
        esac
    done
}
fresh_disk() { touch "$1"; }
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
