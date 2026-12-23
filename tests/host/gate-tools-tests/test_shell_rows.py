#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the shell rows of the gate wait for and what they boot, run on stubs (no QEMU, no build).
Run: python3 tests/host/gate-tools-tests/test_shell_rows.py"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
import azos_tools  # noqa: E402

SCRIPT = azos_tools.gate_text(REPO)


def function(name):
    """The definition of `name`, by the indentation of its closing brace."""
    start = re.search(rf"^( *){name}\(\) \{{", SCRIPT, re.M)
    line = SCRIPT[start.start():SCRIPT.index("\n", start.start())]
    if line.rstrip().endswith("}"):
        return line
    end = f"\n{start[1]}}}"
    return SCRIPT[start.start():SCRIPT.index(end, start.end()) + len(end)]


def bash(body, *args, **env):
    return subprocess.run(["bash", "-uo", "pipefail", "-c", body, "test", *map(str, args)], cwd=REPO,
                          env={**os.environ, **env}, text=True, capture_output=True)


class ConsoleLines(unittest.TestCase):
    """The console ends a line with `\\n\\r`: `^` must still mean the start of what the guest printed."""

    def seen(self, console, pattern):
        with tempfile.NamedTemporaryFile() as log:
            log.write(console)
            log.flush()
            return bash(function("qgrep") + "\n" + function("log_lines") + '\nlog_lines "$1" "$2"',
                        log.name, pattern).stdout.splitlines()

    def test_the_ctrl_c_row_sees_the_flood_it_waits_for(self):
        row = SCRIPT[SCRIPT.index('"sh: ctrl-c stops a job ($ush_isa)"'):]
        pattern = re.search(r"^!yes\n#wait (.*)$", row, re.M)[1]
        flood = b"azos$ yes\n\r" + b"y\n\r" * 3
        self.assertEqual(self.seen(flood, pattern), ["y"] * 3)
        self.assertEqual(self.seen(b"\n\razos$ yes\n\r", pattern), [], "the typed line is not the flood")

    def test_a_long_log_is_read_to_its_end(self):
        self.assertEqual(len(self.seen(b"y\n\r" * 200_000, "^y$")), 200_000)

    def test_the_script_runner_waits_on_console_lines(self):
        runner = function("ushell_row")
        for step in ("wait", "count"):
            with self.subTest(step=step):
                at = runner.index(f'"${{line#\\#{step} }}" != "$line"')
                self.assertIn('log_lines "$log"', runner[at:re.compile(r"^ *fi$", re.M).search(runner, at).start()])


class ImageTable(unittest.TestCase):
    def test_the_robot_cell_joins_the_table_before_the_first_one_is_made(self):
        export = SCRIPT.index('export TABLE_KCONFIG_OUT="$AZOS_OUT" TABLE_KCONFIG_ALSO="$ROBOT_PRIMARY_CONFIG"')
        self.assertLess(SCRIPT.index('gate_config "$GATE_ROBOT_DEFC_RV" "$ROBOT_PRIMARY_CONFIG"'), export)
        self.assertLess(export, SCRIPT.index('"${CI_TABLE_MAKE[@]}" $AZOS_OUT/build/image_hashes.rs'))


PORT_STUBS = r"""
note() { echo "$*" >>"$CALLS"; }
has() { grep -qx "CONFIG_USERSPACE_$USH_PORT=y" "$KCONFIG_CONFIG" && echo with || echo without; }
make_disk() { note "make_disk $(has) $(basename "$1") $(basename "$2")"; echo "$(has)" >"$1"; }
kbuild() { note "kbuild $(has)"; echo kernel >"$KERNEL"; }
a64_kbuild() { KCONFIG_CONFIG="$AARCH64_CONFIG" note "a64_kbuild $(KCONFIG_CONFIG="$AARCH64_CONFIG" has)"; echo kernel >"$A64_IMG"; }
ushell_row() { note "boot volume $(cat "$USH_IMG")"; }
bad() { echo FAIL; }
"""


class PortRows(unittest.TestCase):
    def run_row(self, isa, port):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            (work / "build").mkdir()  # out-dir-lint: ok
            cells = {}
            for var, arch in (("PRIMARY_CONFIG", "riscv64"), ("AARCH64_CONFIG", "aarch64")):
                cells[var] = str(work / f"{arch}.config")
                (work / f"{arch}.config").write_text(
                    (REPO / f"config/defconfigs/generic-sbc-{arch}-dev+qemu+native+gui.config").read_text())
                subprocess.run([sys.executable, "-m", "olddefconfig"], cwd=REPO, check=True, capture_output=True,
                               env={**os.environ, "KCONFIG_CONFIG": cells[var]})
            run = bash(PORT_STUBS + function("port_shell_row") + '\nport_shell_row "$@"', "a row", isa, "qemu", "PASS",
                       USH_PORT=port, AZOS_OUT=tmp, ROW_DIR=tmp, CI_LOG_DIR=tmp, CALLS=str(work / "calls"), KERNEL=str(work / "k"),
                       A64_IMG=str(work / "k64"), KCONFIG_CONFIG=cells["PRIMARY_CONFIG"], **cells)
            calls = work / "calls"
            return calls.read_text().splitlines() if calls.exists() else [run.stdout + run.stderr]

    def test_a_port_row_boots_its_program_and_leaves_the_shared_volume_without_it(self):
        for isa, build, disk, table in (("rv", "kbuild", "disk-sh.img", "image_hashes.rs"),
                                        ("arm", "a64_kbuild", "disk-aarch64-sh.img", "image_hashes_aarch64.rs")):
            for port in ("FD", "RG"):
                with self.subTest(isa=isa, port=port):
                    self.assertEqual(self.run_row(isa, port), [
                        f"make_disk with {disk} {table}", f"{build} with", f"make_disk without {disk} {table}", "boot volume with"])


X86_STUBS = r"""
note() { echo "$*" >>"$CALLS"; }
ok() { echo PASS; }; bad() { echo FAIL; }
qemu_count() { echo 0; }
par_ready() { [ -n "${READY:-}" ] || note ready; READY=1; }
stall_setup() { STALL_ARGS=(); }; stall_watch() { :; }; stall_settle() { :; }; stall_finish() { :; }; stall_report() { :; }
x86_kernel_check() { [ "$(cat "$1.features")" = "$WANT_FEATS" ]; }
x86_kbuild() { note "kbuild $1 ${X86_KBUILD_ARGS%% X86_64_TARGET_DIR=*}"; echo kernel >"$2"; echo "$1" >"$2.features"; }
make_disk() { note "make_disk $(basename "$1") ${*:2}"; echo volume >"$1"; cp "$1" "$1.pristine"; }
"""

X86_QEMU = r"""#!/usr/bin/env bash
echo "qemu $*" >>"$CALLS"
touch "$AZOS_OUT/build/x86_64/OTHER.elf"  # another row builds an image meanwhile
printf '[OTA] Boot marked good\n\razos$ '
while IFS= read -r -d $'\r' line; do
    printf '%s\n\r' "$line"
    case "$line" in power*) printf '%s\n\r' "[POWER] sync by tid 9" "[ORDERLY] filesystems: 1" "[ORDERLY] disk: flush ok" "[POWER] ${line#power } by tid 9"; exit 1 ;; esac
    [ "$line" = "wc < /fat/DUR.TXT" ] && printf '1 1 11\n\r'
    printf 'azos$ '
done
"""


class X86Rows(unittest.TestCase):
    """The x86_64 half of the shell rows: which kernel, volume and machine a row boots."""

    def run_row(self, call, feats, **env):
        with tempfile.TemporaryDirectory(dir=os.environ.get("AZOS_OUT")) as tmp:
            work = Path(tmp)
            (work / "build/x86_64").mkdir(parents=True)  # out-dir-lint: ok (a scratch tree)
            (work / "qemu").write_text(X86_QEMU)
            (work / "qemu").chmod(0o755)
            names = "\n".join(re.findall(r"^GATE_\w*DEFC_X86=\S+$", SCRIPT, re.M))
            body = "\n".join([X86_STUBS, names, (REPO / "tools/lib/volume_stale.sh").read_text(), *map(function, (
                "qgrep", "log_lines", "ushell_row")), call])
            body = "ci_lx_feats() { false; }; ci_robot_feats() { case \",$1,\" in *,use-robot,*) ;; *) false ;; esac; }\n" + body
            run = bash(body, AZOS_OUT=tmp, CI_LOG_DIR=tmp, CALLS=str(work / "calls"), QEMU_X86=str(work / "qemu"), KERNEL="k",
                       GATE_CELLS=str(REPO / "config/defconfigs"), A64_IMG="k64", RECOVERY_PROMPT_RE="robot> ", WANT_FEATS=feats, **env)
            calls = (work / "calls").read_text().splitlines() if (work / "calls").exists() else []
            return run.stdout + run.stderr, [c.replace(tmp, "OUT") for c in calls]

    ROW = 'ushell_row "a row" x86 "$WANT_FEATS" PASS "echo hello" 20 hello'

    def test_the_volume_is_made_from_the_configuration_of_the_kernel(self):
        for own in ("ush-x86-lxrt", "desktop"):
            with self.subTest(configuration=own):
                env = {} if own == "ush-x86-lxrt" else {"USH_X86_DEFCONFIG": "OWN/desktop.defconfig"}
                out, calls = self.run_row(self.ROW, "spawn-log", **env)
                self.assertIn("PASS", out)
                cell = f"X86_64_DEFCONFIG={'OUT' if not env else 'OWN'}/{own}.defconfig X86_64_KCONFIG=OUT/build/x86_64-{own}.config"
                self.assertEqual(calls[:2], [f"kbuild spawn-log {cell}", f"make_disk disk-x86_64.img {cell}"])


if __name__ == "__main__":
    unittest.main()
