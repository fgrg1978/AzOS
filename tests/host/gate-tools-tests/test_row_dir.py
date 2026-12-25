# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/gate"))
import gate_rows


class RowDirectoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        for folder in ("par", "qtap"):
            (self.work / folder).mkdir()

    def run_par(self, body):
        engine = gate_rows.functions(gate_rows.azos_tools.gate_text())
        names = ("par", "par_run_row", "par_seg_close", "par_seg_open", "par_reap",
                 "par_drain", "par_job_running", "par_running", "hyp_monitor_row")
        functions = "\n".join(engine[name][2] for name in names if name in engine)
        setup = r'''
CI_LOG_ABS="$PWD" CI_LOG_DIR="$PWD" PAR_DIR="$PWD/par" CI_QTAP_DIR="$PWD/qtap"
CI_TIER=full GATE_QEMU_MAX=4 PAR_HEAD=1 PAR_N=0 PAR_JOB= PAR_KEY= PAR_SEG= PAR_SEEN=
PASS=0 FAIL=0 SKIP=0 PAR_PID=()
MAIN_TIMING="$PWD/timing" CI_TIMING="$MAIN_TIMING"
ci_ledger() { :; }
par_wait_needs() { :; }
par_qemu_count() { echo 0; }
qemu_wait() { :; }
par_job_done() { [ -f "$PAR_DIR/$1.done" ]; }
exec 7>&1
'''
        result = subprocess.run(["bash", "-c", functions + setup + body], cwd=self.work,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20)
        if result.returncode:
            logs = "".join(log.read_text() for log in sorted(self.work.glob("par/*/*.log")))
            self.fail(result.stdout + logs)

    def test_serial_and_nested_rows_restore_the_callers_directory(self):
        self.run_par(r'''
set -u
export ROW_DIR=caller
CI_JOBS=1
record() {
    bash -c 'test -d "$ROW_DIR" && printf "%s\n" "$ROW_DIR" >"$1"' -- "$1" || exit 1
}
outer() {
    record outer
    par -h inner record inner
    test "$ROW_DIR" = "$(cat outer)" || exit 1
}
par -h outer outer
CI_JOBS=2
par -h -s serial record serial
test "$ROW_DIR" = caller
''')
        dirs = {(self.work / name).read_text().strip() for name in ("outer", "inner", "serial")}
        self.assertEqual(len(dirs), 3)

    def test_overlapping_hyp_rows_read_their_own_log_and_image(self):
        mock = self.work / "mock-boot"
        mock.write_text(r'''#!/bin/bash
while [ "$1" != -kernel ]; do shift; done
if [ "$ROW_CASE" = A ]; then
    touch first_booting
    for ((i=0; i<100; i++)); do
        [ -f second_finished ] && break
        sleep .05
    done
    [ -f second_finished ] || exit 1
fi
cat "$2"
''')
        mock.chmod(0o700)
        self.run_par(r'''
CI_JOBS=2 HYP_MON_ROWS=1 HYP_WAIT='^boot [AB]$' QEMU_A64="$CI_LOG_DIR/mock-boot" A64_IMG="$CI_LOG_DIR/build.img"
ok() { PASS=$((PASS + 1)); echo ok; }
bad() { FAIL=$((FAIL + 1)); echo FAIL; }
a64_kbuild() { printf 'boot %s\n' "$ROW_CASE" >"$A64_IMG"; }
hyp_mon_blob() { :; }
par_ready() { : >"$PAR_DIR/$PAR_JOB.ready"; }
boot() {
    hyp_monitor_row "$ROW_CASE" hyp-monitor-row pass "boot $ROW_CASE"
    [ "$ROW_CASE" = B ] && touch second_finished
}
ROW_CASE=A par -h A boot
for ((i=0; i<100; i++)); do
    [ -f first_booting ] && break
    sleep .05
done
[ -f first_booting ] || exit 1
ROW_CASE=B par -h B boot
par_drain
test "$PASS:$FAIL" = 2:0
''')

    def test_lint_rejects_artifacts_in_calls_and_helpers(self):
        source = '''
helper() { cp input "$ROW_DIR/kernel.img"; }
row() {
    if helper; then echo boot >"${ROW_DIR}/console.log"; fi
    # echo ignored >/tmp/ignored.log
}
par -n 2 -s "$dynamic_key" row input
'''
        baseline = self.work / "baseline.tsv"
        baseline.write_text("")
        self.assertEqual(gate_rows.check_row_paths(source, baseline), 0)
        for private, shared in (("$ROW_DIR/kernel.img", "$CI_LOG_DIR/kernel-$want.img"),
                                ("${ROW_DIR}/console.log", "/tmp/console.log"),
                                ("row input", "row input.img")):
            with self.subTest(path=shared), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(gate_rows.check_row_paths(source.replace(private, shared), baseline), 1)
                self.assertIn(shared.split()[-1], out.getvalue())

    def test_the_shared_volume_a_helper_copies_is_no_artifact_of_the_row_and_its_copy_is(self):
        row = '''
row() { row_disk "$AZOS_OUT/build/disk-sh.img" "$ROW_DIR/disk.img" A=1; make_disk $AZOS_OUT/build/disk.img $AZOS_OUT/build/disk-a.img; }
par "row" row
'''
        baseline = self.work / "baseline.tsv"
        baseline.write_text("")
        self.assertEqual(gate_rows.check_row_paths(row, baseline), 0)
        for own, other in (("$ROW_DIR/disk.img", "$CI_LOG_DIR/disk.img"), ("row_disk", "cp"), ("make_disk", "logged make")):
            with self.subTest(other=other), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate_rows.check_row_paths(row.replace(own, other), baseline), 1)

    def test_lint_follows_a_name_of_the_row_directory(self):
        row = '''
row() {
    local work="$ROW_DIR/held" base=$ROW_DIR/boot
    echo boot >"$work/boot.log"; cp input "$base.img"; cp "${base:?}.img" copy
}
par "row" row
'''
        baseline = self.work / "baseline.tsv"
        baseline.write_text("")
        self.assertEqual(gate_rows.check_row_paths(row, baseline), 0)
        for own, other in (('work="$ROW_DIR/held"', 'work="$CI_LOG_DIR/held"'),
                           ('base=$ROW_DIR/boot', 'base=$ROW_DIR/boot; base=/tmp/boot'),
                           ('base=$ROW_DIR/boot', 'base=$ROW_DIR/../boot'),
                           ('echo boot', 'for work in /tmp/a; do :; done; echo boot'),
                           ('$work/boot.log', '$work/../boot.log')):
            with self.subTest(other=other), contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(gate_rows.check_row_paths(row.replace(own, other), baseline), 1)
                self.assertIn("shared row artifact", out.getvalue())


if __name__ == "__main__":
    unittest.main()
