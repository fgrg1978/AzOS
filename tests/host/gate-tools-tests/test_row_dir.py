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
import row_paths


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

    def judge(self, text, allowed=""):
        """The findings of a gate text, each without its advice."""
        baseline = self.work / "baseline.tsv"
        baseline.write_text(allowed)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            red = gate_rows.check_row_paths(text, baseline)
        found = [line.split(";")[0].removeprefix("gate_rows: ") for line in out.getvalue().splitlines()]
        self.assertEqual(red, int(bool(found)))
        return found

    def assert_red(self, text, changes, path):
        """Each change of a text that is clean makes `path` a shared artifact."""
        self.assertEqual(self.judge(text), [])
        for own, other in changes:
            with self.subTest(other=other):
                self.assertIn(own, text)
                self.assertTrue([f for f in self.judge(text.replace(own, other)) if f.endswith("artifact " + path)])

    def test_private_folder_reaches_callee(self):
        text = """
boot() {
    local isa="$1" state="$2"
    swtpm --tpmstate dir="$state" >"$state/tpm.log"; cp k "$work/k.img"; cp k "$2/k2.img"
}
up() {
    boot "$@" && return 0
}
row() {
    local work="$ROW_DIR/w" state="$ROW_DIR/s"
    mkdir -p "$work"
    up "$1" "$state" || return
}
other() {
    local work="$ROW_DIR/o"
    if ! boot x86_64 "$work" fast; then bad; fi
}
par "row" row rv
par "other" other
"""
        calls = (("boot x86_64 \"$work\"", 'boot x86_64 "$CI_LOG_DIR"'), ("boot x86_64 ", "boot $flags "), ("boot x86_64 ", "boot "),
                 ("boot x86_64 \"$work\" fast", "logged_by boot"),
                 ("boot x86_64 \"$work\" fast", 'boot x86_64 "$work" && boot x86_64 /tmp/a'))
        for path in ("$state/tpm.log", "$2/k2.img"):
            self.assert_red(text, calls, path)
        self.assert_red(text, ((' state="$ROW_DIR/s"', ' state="$CI_LOG_DIR/s"'), ('    boot "$@"', '    shift; boot "$@"'),
                               ('    boot "$@"', '    boot x "$@"'), ('par "other" other', 'par "other" boot x "$ROW_DIR/o"')), "$2/k2.img")
        self.assert_red(text, (('work="$ROW_DIR/o"', "work=/tmp/o"), ('work="$ROW_DIR/o"', 'wide="$ROW_DIR/o"'),
                               ('local work="$ROW_DIR/o"', 'work="$ROW_DIR/o" true'),
                               ('local isa="$1"', 'local work isa="$1"')), "$work/k.img")

    def test_scratch_folder_is_private(self):
        text = """
row() {
    local dir
    dir="$(mktemp -d "$AZOS_OUT/row.XXXXXX")" || return
    echo boot >"$dir/boot.log"
}
par "row" row
"""
        self.assert_red(text, (('mktemp -d "$AZOS_OUT/row.XXXXXX"', 'dirname "$AZOS_OUT/row"'), ("|| return", '|| dir="$CI_LOG_DIR"')),
                        "$dir/boot.log")

    def test_one_maker_writes_folder(self):
        text = """
row() {
    local base="$CI_LOG_DIR/state"
    if mkdir "$base" 2>/dev/null; then
        make_state >"$base/make.log"
    fi
    cat "$base/make.log"
}
par "row" row
"""
        self.assert_red(text, (('if mkdir "$base"', 'if mkdir -p "$base"'), ('    cat "$base', '    echo >"$base'),
                               ('local base', 'base=/tmp/a; local base')), "$base/make.log")

    def test_volume_only_helpers_read(self):
        text = """
row() {
    local vol
    case "$1" in
        rv) vol="$AZOS_OUT/build/disk.img" ;;
        *) vol=$AZOS_OUT/build/disk-a.img ;;
    esac
    [ -f "$vol" ] || { echo "no $vol"; return; }
    make_disk "$vol" "$table" && row_disk "$vol" "$ROW_DIR/disk.img" && boot "$ROW_DIR/disk.img"
}
boot() {
    qemu "$1"
}
par "row" row rv
"""
        self.assert_red(text, (('&& boot "$ROW_DIR/disk.img"', '&& boot "$vol"'), ('    qemu "$1"', '    qemu "$vol"'),
                               ('row_disk "$vol"', 'cp "$vol"'), ('echo "no $vol"', 'echo "$(rm "$vol")"')),
                        "$AZOS_OUT/build/disk.img")
        self.assertEqual(self.judge(text.replace('    qemu "$1"', '    local vol="$1"; qemu "$vol"')), [])

    def test_baseline_never_rises(self):
        text = 'row() {\n    cp k "$CI_LOG_DIR/k.img"\n}\npar "row" row\n'
        baseline = self.work / "baseline.tsv"
        for allowed, red in (("", 1), ("row\t$CI_LOG_DIR/k.img\t2\n", 0)):
            baseline.write_text(allowed)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(row_paths.write_row_paths(text, baseline), red)
            self.assertEqual(baseline.read_text() == allowed, bool(red))
        self.assertEqual(self.judge(text, baseline.read_text()), [])


if __name__ == "__main__":
    unittest.main()
