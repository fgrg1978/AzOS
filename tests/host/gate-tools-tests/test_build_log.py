# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A build that fails for a gate row says why: `logged` on stub commands, and no gate source that hides one."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
GATE = REPO / "tools/gate"
LEDGER = (GATE / "ci/area/gate-ledger.sh").read_text()
STUBS = ("set -uo pipefail; PASS=0; FAIL=0; CI_ROW_LABEL='usb: a row'\n"
         "ci_console_judge() { :; }; ci_console_drop() { :; }; ci_time_row() { :; }\n")
BROKEN = "broken() { echo 'error: the cause'; seq 1 40; echo 'the last line'; return 3; }\n"

COMMAND = r'(?:make\b(?! -n\b| -s x86-pc-prereq\b)|"\$CARGO" build\b|kbuild\b|bash "\$REPO_ROOT/tools/build/hyp_mon\.sh")'
HIDDEN = re.compile(r'(?<!logged )(?<![\w-])' + COMMAND + r'(?:"[^"\n]*"|[^;|&"\n])*>/dev/null 2>&1')


def hidden_builds(text):
    joined = re.sub(r"\\\n\s*", " ", "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#")))
    return [m[0] for m in HIDDEN.finditer(joined)]


class BuildLog(unittest.TestCase):
    def run_rows(self, script):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(["bash", "-c", STUBS + LEDGER + BROKEN + script], capture_output=True, text=True,
                               env={"CI_LOG_DIR": d, "PATH": "/usr/bin:/bin"}, check=False)
            logs = {p.name: p.read_text() for p in Path(d).iterdir()}
        self.assertEqual(r.stderr, "")
        return r.stdout, logs

    def test_failure_shows_cause_and_log(self):
        out, logs = self.run_rows("logged broken || bad; echo status $?")
        self.assertRegex(out, r"^FAIL\n      build failed \(exit 3\): broken\n      \| error: the cause\n")
        self.assertRegex(out, r"      \| 40\n      \| the last line\n      build log: .*/build-usb--a-row\.log\n")
        self.assertNotIn("| 20\n", out)
        self.assertEqual(list(logs), ["build-usb--a-row.log"])
        self.assertIn("\n20\n", logs["build-usb--a-row.log"])

    def test_status_is_kept(self):
        self.assertIn("status 3\n", self.run_rows("logged broken; echo status $?")[0])

    def test_subshell_failure_reaches_the_row(self):
        self.assertIn("error: the cause", self.run_rows('img="$(logged broken && echo img)" || bad')[0])

    def test_note_is_printed_once(self):
        out, _ = self.run_rows("logged broken || bad; bad; logged broken; ok; bad")
        self.assertEqual((out.count("the cause"), out.count("FAIL"), out.count("ok\n")), (1, 3, 1))

    def test_second_failure_shows_itself(self):
        out, _ = self.run_rows("logged broken || bad; logged ls /no/such/file || bad")
        self.assertNotIn("the cause", out.split("FAIL")[2])
        self.assertIn("/no/such/file", out.split("FAIL")[2])

    def test_no_gate_source_hides_a_build(self):
        sources = [GATE / "ci/ci_check.sh.in", *GATE.glob("ci/area/*.sh"), *GATE.glob("rows/**/*.sh")]
        self.assertGreater(len(sources), 40)
        self.assertEqual({str(p.relative_to(REPO)): h for p in sources if (h := hidden_builds(p.read_text()))}, {})

    def test_reader_sees_a_hidden_build(self):
        for line in ('make "$1" >/dev/null 2>&1 || bad', 'A="$b" "$CARGO" build --select "x;y" \\\n    >/dev/null 2>&1',
                     'if ! make disk.img >/dev/null 2>&1; then', 'kbuild "qemu" >/dev/null 2>&1'):
            self.assertEqual(len(hidden_builds(line)), 1, line)
        for line in ('logged make "$1" || bad', '# make x >/dev/null 2>&1', 'make x || ls >/dev/null 2>&1'):
            self.assertEqual(hidden_builds(line), [], line)


if __name__ == "__main__":
    unittest.main()
