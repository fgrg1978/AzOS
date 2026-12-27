# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""GATE_BUILD_JOBS (tools/gate/gate_lanes.py): a small gate of fake rows, made of the real gate's own row functions,
gives the same verdicts, counts, ledger and skips in one lane and in several."""
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import gate_lanes  # noqa: E402
import serial_rows  # noqa: E402
import gate_rows  # noqa: E402
import row_kernels  # noqa: E402

TOOL = REPO / "tools/gate/gate_lanes.py"
REAL = ("par", "par_run_row", "par_seg_open", "par_seg_close", "par_reap", "par_drain", "par_job_running", "par_job_done",
        "par_running", "par_ready", "ci_clone", "ok", "bad", "ci_fail_note", "skip_row", "ci_ledger", "fast_keeps",
        "fast_keeps_list", "fast_keeps_load", "row_table_load", "row_table_has",
        "ci_tier_skips", "ci_row", "ci_row_open", "ci_row_end", "ci_time_row", "qgrep")

HEAD = r'''
set -uo pipefail
CI_TIER=rows CI_ROWS="$(cat "$CI_ROWS_FILE")" CI_JOBS="$GATE_JOBS" PASS=0 FAIL=0 SKIP=0
mkdir -p "$AZOS_OUT"
CI_LOG_ABS="$CI_LOG_DIR" PAR_DIR="$CI_LOG_DIR/par" CI_QTAP_DIR="$CI_LOG_DIR/qtap" KERNEL="$AZOS_OUT/kernel"
mkdir -p "$PAR_DIR" "$CI_QTAP_DIR"; : >"$KERNEL"
CI_LEDGER="$CI_LOG_DIR/ledger.tsv" CI_SKIP_LOG="$CI_LOG_DIR/skips.tsv" CI_TIMING="$CI_LOG_DIR/timing.tsv" CI_ROWS_TSV="$CI_LOG_DIR/rows.tsv"
: >"$CI_LEDGER"; : >"$CI_SKIP_LOG"; : >"$CI_TIMING"; echo header >"$CI_ROWS_TSV"
MAIN_TIMING="$CI_TIMING" CI_T_LAST=$SECONDS CI_ROW_LABEL="" CI_CONSOLE_OUT="" PAR_SEEN=""
PAR_N=0 PAR_HEAD=1 PAR_PID=() PAR_JOB="" PAR_READY=0 PAR_KEY="" PAR_HOLD=0 PAR_SEG=""
printf() { case "$1" in "  %-26s"*) CI_ROW_LABEL="${2%...}" ;; esac; builtin printf "$@"; }
ci_console_judge() { :; }; ci_console_drop() { :; }; ci_layer_skips() { return 1; }; ci_key_isa() { CI_KEY_ISA=rv; }
ci_kflush() { :; }; par_wait_needs() { :; }; par_qemu_count() { echo 0; }; qemu_wait() { :; }
exec 7>&1
while IFS= read -r k; do grep -qxF -- "$k" <<<"$CI_ROWS" && builtin printf '%s\trun\n' "$k"; done \
    < <(cut -f1 "$CI_GATE_SRC/rows/fake.tsv") >"$CI_LOG_DIR/ledger_expected.tsv"

# One build at a time in one output directory, as cargo and the gate need it.
fake_build() { # fake_build <configuration>
    mkdir "$AZOS_OUT/building" 2>/dev/null || { echo "$1 shares $AZOS_OUT" >>"$CALLS/clash"; return 1; }
    echo "$1 $AZOS_OUT ${CARGO_BUILD_JOBS:-all}" >"$(mktemp "$CALLS/build.XXXXXX")"
    if [ -n "${MEET:-}" ]; then
        : >"$(mktemp "$MEET/$(basename "$AZOS_OUT").XXXXXX")"
        for ((i = 0; i < 100; i++)); do [ "$(ls "$MEET" | wc -l)" -ge 2 ] && break; sleep .05; done
    fi
    rmdir "$AZOS_OUT/building"
    [ "$1" != "qemu,broken-smoke" ]
}
boot_row() { # boot_row <label> <features> <ok|bad|skip|two>
    printf "  %-26s" "$1..."
    fake_build "$2" || { bad; echo "      the kernel did not build"; return; }
    par_ready
    case "$3" in
        ok) ok ;; bad) bad ;; skip) skip_row "$1"; echo "SKIP (no such device)" ;;
        two) ok; printf "  %-26s" "$1, again..."; ok ;;
    esac
}
alone_row() { # beside: the gates that run now, this one included
    echo $(($(ls "$CALLS" | grep -c '^started') - $(ls "$CALLS" | grep -c '^ended'))) >"$CALLS/beside"
    boot_row "$1" "$2" ok
}
lint_row() { printf "  %-26s" "$1..."; ok; }
if [ -n "${DIES_WITH:-}" ] && grep -qxF -- "$DIES_WITH" <<<"$CI_ROWS"; then echo "  FATAL: the image table did not build"; exit 1; fi
: >"$CALLS/started.$$"; trap ': >"$CALLS/ended.$$"' EXIT
'''
ROWS = r'''
ci_row "names lint" lint_row "names lint"
par "alpha boots" boot_row "alpha boots" qemu,alpha-smoke ok
par "beta boots" boot_row "beta boots" qemu,beta-smoke ok
par "alpha canary" boot_row "alpha canary" qemu,alpha-smoke ok
par "beta is red" boot_row "beta is red" qemu,beta-smoke bad
par "gamma has no device" boot_row "gamma has no device" qemu,gamma-smoke skip
par "gamma boots twice" boot_row "gamma boots twice" qemu,gamma-smoke two
par "delta does not build" boot_row "delta does not build" qemu,broken-smoke ok
par -s "fixed port" alone_row "fixed port" qemu,alpha-smoke
par "nobody asked" boot_row "nobody asked" qemu,alpha-smoke ok
ci_row "nobody asked for this lint" lint_row "nobody asked for this lint"
par_drain
'''
TAIL = r'''
if [ -s "$CI_SKIP_LOG" ]; then printf "  %-26s" "skip allowlist..."; ok; fi
printf "  %-26s" "executed-rows ledger..."
if out="$(python3 "$LEDGER_CHECK" check "$CI_LEDGER" "$CI_LOG_DIR/ledger_expected.tsv" "$CI_GATE_SRC/rows" "$CI_GATE_SRC/ledger_multi.tsv")"
then ok; else bad; echo "$out"; fi
echo "[4/4] Results: $PASS passed, $FAIL failed, $SKIP skipped (CI_TIER=rows; each is marked above); $CI_MACHINE"
[ "$FAIL" = 0 ]
'''
PAR = re.findall(r'^par (?:-s )?"([^"]+)"', ROWS, re.M)
LISTED = ["names lint"] + PAR[:-1]
GREEN = ["names lint", "alpha boots"]  # the lint has no record in the ledger: only its lane tells that it is lost


class Lanes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d, self.n = Path(tmp.name).resolve(), 0
        self.src = self.d / "gate"
        (self.src / "rows").mkdir(parents=True)
        text = gate_rows.azos_tools.gate_text()
        real = row_kernels.functions(text, gate_rows.functions(text))
        body = "\n".join(real[n][2] if real[n][2].startswith(n + "()") else "%s() {%s\n}" % (n, real[n][2]) for n in REAL)
        (self.src / "ci_check.sh").write_text(body + HEAD + ROWS + TAIL)
        (self.src / "rows/fake.tsv").write_text("".join(k + "\tn1\t-\n" for k in PAR))
        (self.src / "ledger_multi.tsv").write_text("gamma boots twice\t2\tit boots twice\n")

    def start(self, lanes, listed=LISTED, tool=TOOL, **env):
        """The fake gate, started in a new directory: (its directory, the process)."""
        self.n += 1
        d = self.d / f"run{self.n}"
        for sub in ("out", "calls", "logs"):
            (d / sub).mkdir(parents=True)
        (d / "rows").write_text("\n".join(listed) + "\n")
        env = {**os.environ, "CI_GATE_SRC": str(self.src), "AZOS_OUT": str(d / "out"), "CI_LOG_DIR": str(d / "logs"),
               "CI_ROWS_FILE": str(d / "rows"), "CALLS": str(d / "calls"), "TMPDIR": str(d), "CI_TIER": "rows", "GATE_JOBS": "8", "GATE_QEMU_MAX": "8",
               "GATE_BUILD_JOBS": str(lanes), "CI_MACHINE": "fake machine", "CARGO_BUILD_JOBS": "8",
               "LEDGER_CHECK": str(REPO / "tools/gate/ledger_check.py"), **env}
        what = ["bash", str(self.src / "ci_check.sh")] if lanes == 1 else [sys.executable, str(tool), "run"]
        return d, subprocess.Popen(what, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def gate(self, *args, **kw):
        d, p = self.start(*args, **kw)
        out, _ = p.communicate(timeout=120)
        return d, p.returncode, out

    @staticmethod
    def said(d, rc, out):
        """What a run says, whatever the order its rows ended in."""
        def lines(f, columns):
            return sorted(tuple(c[n] for n in columns) for c in gate_lanes.table(str(d / "logs" / f)))
        return {"result": gate_lanes.RESULT.findall(out), "exit": rc, "ledger": lines("ledger.tsv", (0, 1, 2)),
                "verdicts": [t for t in lines("timing.tsv", (1, 2)) if t[1] not in gate_lanes.RUN_CHECKS],
                "skips": lines("skips.tsv", (0,)), "left out": sorted(gate_lanes.TIER_SKIP.findall(out))}

    def one_and_many(self, listed=LISTED, tool=TOOL, many=(2, 3, 8)):
        """What one lane says, and what each number of lanes says."""
        return self.said(*self.gate(1, listed)), [self.said(*self.gate(n, listed, tool)) for n in many]

    @staticmethod
    def builds(d):
        return [f.read_text().split() for f in (d / "calls").glob("build.*")]

    def meet(self):
        meet = self.d / f"meet{self.n}"
        meet.mkdir()
        return meet

    def test_lanes_give_the_same_verdicts(self):
        one, many = self.one_and_many()
        self.assertEqual((one["result"], one["exit"]), ([("9", "2", "3")], 1), "the fake rows no longer have every kind of verdict")
        self.assertEqual(one["left out"], ["nobody asked", "nobody asked for this lint"])
        for other in many:
            self.assertEqual(other, one)

    def test_green_run_stays_green(self):
        one, many = self.one_and_many([k for k in LISTED if k not in ("beta is red", "delta does not build")])
        self.assertEqual((one["exit"], many), (0, [one] * 3))

    def test_lanes_build_at_the_same_time(self):
        meet = self.meet()
        d, _, out = self.gate(2, ["alpha boots", "beta boots"], MEET=str(meet))
        self.assertEqual(sorted(p.name.split(".")[0] for p in meet.iterdir()), ["out", "out-lane2"], out)
        self.assertFalse((d / "calls/clash").exists())

    def test_kernel_built_in_one_lane(self):
        d, _, out = self.gate(3, [k for k in LISTED if k != "fixed port"])
        where = {}
        for configuration, directory, _ in self.builds(d):
            where.setdefault(configuration, set()).add(directory)
        self.assertEqual([c for c, dirs in where.items() if len(dirs) > 1], [], out)
        self.assertGreater(len({x for dirs in where.values() for x in dirs}), 1)

    def test_serial_row_runs_alone(self):
        d, _, out = self.gate(3)
        self.assertEqual((d / "calls/beside").read_text().strip(), "1", out)

    def test_failed_lane_is_red(self):
        d, rc, out = self.gate(3, DIES_WITH="beta boots")
        self.assertRegex(out, r"lane \w+\.\.\. FAIL\n +it ended before its result")
        self.assertIn("=== CI FAILED ===", out)
        ran = [k for k, *_ in gate_lanes.table(str(d / "logs/ledger.tsv"))]
        self.assertEqual((rc, "alpha boots" in ran, "beta boots" in ran), (1, True, False), "the other lanes go on")

    def test_dead_lane_beside_green_rows(self):
        self.assertEqual(self.gate(2, GREEN)[1], 0)
        self.assertEqual(self.gate(2, GREEN, DIES_WITH="names lint")[1], 1)

    def test_lanes_share_the_threads(self):
        d, _, _ = self.gate(2, ["alpha boots", "beta boots"])
        self.assertEqual({b[2] for b in self.builds(d)}, {"4"})

    def test_stopped_run_stops_its_lanes(self):
        gate = self.src / "ci_check.sh"
        gate.write_text(gate.read_text().replace("-ge 2 ]", "-ge 99 ]").replace("i < 100", "i < 1200"))
        meet = self.meet()
        d, p = self.start(2, ["alpha boots", "beta boots"], MEET=str(meet))
        for _ in range(400):
            if len(list(meet.iterdir())) == 2:
                break
            time.sleep(0.05)
        running = [int(f.suffix[1:]) for f in (d / "calls").glob("started.*")]
        self.assertEqual(len(running), 2)
        p.send_signal(signal.SIGTERM)
        p.communicate(timeout=60)
        self.assertEqual(p.returncode, 128 + signal.SIGTERM)
        for pid in running:
            self.assertRaises(ProcessLookupError, os.kill, pid, 0)

    def mutant(self, was, now):
        """The tool with one line changed: a test above must catch it."""
        text = TOOL.read_text()
        self.assertEqual(text.count(was), 1, was)
        path = self.d / "mutant.py"
        path.write_text(text.replace(was, now).replace("HERE = os.path.dirname(os.path.abspath(__file__))", f"HERE = {str(TOOL.parent)!r}"))
        return path

    def test_mutant_shares_one_directory(self):
        tool = self.mutant('return base if name in ("1", ALONE) else "%s-lane%s" % (base, name)', "return base")
        d, _, _ = self.gate(2, ["alpha boots", "beta boots"], tool, MEET=str(self.meet()))
        self.assertTrue((d / "calls/clash").exists())

    def test_mutant_forgets_a_dead_lane(self):
        tool = self.mutant("            failed += 1\n", "            pass\n")
        self.assertEqual(self.gate(2, GREEN, tool, DIES_WITH="names lint")[1], 0)

    def test_mutant_counts_checks_per_lane(self):
        one, (two,) = self.one_and_many(tool=self.mutant("passed -= ok - (1 if ok and not bad else 0)", "pass"), many=(2,))
        self.assertNotEqual(one["result"], two["result"])

    def test_mutant_counts_left_out_per_lane(self):
        one, (two,) = self.one_and_many(tool=self.mutant("left_out |= mine", "left_out += mine"), many=(2,))
        self.assertNotEqual(one["result"], two["result"])

    def test_mutant_loses_a_ledger(self):
        one, (two,) = self.one_and_many(tool=self.mutant("by_key(lambda r: r.ledger)", "records[0].ledger"), many=(2,))
        self.assertNotEqual(one["ledger"], two["ledger"])


class Plan(unittest.TestCase):
    @staticmethod
    def row(key, fn="boot", flags=(), args=()):
        return {"key": key, "fn": fn, "flags": list(flags), "args": [key, *args], "body": "", "prior": None, "env": ""}

    @staticmethod
    def lanes(keys, rows, needs=None, n=4, reasons=()):
        return {lane.name: lane.keys for lane in gate_lanes.plan(keys, rows, needs or {}, n, reasons)}

    def test_needs_stay_together(self):
        rows = [self.row("a", args=["qemu,x-smoke"]), self.row("b", args=["qemu,y-smoke"]), self.row("p", flags=["-s"])]
        lanes = self.lanes(["a", "b", "build", "p", "table"], rows, {"b": ["build"], "p": ["table"]})
        self.assertIn(["b", "build"], [[k for k in v if k in ("b", "build")] for v in lanes.values()])
        self.assertEqual(lanes["alone"], ["p", "table"])

    def test_every_row_once(self):
        rows = gate_rows.rows(gate_rows.azos_tools.gate_text())
        keys = gate_rows.needs_closure(list(dict.fromkeys(r["key"] for r in rows)))
        reasons = serial_rows.read()
        serial = {r["key"] for r in rows if "-s" in r["flags"] and reasons[r["fn"]].kind in ("clock", "host")}
        self.assertTrue(serial)
        for n in (2, 16):
            lanes = self.lanes(keys, rows, gate_rows.read_needs(), n, reasons)
            self.assertEqual(sorted(k for v in lanes.values() for k in v), sorted(keys))
            self.assertEqual({k for name, v in lanes.items() if name != "alone" for k in v} & serial, set())

    def test_the_latch_row_brings_the_row_whose_disk_it_boots(self):
        self.assertEqual(gate_rows.needs_closure(["safety: latch survives reboot"]),
                         ["safety: latch survives reboot", "safety: kill switch (gpio)"])

    REASONS = """by_dir\tdir\tw\nby_port\tport 1\tw\nby_port_too\tport 1\tw\nby_clock\tclock\tw\nby_host\thost\tw\n"""

    def test_a_serial_row_runs_alone_only_for_its_reason(self):
        reasons = serial_rows.parse(self.REASONS)[0]
        rows = [self.row(fn, fn=fn, flags=["-s"]) for fn in ("by_dir", "by_port", "by_clock", "by_host", "by_nothing")]
        lanes = self.lanes([r["key"] for r in rows], rows, reasons=reasons)
        self.assertEqual(lanes.pop("alone"), ["by_clock", "by_host", "by_nothing"])
        self.assertEqual(sorted(k for v in lanes.values() for k in v), ["by_dir", "by_port"])

    def test_the_rows_of_one_port_share_a_lane(self):
        reasons = serial_rows.parse(self.REASONS)[0]
        rows = [self.row(f"p{i}", fn="by_port" if i % 2 else "by_port_too", flags=["-s"]) for i in range(20)]
        rows += [self.row(f"d{i}", fn="by_dir", flags=["-s"]) for i in range(20)]
        lanes = self.lanes([r["key"] for r in rows], rows, reasons=reasons)
        self.assertEqual(sum(any(k[0] == "p" for k in v) for v in lanes.values()), 1)
        self.assertGreater(sum(any(k[0] == "d" for k in v) for v in lanes.values()), 1)

    def test_unread_configuration_is_cut(self):
        rows = [self.row(f"k{i}", fn="ktest_row") for i in range(40)] + [self.row(f"q{i}", args=["qemu,x-smoke"]) for i in range(8)]
        lanes = self.lanes([r["key"] for r in rows], rows)
        self.assertEqual([len([v for v in lanes.values() if any(k[0] == c for k in v)]) for c in "kq"], [4, 1])


if __name__ == "__main__":
    unittest.main()
