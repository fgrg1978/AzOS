# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of tools/gate/qemu_x86.py, the accelerator tag of the verdict and the machine settings of the gate.  Run: python3 tests/host/gate-tools-tests/test_qemu_x86.py"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
GATE = os.path.join(ROOT, "tools/gate")
sys.path.insert(0, GATE)
import qemu_tap  # noqa: E402
import qemu_x86  # noqa: E402


def classify(args, kvm, accel="kvm", **env):
    env = dict(os.environ, AZOS_KVM_OK="1" if kvm else "0", ACCEL=accel, **env)
    r = subprocess.run([sys.executable, os.path.join(GATE, "qemu_x86.py"), "--classify", *args.split()],
                       capture_output=True, text=True, env=env)
    return r.stdout.split()[:1], r.returncode


def gate_copy(d, **mutants):
    """The launcher, the tap and the settings under `d`, each named file with one text replaced."""
    for rel in ("gate/qemu_x86.py", "gate/qemu_accel.py", "gate/qemu_tap.py", "gate/ci/machine.sh",
                "lib/azos_tools.py", "lib/qemu_count.sh"):
        path = pathlib.Path(d, "tools", rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(os.path.join(ROOT, "tools", rel), path)
        old, new = mutants.get(path.name.replace(".", "_"), ("", ""))
        if old:
            text = path.read_text()
            assert text.count(old) == 1, (rel, old)
            path.write_text(text.replace(old, new))
    return os.path.join(d, "tools")


def fake_qemu(d, name):
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write('#!/bin/sh\necho "$@" >"$FAKE_QEMU_OUT"\n')
    os.chmod(path, 0o755)


class Classify(unittest.TestCase):
    def test_kvm_only_when_asked(self):
        for accel in ("auto", "", "tcg", "hvf"):
            self.assertEqual(classify("-M microvm -cpu max -smp 2", True, accel)[0], ["tcg"], accel)
        self.assertEqual(classify("-M microvm -cpu max -smp 2", True)[0], ["kvm"])

    def test_marked_row_stays_on_tcg(self):
        self.assertEqual(classify("-M microvm -cpu max", True, X86_TCG="needs it")[0], ["tcg"])
        self.assertEqual(classify("-M microvm -cpu max", True, X86_TCG="")[0], ["kvm"])

    def test_what_kvm_cannot_do_stays_on_tcg(self):
        for args in ("-M microvm -cpu qemu64", "-M q35 -cpu max,svm=on", "-M q35 -cpu max,+smep",
                     "-M microvm -cpu max -icount shift=0,sleep=off", "--tcg -M microvm -cpu max",
                     "--cpu qemu64", "--icount shift=1"):
            self.assertEqual(classify(args, True)[0], ["tcg"], args)

    def test_named_accel_is_left_alone(self):
        self.assertEqual(classify("-accel tcg,thread=single -cpu max", True)[0], ["named"])
        self.assertEqual(classify("-M microvm,accel=tcg -cpu max", True)[0], ["named"])
        self.assertEqual(classify("--accel tcg -cpu max", True)[0], ["named"])
        self.assertEqual(classify("--machine microvm,accel=tcg", True)[0], ["named"])

    def test_acceleration_requests(self):
        self.assertEqual(classify("-cpu host,-avx", True)[0], ["kvm"])
        self.assertEqual(classify("-cpu host", False)[0], ["error"])
        self.assertEqual(classify("-cpu max", True, "tcg")[0], ["tcg"])
        self.assertEqual(classify("-cpu max", True, "kvm")[0], ["kvm"])
        self.assertEqual(classify("-cpu max", False, "kvm")[0], ["error"])
        self.assertEqual(classify("-cpu max", False, "bogus")[1], 1)

    def test_probe_reads_the_host(self):
        with mock.patch.object(qemu_x86.platform, "system", return_value="Linux"), \
                mock.patch.object(qemu_x86.platform, "machine", return_value="x86_64"), \
                mock.patch.dict(os.environ, AZOS_KVM_OK=""), mock.patch.object(subprocess, "run") as run:
            for rc in (1, 0):
                os.environ.pop("AZOS_KVM_OK", None)
                run.return_value.returncode = rc
                self.assertEqual(qemu_x86.kvm_host(), rc == 0)
                self.assertIn("kvm", run.call_args.args[0])
        env = dict(os.environ, AZOS_KVM_OK="1")
        self.assertEqual(subprocess.run([sys.executable, os.path.join(GATE, "qemu_x86.py"), "--probe"],
                                        capture_output=True, text=True, env=env).stdout.strip(), "1")


class GateWideAccel(unittest.TestCase):
    """One ACCEL for a mixed-ISA gate: the other ISA's hardware accelerator reads as auto."""

    def classify_with(self, launcher, hw, args, accel):
        env = dict(os.environ, ACCEL=accel, AZOS_KVM_OK="1" if hw else "0", AZOS_HVF_OK="1" if hw else "0")
        r = subprocess.run([sys.executable, os.path.join(GATE, launcher), "--classify", *args.split()],
                           capture_output=True, text=True, env=env)
        return r.returncode, r.stdout.split()[:1]

    def test_hvf_does_not_abort_x86_and_kvm_does_not_abort_arm(self):
        self.assertEqual(self.classify_with("qemu_x86.py", True, "-cpu max", "hvf"), (0, ["tcg"]))
        self.assertEqual(self.classify_with("qemu_x86.py", False, "-cpu max", "hvf"), (0, ["tcg"]))
        self.assertEqual(self.classify_with("qemu_a64.py", True, "-M virt -cpu max", "kvm"), (0, ["hvf"]))
        self.assertEqual(self.classify_with("qemu_a64.py", False, "-M virt -cpu max", "kvm"), (0, ["tcg"]))

    def test_own_accelerator_is_still_a_request(self):
        self.assertEqual(self.classify_with("qemu_x86.py", False, "-cpu max", "kvm"), (0, ["error"]))
        self.assertEqual(self.classify_with("qemu_a64.py", False, "-M virt -cpu max", "hvf"), (0, ["error"]))

    def test_tcg_and_bad_values_apply_to_both(self):
        self.assertEqual(self.classify_with("qemu_x86.py", True, "-cpu max", "tcg"), (0, ["tcg"]))
        self.assertEqual(self.classify_with("qemu_a64.py", True, "-M virt -cpu max", "tcg"), (0, ["tcg"]))
        self.assertEqual(self.classify_with("qemu_x86.py", True, "-cpu max", "bogus")[0], 1)
        self.assertEqual(self.classify_with("qemu_a64.py", True, "-M virt -cpu max", "bogus")[0], 1)


class GateLaunchLines(unittest.TestCase):
    """The x86_64 starts of the gate scripts, as they are written."""

    def lint(self):
        sys.path.insert(0, os.path.join(ROOT, "tools/lint"))
        import qemu_accel_lint
        return qemu_accel_lint

    def test_marks_and_waits_are_listed(self):
        lint = self.lint()
        files = lint.load()
        self.assertEqual(lint.tcg_findings(files, lint.TCG_ROWS, lint.TCG_SCRIPTS), [])
        self.assertEqual(lint.fixed_waits(files), [])
        self.assertEqual(lint.x86_bare(files, lint.X86_BARE), [])

    def test_netboot_and_ci_starts_are_read(self):
        lint = self.lint()
        text = {rel: "\n".join(l for _, l in lines) for rel, lines in lint.load()}
        self.assertRegex(text["tools/gate/netboot/row.sh"], r'qemu_x86\.py" "\$stop" --tcg')
        self.assertRegex(text["tools/gate/ci_check.sh"], r'"\$QEMU_X86" -M "\$\{X86_MACHINE')
        self.assertRegex(text["tools/gate/check_fast.sh"], r"qemu_x86\.py --tcg -M microvm")
        self.assertRegex(text["tools/gate/kaslr_boot_row.sh"], r'x86_64\)\s+qemu="[^\n]*?/qemu_x86\.py";\s+args=\(-M ')


class Launch(unittest.TestCase):
    """A start as the gate makes it: the launcher, then the tap that PATH finds as QEMU, then QEMU."""

    def start(self, name, command, env_extra, tools=os.path.join(ROOT, "tools")):
        with tempfile.TemporaryDirectory() as d:
            tap = os.path.join(d, "tap")
            os.makedirs(tap)
            os.symlink(os.path.join(tools, "gate/qemu_tap.py"), os.path.join(tap, name))
            fake_qemu(d, name)
            out, reg = pathlib.Path(d, "args"), pathlib.Path(d, "job1.reg")
            env = dict(os.environ, ACCEL="kvm", PATH=os.pathsep.join([tap, d, os.environ["PATH"]]),
                       FAKE_QEMU_OUT=str(out), CI_QTAP_REG=str(reg), **env_extra)
            r = subprocess.run(command, env=env, capture_output=True, text=True, check=False)
            tag = pathlib.Path(f"{reg}.accel")
            return (out.read_text().split() if out.exists() else None), (tag.read_text() if tag.exists() else ""), r.stderr

    def launch(self, launcher, name, env_extra, *args):
        return self.start(name, [sys.executable, os.path.join(GATE, launcher), *args], env_extra)[:2]

    def test_x86_start_tags_the_verdict(self):
        x86, kvm = ("qemu_x86.py", "qemu-system-x86_64"), {"AZOS_KVM_OK": "1"}
        got, tag = self.launch(*x86, kvm, "-M", "microvm", "-cpu", "max")
        self.assertEqual((got[:2], tag), (["-accel", "kvm"], "x86_64:kvm\n"))
        got, tag = self.launch(*x86, kvm, "-cpu", "qemu64")
        self.assertEqual((got[:2], tag), (["-accel", "tcg"], "x86_64:tcg\n"))
        got, tag = self.launch(*x86, kvm, "-accel", "tcg,thread=single")
        self.assertEqual((got, tag), (["-accel", "tcg,thread=single"], "x86_64:tcg\n"))

    def test_arm_start_tags_the_verdict_the_same_way(self):
        got, tag = self.launch("qemu_a64.py", "qemu-system-aarch64", {"AZOS_HVF_OK": "0"}, "-M", "virt", "-cpu", "max")
        self.assertEqual((got[:2], tag), (["-accel", "tcg"], "aarch64:tcg\n"))

    def test_start_without_launcher_is_tagged(self):
        name = "qemu-system-x86_64"
        self.assertEqual(self.start(name, [name, "-M", "q35"], {})[1], "x86_64:tcg\n")
        self.assertEqual(self.start(name, [name, "-L", "help"], {})[1], "")

    def marked_under_kvm(self, tools=os.path.join(ROOT, "tools")):
        """What QEMU gets when a row marked X86_TCG names KVM itself, past the launcher."""
        name = "qemu-system-x86_64"
        return self.start(name, [name, "-accel", "kvm"], {"X86_TCG": "needs it"}, tools)

    def test_marked_row_never_starts_on_kvm(self):
        got, tag, err = self.marked_under_kvm()
        self.assertEqual((got, tag), (None, ""))
        self.assertIn("only under TCG (needs it)", err)

    def test_mutant_tap_starts_the_marked_row(self):
        with tempfile.TemporaryDirectory() as d:
            tools = gate_copy(d, qemu_tap_py=("if need and name", "if False and name"))
            self.assertEqual(self.marked_under_kvm(tools)[0], ["-accel", "kvm"])

    def test_mark_reaches_qemu_from_a_row(self):
        script = """boot() { "$LAUNCHER" -M microvm -cpu max; cat "$FAKE_QEMU_OUT" >>"$ALL"; }
            par() { ( "$@" ) & wait $!; }
            row() { local -x X86_TCG="a function says so"; boot; }
            X86_TCG="the row line says so" par boot; par row; par boot"""
        with tempfile.TemporaryDirectory() as d:
            fake_qemu(d, "qemu-system-x86_64")
            env = dict(os.environ, ACCEL="kvm", AZOS_KVM_OK="1", PATH=d + os.pathsep + os.environ["PATH"], ALL=os.path.join(d, "all"),
                       FAKE_QEMU_OUT=os.path.join(d, "args"), LAUNCHER=os.path.join(GATE, "qemu_x86.py"))
            subprocess.run(["bash", "-c", script], env=env, check=True)
            self.assertEqual([l.split()[1] for l in pathlib.Path(d, "all").read_text().splitlines()], ["tcg", "tcg", "kvm"])

    def test_linux_console_file_is_found(self):
        with tempfile.NamedTemporaryFile() as f, mock.patch.object(qemu_tap.sys, "platform", "linux"):
            with mock.patch.object(qemu_tap.os, "readlink", return_value=f.name):
                self.assertEqual(qemu_tap.stdout_path(), f.name)
            with mock.patch.object(qemu_tap.os, "readlink", return_value="pipe:[1]"):
                self.assertIsNone(qemu_tap.stdout_path())

    def test_no_registry_no_tag(self):
        with tempfile.TemporaryDirectory() as d:
            fake_qemu(d, "qemu-system-x86_64")
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], FAKE_QEMU_OUT=os.path.join(d, "o"),
                       AZOS_KVM_OK="0", ACCEL="auto")
            env.pop("CI_QTAP_REG", None)
            subprocess.run([sys.executable, os.path.join(GATE, "qemu_x86.py"), "-cpu", "max"], env=env, cwd=d, check=True)
            self.assertCountEqual(os.listdir(d), ["qemu-system-x86_64", "o"])


class MachineSettings(unittest.TestCase):
    """ACCEL and GATE_QEMU_MAX (tools/gate/ci/machine.sh, qemu_wait): said at the head and in the result, never guessed."""

    def head(self, tools=os.path.join(ROOT, "tools"), **env):
        base = {k: v for k, v in os.environ.items() if k not in ("ACCEL", "GATE_QEMU_MAX", "GATE_BUILD_JOBS", "GATE_JOBS", "CI_JOBS", "CI_TIER", "CI_FAST", "X86_TCG")}
        script = '. "$T/gate/ci/machine.sh"; sh -c \'echo "children: $GATE_QEMU_MAX"\''
        r = subprocess.run(["bash", "-uc", script], capture_output=True, text=True,
                           env=dict(base, T=tools, QEMU_X86=os.path.join(tools, "gate/qemu_x86.py"), **env))
        return r.returncode, r.stdout

    def test_settings_are_said(self):
        said = "ci_check: x86_64 rows under %s, at most %s QEMUs at once\nchildren: %s\n"
        self.assertEqual(self.head(AZOS_KVM_OK="1"), (0, said % ("tcg", 4, 4)))
        self.assertEqual(self.head(AZOS_KVM_OK="1", ACCEL="kvm", GATE_QEMU_MAX="16"), (0, said % ("kvm", 16, 16)))

    def test_unusable_kvm_is_refused(self):
        rc, out = self.head(AZOS_KVM_OK="0", ACCEL="kvm")
        self.assertEqual(rc, 2)
        self.assertNotIn("children", out)

    def test_mutant_falls_back_in_silence(self):
        with tempfile.TemporaryDirectory() as d:
            tools = gate_copy(d, qemu_x86_py=('else ("error", "ACCEL=kvm, but', 'else ("tcg", "ACCEL=kvm, but'))
            self.assertEqual(self.head(tools, AZOS_KVM_OK="0", ACCEL="kvm")[0], 0)

    def test_bad_settings_are_refused(self):
        for bad in ({"GATE_QEMU_MAX": v} for v in ("0", "1", "-3", "many", "08")):
            self.assertEqual(self.head(AZOS_KVM_OK="0", **bad)[0], 2, bad)
        self.assertEqual(self.head(AZOS_KVM_OK="0", ACCEL="fast")[0], 2)

    def test_every_result_line_says_them(self):
        text = pathlib.Path(ROOT, "tools/gate/ci_check.sh").read_text()
        lines = re.findall(r'echo "\[4/4\] Results: .*', text)
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertTrue(line.endswith('; $CI_MACHINE"'), line)

    def waited(self, running, need="", tools=os.path.join(ROOT, "tools"), **env):
        """Did qemu_wait sleep with `running` QEMUs on the host?  The first sleep ends them all."""
        with tempfile.TemporaryDirectory() as d:
            for name, body in (("ps", 'cat "$D/ps.out"'), ("sleep", 'echo >"$D/slept"; : >"$D/ps.out"')):
                path = pathlib.Path(d, name)
                path.write_text(f"#!/bin/sh\n{body}\n")
                path.chmod(0o755)
            pathlib.Path(d, "ps.out").write_text("  7 qemu-system-x86\n" * running + "  7 bash\n")
            base = {k: v for k, v in os.environ.items() if k != "GATE_QEMU_MAX"}
            subprocess.run(["bash", "-uc", f'. "$T/lib/qemu_count.sh"; qemu_wait {need}'], check=True, timeout=30,
                           env=dict(base, D=d, T=tools, PATH=d + os.pathsep + os.environ["PATH"], **env))
            return os.path.exists(os.path.join(d, "slept"))

    def test_wait_follows_the_cap(self):
        self.assertEqual([self.waited(3), self.waited(4), self.waited(3, "2")], [False, True, True])
        self.assertEqual([self.waited(n, GATE_QEMU_MAX="16") for n in (4, 15, 16)], [False, False, True])
        self.assertEqual([self.waited(n, GATE_QEMU_MAX="2") for n in (1, 2)], [False, True])

    def test_builds_at_once_are_a_setting(self):
        rows = {"AZOS_KVM_OK": "0", "CI_TIER": "rows", "GATE_BUILD_JOBS": "4"}
        self.assertNotIn("builds", self.head(AZOS_KVM_OK="0")[1])
        rc, out = self.head(**rows, GATE_JOBS="8", GATE_QEMU_MAX="8")
        self.assertEqual((rc, out.splitlines()[0]), (0, "ci_check: x86_64 rows under tcg, at most 8 QEMUs at once, 4 builds at once"))
        for bad in ({"CI_TIER": "full"}, {"CI_FAST": "1"}, {"GATE_BUILD_JOBS": "0"}, {"GATE_BUILD_JOBS": "two"}, {"GATE_BUILD_JOBS": "5"}):
            self.assertEqual(self.head(**{**rows, "GATE_JOBS": "4", **bad})[0], 2, bad)

    def test_mutant_waits_at_four(self):
        with tempfile.TemporaryDirectory() as d:
            tools = gate_copy(d, qemu_count_sh=('"${GATE_QEMU_MAX:-4}"', "4"))
            self.assertTrue(self.waited(4, tools=tools, GATE_QEMU_MAX="16"))


class GateReport(unittest.TestCase):
    """The gate moves a job's tags to the row it judges and prints the totals."""

    def functions(self):
        text = pathlib.Path(ROOT, "tools/gate/ci_check.sh").read_text()
        out = []
        for name in ("ok", "bad", "ci_fail_note", "skip_row", "ci_console_drop", "ci_console_note", "ci_console_judge", "ci_time_row", "ci_console_report"):
            m = re.search(r"^%s\(\) +\{(?:[^\n]*?\}\n|.*?^\}\n)" % name, text, re.S | re.M)
            self.assertIsNotNone(m, name)
            out.append(m.group(0))
        return "".join(out)

    def test_row_tags_reach_the_totals(self):
        with tempfile.TemporaryDirectory() as d:
            reg = os.path.join(d, "job1.reg")
            open(reg, "w").close()
            with open(reg + ".accel", "w") as f:
                f.write("x86_64:tcg\naarch64:hvf\nx86_64:tcg\n")
            script = self.functions() + '''
CI_ROW_LABEL="row a"; ok
echo x86_64:kvm >"$CI_QTAP_REG.accel"
CI_ROW_LABEL="skipped after boot"; skip_row
CI_ROW_LABEL="row b"; ok
echo x86_64:kvm >"$CI_QTAP_REG.accel"
CI_ROW_LABEL="row c"; bad
ci_console_report
'''
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                               env=dict(PATH=os.environ["PATH"], CI_QTAP_DIR=d, CI_QTAP_REG=reg, CI_CONSOLE_JUDGE="0"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(pathlib.Path(d, "accel.tsv").read_text(), "aarch64:hvf,x86_64:tcg\trow a\nx86_64:kvm\trow c\n")
            totals = r.stdout.split("accelerators (rows): ")[1].strip()
            self.assertCountEqual(totals.split(", "), ["aarch64:hvf 1", "x86_64:tcg 1", "x86_64:kvm 1"])
            self.assertFalse(os.path.getsize(reg + ".accel"))


if __name__ == "__main__":
    unittest.main()
