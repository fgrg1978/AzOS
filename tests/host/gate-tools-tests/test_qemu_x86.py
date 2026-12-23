# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of tools/gate/qemu_x86.py and the accelerator tag of the verdict.  Run: python3 tests/host/gate-tools-tests/test_qemu_x86.py"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
GATE = os.path.join(ROOT, "tools/gate")
sys.path.insert(0, GATE)
import qemu_x86  # noqa: E402


def classify(args, kvm, accel="auto"):
    env = dict(os.environ, AZOS_KVM_OK="1" if kvm else "0", ACCEL=accel)
    r = subprocess.run([sys.executable, os.path.join(GATE, "qemu_x86.py"), "--classify", *args.split()],
                       capture_output=True, text=True, env=env)
    return r.stdout.split()[:1], r.returncode


def fake_qemu(d, name):
    path = os.path.join(d, name)
    with open(path, "w") as f:
        f.write('#!/bin/sh\necho "$@" >"$FAKE_QEMU_OUT"\n')
    os.chmod(path, 0o755)


class Classify(unittest.TestCase):
    def test_plain_max_goes_to_kvm_only_on_a_kvm_host(self):
        self.assertEqual(classify("-M microvm -cpu max -smp 2", True)[0], ["kvm"])
        self.assertEqual(classify("-M microvm -cpu max -smp 2", False)[0], ["tcg"])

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
        self.assertEqual(self.classify_with("qemu_x86.py", True, "-cpu max", "hvf"), (0, ["kvm"]))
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

    def test_feature_sensitive_starts_carry_the_tag_and_none_is_bare(self):
        lint = self.lint()
        files = lint.load()
        self.assertEqual(lint.x86_untagged(files), [])
        self.assertEqual(lint.x86_bare(files, lint.X86_BARE), [])

    def test_netboot_and_ci_starts_are_read(self):
        lint = self.lint()
        text = {rel: "\n".join(l for _, l in lines) for rel, lines in lint.load()}
        self.assertRegex(text["tools/gate/netboot/row.sh"], r'qemu_x86\.py" "\$stop" --tcg')
        self.assertRegex(text["tools/gate/ci_check.sh"], r'"\$QEMU_X86" --tcg -M "\$\{X86_MACHINE')
        self.assertRegex(text["tools/gate/check_fast.sh"], r"qemu_x86\.py --tcg -M microvm")
        self.assertRegex(text["tools/gate/kaslr_boot_row.sh"], r'x86_64\)\s+qemu="[^\n]*?/qemu_x86\.py";\s+args=\(-M ')


class Launch(unittest.TestCase):
    def run_launcher(self, launcher, qemu, env_extra, *args):
        with tempfile.TemporaryDirectory() as d:
            fake_qemu(d, qemu)
            out = os.path.join(d, "args")
            reg = os.path.join(d, "job1.reg")
            env = dict(os.environ, ACCEL="auto", PATH=d + os.pathsep + os.environ["PATH"], FAKE_QEMU_OUT=out, CI_QTAP_REG=reg, **env_extra)
            subprocess.run([sys.executable, os.path.join(GATE, launcher), *args], env=env, check=True)
            tag = pathlib.Path(reg + ".accel").read_text() if os.path.exists(reg + ".accel") else ""
            return pathlib.Path(out).read_text().split(), tag

    def test_x86_start_names_the_accelerator_and_tags_the_verdict(self):
        got, tag = self.run_launcher("qemu_x86.py", "qemu-system-x86_64", {"AZOS_KVM_OK": "1"}, "-M", "microvm", "-cpu", "max")
        self.assertEqual(got[:2], ["-accel", "kvm"])
        self.assertEqual(tag, "x86_64:kvm\n")
        got, tag = self.run_launcher("qemu_x86.py", "qemu-system-x86_64", {"AZOS_KVM_OK": "1"}, "-cpu", "qemu64")
        self.assertEqual(got[:2], ["-accel", "tcg"])
        self.assertEqual(tag, "x86_64:tcg\n")
        got, tag = self.run_launcher("qemu_x86.py", "qemu-system-x86_64", {"AZOS_KVM_OK": "1"}, "-accel", "tcg,thread=single")
        self.assertEqual(got, ["-accel", "tcg,thread=single"])
        self.assertEqual(tag, "x86_64:tcg\n")

    def test_arm_start_tags_the_verdict_the_same_way(self):
        got, tag = self.run_launcher("qemu_a64.py", "qemu-system-aarch64", {"AZOS_HVF_OK": "0"}, "-M", "virt", "-cpu", "max")
        self.assertEqual(got[:2], ["-accel", "tcg"])
        self.assertEqual(tag, "aarch64:tcg\n")

    def test_no_registry_no_tag(self):
        with tempfile.TemporaryDirectory() as d:
            fake_qemu(d, "qemu-system-x86_64")
            env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], FAKE_QEMU_OUT=os.path.join(d, "o"),
                       AZOS_KVM_OK="0", ACCEL="auto")
            env.pop("CI_QTAP_REG", None)
            subprocess.run([sys.executable, os.path.join(GATE, "qemu_x86.py"), "-cpu", "max"], env=env, cwd=d, check=True)
            self.assertCountEqual(os.listdir(d), ["qemu-system-x86_64", "o"])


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
