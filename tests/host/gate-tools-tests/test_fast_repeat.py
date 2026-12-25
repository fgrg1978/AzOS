#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""CI_FAST=1 (tools/gate/ci/fast.sh): which rows a fast repeat boots, with which kernel, and that nothing takes its
green for a full run's.  Run: python3 tests/host/gate-tools-tests/test_fast_repeat.py"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
os.environ.pop("CI_FAST", None)
import ci_cargo  # noqa: E402
import console_judge  # noqa: E402
import ledger_check  # noqa: E402

FAST = (REPO / "tools/gate/ci/fast.sh").read_text()
TEMPLATE = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()
HOOK = ci_cargo.FAST_HOOK


def bash(script, **env):
    return subprocess.run(["bash", "-c", script], text=True, stdin=subprocess.DEVNULL, capture_output=True,
                          env={"PATH": os.environ["PATH"], **env})


class Asked(unittest.TestCase):
    def test_only_a_run_of_named_rows_may_be_fast(self):
        self.assertEqual(bash(FAST + "ci_fast", CI_FAST="1", CI_TIER="rows").returncode, 0)
        for env in ({}, {"CI_FAST": "0", "CI_TIER": "core"}):
            run = bash(FAST + 'ci_fast; echo "$? ${CI_FAST-unset}"', **env)
            self.assertEqual(run.stdout, "1 unset\n", env)
        for tier in ("", "full", "fast", "core"):
            self.assertEqual(bash(FAST, CI_FAST="1", CI_TIER=tier).returncode, 2, tier)
        self.assertEqual(bash(FAST, CI_FAST="yes", CI_TIER="rows").returncode, 2)

    def rows(self, *lines):
        run = bash(FAST + 'ci_fast_rows; rc=$?; echo "rc=$rc"; printf "%s\\n" "$CI_ROWS"', CI_FAST="1", CI_TIER="rows",
                   CI_ROWS="as listed", CI_ROWS_ISA="\n".join(lines))
        said, _, kept = run.stdout.partition("rc=")
        return said, int(kept.split("\n")[0]), [k for k in kept.split("\n")[1:] if k]

    def test_a_lint_and_a_host_suite_are_left_out_by_name(self):
        said, rc, kept = self.rows("arm\taarch64 captest", "any\tgate rows manifest", "host\tsome host suite", "rv\tntest (rv)")
        self.assertEqual((rc, kept), (0, ["aarch64 captest", "ntest (rv)"]))
        self.assertIn("gate rows manifest", said)
        self.assertIn("some host suite", said)
        self.assertEqual(self.rows("any\tgate rows manifest")[1], 1)

    def test_a_row_of_the_digest_check_is_refused_and_exists(self):
        registered = set(ledger_check.manifest_keys(str(REPO / "tools/gate/rows")))
        listed = re.search(r'CI_FAST_DIGEST_ROWS="(.*?)"', FAST, re.S)[1].splitlines()
        self.assertGreater(len(listed), 1)
        for key in listed:
            self.assertIn(key, registered)
            said, rc, _ = self.rows("arm\taarch64 captest", "rv\t" + key)
            self.assertEqual(rc, 1)
            self.assertIn(key, said)
            self.assertIn("test that check", said)


class NoEvidence(unittest.TestCase):
    END = TEMPLATE[TEMPLATE.index('if [ "$SKIP" -gt 0 ]; then\n    echo "[4/4] Results'):]

    def end(self, fail, **env):
        return bash(FAST + "ci_triage_report() { :; }\nPASS=3; SKIP=1; FAIL=%d\n" % fail + self.END, CI_TIER="rows", **env)

    def test_a_green_fast_run_never_ends_as_a_full_one(self):
        fast = self.end(0, CI_FAST="1")
        self.assertEqual(fast.returncode, 10)
        self.assertNotIn("All checks passed", fast.stdout)
        self.assertIn("FAST", fast.stdout.splitlines()[0])
        self.assertIn("no evidence", fast.stdout)
        full = self.end(0)
        self.assertEqual(full.returncode, 0)
        self.assertNotIn("FAST", full.stdout)
        self.assertEqual(self.end(1, CI_FAST="1").returncode, 1)
        self.assertEqual(self.end(1).returncode, 1)

    def test_its_ledger_and_its_logs_are_its_own(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, expected = Path(tmp, "ledger.tsv"), Path(tmp, "expected.tsv")
            expected.write_text("a row\trun\n")
            check = [sys.executable, "-B", str(REPO / "tools/gate/ledger_check.py"), "check", str(ledger), str(expected)]
            for text, env, rc in (("a row\t1\t0\n", {}, 0), ("# FAST\na row\t1\t0\n", {}, 1),
                                  ("# FAST\na row\t1\t0\n", {"CI_FAST": "1"}, 0)):
                ledger.write_text(text)
                run = subprocess.run(check, env={**os.environ, **env}, capture_output=True, text=True)
                self.assertEqual(run.returncode != 0, bool(rc), run.stdout + run.stderr)
            ledger.write_text("# FAST\na row\t1\t0\n")
            with self.assertRaisesRegex(ValueError, "no evidence"):
                ledger_check.read_ledger(str(ledger))
        self.assertIn("ci-logs${CI_FAST:+-fast}}", TEMPLATE)
        self.assertIn("if ci_fast; then printf '# FAST\\n' >\"$CI_LEDGER\"; fi", TEMPLATE)

    def test_the_kernels_lines_turn_any_other_run_red_whatever_the_allowlist_says(self):
        allow = [(re.compile(".*"), "*", re.compile("."), "all")]
        said = [re.search(r'kwarn!\(\s*"(\[FAST\] [^"]*)"', (REPO / f).read_text())[1]
                for f in ("kernel/src/boot/early.rs", "crates/core/syscall/src/image_by_name.rs")]
        for line in said:
            self.assertEqual([c for c, _ in console_judge.judge_text("[    0.1] " + line, "aarch64 captest", allow)[0]], ["fast"])
            os.environ["CI_FAST"] = "1"
            try:
                self.assertEqual(console_judge.judge_text(line, "aarch64 captest", [])[0], [])
            finally:
                del os.environ["CI_FAST"]


class Kernel(unittest.TestCase):
    def test_every_fast_kernel_has_the_hook_and_no_other_kernel_can(self):
        self.assertEqual(ci_cargo.fast_features("qemu,qemu-dev-keys"), "qemu,qemu-dev-keys," + HOOK)
        for feats in ("", "qemu", "qemu-dev-keys", "k1,qemu-dev-keys"):
            with self.assertRaises(SystemExit):
                ci_cargo.fast_features(feats)
        early = (REPO / "kernel/src/boot/early.rs").read_text()
        self.assertRegex(early, r'#\[cfg\(all\(feature = "%s", not\(all\(feature = "qemu", feature = "qemu-dev-keys"\)\)\)\)\]\n'
                                r'compile_error!' % HOOK)

    def test_the_hook_is_a_listed_test_hook_and_no_kconfig_choice(self):
        self.assertIn('%s = ["azos_syscall/%s"]' % (HOOK, HOOK), (REPO / "kernel/Cargo.toml").read_text())
        hooks = (REPO / "tools/lint/areas/caps-syscall/compile_time_hooks.tsv").read_text()
        self.assertRegex(hooks, r"(?m)^%s\thost-shared\t" % HOOK)
        self.assertTrue(HOOK.endswith("-canary"), "kernel/build.rs refuses the name outside BUILD_TYPE_DEV")
        found = subprocess.run(["git", "grep", "-h", HOOK, "--", "*Kconfig*", "config", "tools/gate/rows"], cwd=REPO,
                               capture_output=True, text=True)
        self.assertRegex(found.stdout, r"^host_job host_canary_row [^\n]*\n$", "the one row that names it is a host suite's")

    def make(self, *args, tables=("image_hashes_aarch64.rs",)):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp, "out/build")  # out-dir-lint: ok (a scratch tree)
            build.mkdir(parents=True)
            for t in tables:
                (build / t).touch()
            real = Path(tmp, "bin/make")
            real.parent.mkdir()
            real.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            real.chmod(0o755)
            run = subprocess.run(["make", *args], capture_output=True, text=True, executable=str(REPO / "tools/gate/fast_make/make"),
                                 env={"PATH": f"{REPO}/tools/gate/fast_make:{real.parent}:{os.environ['PATH']}",
                                      "AZOS_OUT": str(Path(tmp, "out"))})
            return run.stdout.replace(str(build), "B").split("\n")[:-1]

    def test_make_leaves_the_tables_and_gives_a_kernel_goal_the_hook(self):
        self.assertEqual(self.make("disk.img", "A=b c"), ["-o", "B/image_hashes_aarch64.rs", "disk.img", "A=b c"])
        self.assertEqual(self.make("disk.img", tables=()), ["disk.img"])
        self.assertEqual(self.make("x86_64", "X86_64_SELECT=captest-row", tables=()), ["x86_64", "X86_64_SELECT=captest-row," + HOOK])
        self.assertEqual(self.make("x86_64", "X86_64_SELECT=", tables=()), ["x86_64", "X86_64_SELECT=" + HOOK])
        self.assertEqual(self.make("-s", "kernel-riscv64", tables=()), ["-s", "kernel-riscv64", "RISCV64_SELECT=" + HOOK])


    def test_a_row_that_compares_a_program_with_the_table_does_so_in_a_full_run_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            table, elf = Path(tmp, "table.rs"), Path(tmp, "a.elf")
            table.write_text("pub const IMAGE_SHA256: &[(&str, [u8; 32])] = &[];\n")
            elf.write_text("changed")
            for fast, green in (("0", False), ("1", True)):
                run = subprocess.run([sys.executable, "-B", str(REPO / "userspace/image_hashes.py"), "--check", str(table), f"A.ELF={elf}"],
                                     env={**os.environ, "CI_FAST": fast}, capture_output=True)
                self.assertEqual(run.returncode == 0, green, run.stdout + run.stderr)


class Configurations(unittest.TestCase):
    def test_a_configuration_stands_until_an_input_the_call_or_the_file_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["git", "init", "-q", tmp], check=True)
            for name, text in (("config/Kconfig.a", "a"), ("userspace/x/Cargo.toml", "b"), ("tools/build/t.py", "c"), ("other.rs", "d")):
                Path(tmp, name).parent.mkdir(parents=True, exist_ok=True)
                Path(tmp, name).write_text(text)
            subprocess.run(["git", "add", "-A"], cwd=tmp, check=True)
            cfg = Path(tmp, "out.config")

            def kept(*call, **env):
                return bash(FAST + 'ci_fast_kept "$CFG" %s' % " ".join(call), CI_TIER="rows", REPO_ROOT=tmp, CFG=str(cfg),
                            **{"CI_FAST": "1", **env}).returncode == 0

            def note():
                cfg.write_text("CONFIG=y\n")
                bash(FAST + 'ci_fast_kept "$CFG" cell; ci_fast_note "$CFG" cell', CI_TIER="rows", REPO_ROOT=tmp, CFG=str(cfg), CI_FAST="1")

            self.assertFalse(kept("cell"))
            note()
            self.assertTrue(kept("cell"))
            self.assertFalse(kept("cell", CI_FAST="0"), "a full run expands every configuration")
            self.assertFalse(kept("othercell"))
            self.assertFalse(kept("cell", GATE_KCONFIG_EXTRA="CONFIG_X=y"))
            Path(tmp, "other.rs").write_text("no input")
            self.assertTrue(kept("cell"))
            for name in ("config/Kconfig.a", "userspace/x/Cargo.toml", "tools/build/t.py", "out.config"):
                note()
                self.assertTrue(kept("cell"), name)
                Path(tmp, name).write_text("changed " + name)
                self.assertFalse(kept("cell"), name)


if __name__ == "__main__":
    unittest.main()
