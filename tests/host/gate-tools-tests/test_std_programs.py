#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""tools/build/std_programs.py: which programs it finds in the rules, the command it checks one with, and what makes the
check red. A stand-in takes the compiler's place; nothing is compiled."""
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/build"))
import sdk_cargo  # noqa: E402
import std_programs as sp  # noqa: E402

RULES = """A_DIR := userspace/services/a
A_CARGO = --vendored -- build --release --manifest-path $(A_DIR)/Cargo.toml
B_DIR := userspace/services/b
C_DIR := userspace/services/c
PORTS_DIR := third_party/ports
a.elf: x
\t$(SDK_CARGO_riscv64) --target-dir $(AZOS_OUT)/t $(A_CARGO)
b.elf: x
\t$(SDK_BUILD_riscv64) \\
\t    --manifest-path $(B_DIR)/Cargo.toml
c.elf: x
\tcd $(C_DIR) && $(USPACE_BUILD) --manifest-path $(C_DIR)/Cargo.toml
define port_rule
\t$$(SDK_CARGO_$(2)) --vendored -- build --manifest-path $$(PORTS_DIR)/$(1)/Cargo.toml --bin $(7)
endef
"""


def tree(root, rules=RULES):
    (root / "mk").mkdir()
    (root / "mk/userspace.mk").write_text(rules)
    for d, main in (("userspace/services/a", ""), ("userspace/services/b", ""), ("userspace/services/c", "#![no_std]"),
                    ("third_party/ports/p", ""), ("third_party/ports/q", "")):
        (root / d / "src").mkdir(parents=True)
        (root / d / "Cargo.toml").write_text("[package]\n")
        (root / d / "src/main.rs").write_text(main)


def checked(output, code):
    """(is it green?, what it printed) of a check whose compiler answers `output` and `code`."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        ok = sp.check("userspace/services/why", False, "riscv64", "k", "t",
                      run=lambda cmd, **_: subprocess.CompletedProcess(cmd, code, output))
    return ok, said.getvalue()


class StdPrograms(unittest.TestCase):
    def test_every_rule_that_runs_the_sdk_gives_its_program(self):
        with tempfile.TemporaryDirectory() as d:
            tree(Path(d))
            self.assertEqual(sp.programs(d), {"userspace/services/a": True, "userspace/services/b": False,
                                              "third_party/ports/p": True, "third_party/ports/q": True})

    def test_a_program_with_std_and_no_rule_is_seen(self):
        with tempfile.TemporaryDirectory() as d:
            tree(Path(d), RULES.replace("$(SDK_BUILD_riscv64)", "$(USPACE_BUILD)"))
            self.assertEqual(sp.with_std(d) - set(sp.programs(d)), {"userspace/services/b"})

    def test_every_std_program_of_the_tree_has_its_rule(self):
        built = sp.programs()
        self.assertEqual(sp.with_std() - set(built), set())
        self.assertFalse(built["userspace/services/why"])
        self.assertTrue(built["userspace/services/sshd"])

    def test_the_check_runs_for_the_programs_own_system(self):
        plain = sp.command("userspace/services/why", False, "x86_64", "k", "t")
        self.assertTrue(plain[1].endswith("tools/build/sdk_cargo.py"))
        self.assertEqual(plain[2:plain.index("--")], ["--isa", "x86_64", "--kconfig", "k", "--target-dir", "t"])
        self.assertEqual(plain[plain.index("--") + 1], "check")
        self.assertIn("--vendored", sp.command("userspace/services/sshd", True, "x86_64", "k", "t"))
        self.assertIn("--sdk", sp.command("userspace/services/why", False, "x86_64", "k", "t", "s"))

    def test_a_program_keeps_its_symbols(self):
        for sdk, shared, env in ((None, False, {}), (None, True, {}), ("s", False, {}), ("s", True, {"AZOS_SYSIMG_RECORD": "r"})):
            with self.subTest(sdk=sdk, shared=shared):
                self.assertEqual(sdk_cargo.profile_env(sdk, shared, env)[0]["CARGO_PROFILE_RELEASE_STRIP"], "none")
        self.assertIn("    env.update(profile_vars)\n", (ROOT / "tools/build/sdk_cargo.py").read_text())

    def test_a_planted_error_is_red(self):
        ok, said = checked("src/main.rs:3:5: error[E0425]: cannot find value `x`\n", 101)
        self.assertFalse(ok)
        self.assertEqual(said, "src/main.rs:3:5: error[E0425]: cannot find value `x`\n")

    def test_a_clean_program_is_green(self):
        self.assertEqual(checked("    Finished `release` profile\n", 0), (True, "    Finished `release` profile\n"))

    def test_two_builds_of_core_are_no_check(self):
        ok, said = checked("error[E0152]: found duplicate lang item `sized`\n", 0)
        self.assertFalse(ok)
        self.assertIn("the program was not checked", said)

    def test_a_check_that_stops_without_an_error_says_so(self):
        ok, said = checked("sdk_cargo: k: no such file (make creates it)\n", 1)
        self.assertFalse(ok)
        self.assertIn("error: userspace/services/why: the check did not finish (exit 1)", said)

    def test_a_directory_no_rule_builds_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertEqual(sp.main(["--isa", "riscv64", "--kconfig", "k", "--target-dir", "t", "userspace/services/sh"]), 3)
        self.assertIn("userspace/services/sh", said.getvalue())


if __name__ == "__main__":
    unittest.main()
