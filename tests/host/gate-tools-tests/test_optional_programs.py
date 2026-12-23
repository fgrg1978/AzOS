#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOL = ROOT / "tools/build/optional_programs.py"
sys.path.insert(0, str(ROOT / "tools/build"))
import optional_programs as op  # noqa: E402

CARGO = {
    "userspace/services/alpha": """[package]
name = "alpha"

[features]
default = ["linked"]
# a comment = ["not-a-feature"]
linked = ["dep:x"]
az = [
    "dep:y",
]
probe = []
spin-canary = []

[package.metadata.azos]
check_variants = ["az"]
check_addons = ["probe"]
""",
    "userspace/bench/beta": """[package]
name = "beta"

[features]
fast = []
""",
}
SIDECARS = {
    "userspace/tests/cprog": ("[azos]\nimages = []\n", "main.c"),
    "userspace/tests/cskip": ('[azos]\nimages = []\ncheck_skip = "built elsewhere"\n', "init.c"),
}
ALPHA = "cd userspace/services/alpha && export T=1 && cargo build --release --target t --features 'linked'"
BETA = "python3 tools/build/sdk_cargo.py aarch64 --manifest-path userspace/bench/beta/Cargo.toml -- build --release"


def fixture(tmp, cargo=CARGO, sidecars=SIDECARS):
    for rel, text in cargo.items():
        os.makedirs(os.path.join(tmp, rel))
        Path(tmp, rel, "Cargo.toml").write_text(text)
    for rel, (text, src) in sidecars.items():
        os.makedirs(os.path.join(tmp, rel))
        Path(tmp, rel, "azos.toml").write_text(text)
        Path(tmp, rel, src).write_text("int x;\n")
    return op.programs(tmp)


def run_tool(tmp, mode, stdin):
    env = dict(os.environ, OPTIONAL_PROGRAMS_ROOT=tmp)
    return subprocess.run([sys.executable, str(TOOL), mode], input=stdin, env=env, capture_output=True, text=True)


class OptionalPrograms(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_features_parse_multiline_and_skip_comments(self):
        progs = fixture(self.tmp)
        feats = progs["userspace/services/alpha"][2]
        self.assertEqual(sorted(feats), ["az", "default", "linked", "probe", "spin-canary"])
        self.assertEqual(op.default_on(feats), {"linked"})

    def test_units_turn_build_into_check_and_add_variants(self):
        progs = fixture(self.tmp)
        units, _ = op.units([("riscv64", ALPHA), ("aarch64", BETA)], progs)
        got = dict(units)
        self.assertEqual(got["riscv64 userspace/services/alpha"], ALPHA.replace(" build --release ", " check --release "))
        variant = got["riscv64 userspace/services/alpha [az]"]
        self.assertTrue(variant.endswith(" --no-default-features --features az"), variant)
        self.assertNotIn("'linked'", variant)
        self.assertTrue(got["riscv64 userspace/services/alpha [+probe]"].endswith("--features 'linked' --features probe"))
        self.assertIn(" -- check --release", got["aarch64 userspace/bench/beta"])
        self.assertTrue(all(" build --release" not in c for c in got.values()))

    def test_program_without_rule_is_red(self):
        progs = fixture(self.tmp)
        _, errs = op.units([("riscv64", ALPHA)], progs)
        self.assertTrue(any(e.startswith("userspace/bench/beta: no make rule") for e in errs), errs)
        _, errs = op.units([("riscv64", ALPHA), ("aarch64", BETA)], progs)
        self.assertFalse(any("no make rule" in e for e in errs), errs)

    def test_unnamed_off_feature_is_red_canary_and_default_are_not(self):
        progs = fixture(self.tmp)
        _, errs = op.units([("riscv64", ALPHA), ("aarch64", BETA)], progs)
        self.assertEqual([e for e in errs if "feature" in e], [
            "userspace/bench/beta: feature 'fast' is off by default and unchecked: name it in "
            "[package.metadata.azos] check_variants (built alone) or check_addons (added)"])

    def test_named_feature_must_exist(self):
        cargo = dict(CARGO)
        cargo["userspace/bench/beta"] += '\n[package.metadata.azos]\ncheck_addons = ["fast", "gone"]\n'
        progs = fixture(self.tmp, cargo)
        _, errs = op.units([("riscv64", ALPHA), ("aarch64", BETA)], progs)
        self.assertEqual(errs, ["userspace/bench/beta: check_addons names 'gone', which its Cargo.toml has no feature for"])

    def test_c_targets_and_c_dir_without_rule(self):
        progs = fixture(self.tmp)
        db = ["/o/build/lx/c.elf: userspace/tests/cprog/main.c tools/x.sh | /o/build",
              "userspace/tests/cprog/main.c:",
              "/o/build/other.o: userspace/tests/cprogx/main.c"]
        found = op.c_targets(db, progs)
        self.assertEqual(found, [("userspace/tests/cprog", "/o/build/lx/c.elf")])
        self.assertEqual(op.c_errors(found, progs), [])
        self.assertEqual(op.c_errors([], progs),
                         ["userspace/tests/cprog: no make rule compiles its C, and its azos.toml gives no check_skip reason"])

    def test_cli_exit_codes(self):
        fixture(self.tmp)
        r = run_tool(self.tmp, "units", f"riscv64\t{ALPHA}\naarch64\t{BETA}\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("feature 'fast'", r.stderr)
        self.assertIn("riscv64 userspace/services/alpha [az]\t", r.stdout)
        r = run_tool(self.tmp, "c-targets", "/o/c.elf: userspace/tests/cprog/main.c\n")
        self.assertEqual((r.returncode, r.stdout), (0, "userspace/tests/cprog\t/o/c.elf\n"))
        self.assertEqual(run_tool(self.tmp, "nope", "").returncode, 2)

    def test_tree_names_every_off_feature(self):
        progs = op.programs(str(ROOT))
        errs = [e for rel, (kind, meta, feats) in sorted(progs.items()) if kind == "cargo"
                for e in op.feature_errors(rel, meta, feats)]
        self.assertEqual(errs, [])
        self.assertIn("linux", progs["userspace/bench/vsbench"][1]["check_variants"])


if __name__ == "__main__":
    unittest.main()
