# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""The shared type-check target of mk/lints.mk: a unit built from other sources is never taken for fresh."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
RULE = ROOT / "mk/lints.mk"


def shared_flags():
    line = next(l for l in RULE.read_text().splitlines() if l.startswith("CHECK_CARGO_CONFIG ="))
    return re.findall(r"-Z[a-z-]+", line)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


class StaleUnit(unittest.TestCase):
    """A run stopped half-way, or a tree moved to another commit, can leave a unit newer than sources it never read."""

    def check(self, crate, target, flags):
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0")
        for k in ("RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
            env.pop(k, None)
        return subprocess.run(["cargo", "check", "--offline", "--quiet", *flags], cwd=crate, env=env,
                              capture_output=True, text=True)

    def test_a_unit_older_than_the_commit_is_never_fresh(self):
        self.assertIn("-Zchecksum-freshness", shared_flags(), "mk/lints.mk: the shared cells judge freshness by mtime")
        if not shutil.which("cargo"):
            self.fail("cargo is not on PATH: the stale-unit case cannot be shown")
        with tempfile.TemporaryDirectory() as td:
            crate, by_mtime, by_sum = Path(td, "tree"), Path(td, "by-mtime"), Path(td, "by-sum")
            (crate / "src").mkdir(parents=True)
            shutil.copy(ROOT / "rust-toolchain.toml", crate / "rust-toolchain.toml")
            (crate / "Cargo.toml").write_text('[package]\nname = "unit"\nversion = "0.1.0"\nedition = "2021"\n')
            (crate / "src/lib.rs").write_text("pub fn f() -> u32 { 1 }\n")
            git(crate, "init", "-q")
            git(crate, "add", ".")
            git(crate, "commit", "-q", "-m", "good")
            for target, flags in ((by_mtime, []), (by_sum, shared_flags())):
                r = self.check(crate, target, flags)
                self.assertEqual(r.returncode, 0, r.stderr)
            (crate / "src/lib.rs").write_text('pub fn f() -> u32 { "not a number" }\n')
            git(crate, "commit", "-q", "-am", "bad")
            past = time.time() - 3600
            os.utime(crate / "src/lib.rs", (past, past))
            r = self.check(crate, by_mtime, [])
            self.assertEqual(r.returncode, 0, "planted fault: without checksums the old unit passes the new commit")
            r = self.check(crate, by_sum, shared_flags())
            self.assertNotEqual(r.returncode, 0, "the shared cells' flags took a unit of the old commit for fresh")
            self.assertIn("mismatched types", r.stderr)

    def test_the_make_rule_gives_the_flags_to_the_shared_cells_only(self):
        r = subprocess.run([sys.executable, "-B", str(ROOT / "tools/lib/out_dir.py"), "--self-test"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
