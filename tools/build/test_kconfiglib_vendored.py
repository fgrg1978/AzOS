#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every tool that reads the Kconfig tree uses third_party/kconfiglib, not an installed copy.

Each case puts a decoy kconfiglib and olddefconfig on the path, as an installed package would be.
(third_party_versions.py holds the vendored files to the digests of third_party/MANIFEST.json.)
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = azos_tools.ROOT
USES = re.compile(r"^\s*(import kconfiglib|from kconfiglib import)|\"-m\", \"(olddefconfig|menuconfig|oldconfig|savedefconfig)\"", re.M)
RUNS = re.compile(r"python3 -m (olddefconfig|menuconfig|oldconfig|savedefconfig)")
# Sourced by ci_check.sh, which has the path already, and the file that sets it.
SOURCED = ("tools/gate/rows/", "tools/gate/ci/area/", "tools/gate/ci/iommu.sh", "tools/lib/kconfiglib.sh")
SELF = "tools/build/test_kconfiglib_vendored.py"
PRINT = "import kconfiglib; print(kconfiglib.__file__)"


def tracked(*globs):
    out = subprocess.check_output(["git", "-C", ROOT, "ls-files", "-co", "--exclude-standard", "--", *globs], text=True)
    return [p for p in out.splitlines() if not p.startswith("third_party/") and os.path.isfile(os.path.join(ROOT, p))]


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def python_misses(rel, text):
    """A program that uses kconfiglib and does not import azos_tools (a module is loaded by a program that does)."""
    return bool(USES.search(text)) and "__main__" in text and not re.search(r"^import azos_tools\b", text, re.M)


def shell_misses(rel, text):
    return bool(RUNS.search(text)) and not rel.startswith(SOURCED) and "tools/lib/kconfiglib.sh" not in text


class Vendored(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for name in ("kconfiglib", "olddefconfig"):
            with open(os.path.join(self.tmp.name, name + ".py"), "w", encoding="utf-8") as fh:
                fh.write("raise SystemExit('the installed copy was read')\n")
        self.env = dict(os.environ, PYTHONPATH=self.tmp.name, PYTHONDONTWRITEBYTECODE="1")

    def run_in(self, cmd):
        return subprocess.run(cmd, cwd=self.tmp.name, env=self.env, capture_output=True, text=True)

    def vendored(self, out):
        self.assertEqual(os.path.dirname(os.path.realpath(out.strip())), os.path.realpath(azos_tools.KCONFIGLIB), out)

    def test_the_decoy_is_read_without_the_path(self):
        self.assertIn("the installed copy was read", self.run_in([sys.executable, "-c", "import kconfiglib"]).stderr)

    def test_a_python_tool_and_what_it_starts(self):
        lib = os.path.join(ROOT, "tools/lib")
        r = self.run_in([sys.executable, "-c", f"import sys; sys.path.insert(0, {lib!r}); import azos_tools; {PRINT}; "
                         f"import subprocess; subprocess.run([sys.executable, '-c', {PRINT!r}], check=True, cwd='/')"])
        self.assertEqual(r.returncode, 0, r.stderr)
        for line in r.stdout.splitlines():
            self.vendored(line)
        self.assertEqual(len(r.stdout.splitlines()), 2)

    def test_a_shell_script(self):
        r = self.run_in(["bash", "-c", f'. "{ROOT}/tools/lib/kconfiglib.sh"; cd / && "{sys.executable}" -c "{PRINT}"'])
        self.vendored(r.stdout)

    def test_a_make_recipe(self):
        mk = "".join(ln for ln in read("Makefile").splitlines(True) if ln.startswith("export PYTHONPATH"))
        path = os.path.join(self.tmp.name, "Makefile")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(mk + f'probe:\n\t@cd / && "{sys.executable}" -c "{PRINT}"\n')
        self.env["MAKEFLAGS"] = ""
        r = subprocess.run(["make", "-s", "-f", path, "probe"], cwd=ROOT, env=self.env, capture_output=True, text=True)
        self.vendored(r.stdout)

    def test_cargo_names_the_same_directory(self):
        self.assertRegex(read(".cargo/config.toml"),
                         r'(?m)^\[env\]\nPYTHONPATH = \{ value = "third_party/kconfiglib", relative = true \}$')

    def test_every_user_reaches_it(self):
        py, sh = tracked("*.py"), tracked("*.sh", "*.sh.in")
        self.assertEqual([p for p in py if python_misses(p, read(p))], [])
        self.assertEqual([p for p in sh if shell_misses(p, read(p))], [])
        self.assertGreater(sum(bool(USES.search(read(p))) for p in py), 30)
        self.assertGreater(sum(bool(RUNS.search(read(p))) for p in sh), 10)
        self.assertTrue(python_misses("x.py", "import kconfiglib\nif __name__ == '__main__': pass\n"))
        self.assertTrue(shell_misses("tools/x.sh", "python3 -m olddefconfig\n"))

    def test_nothing_installs_it(self):
        for rel in tracked("tools/*", "mk/*", "Makefile"):
            if rel.endswith((".py", ".sh", ".mk", "Makefile", ".lock")) and rel != SELF:
                self.assertNotRegex(read(rel), r"kconfiglib==|pip[0-9.]* install[^\n]*kconfiglib", rel)


if __name__ == "__main__":
    unittest.main()
