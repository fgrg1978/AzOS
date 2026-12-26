#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""A `compile_fail` example passes on any error, a mistyped path included, unless it names its code and rustdoc compares it."""
import os
import re
import subprocess
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
FENCE = re.compile(r"^\s*//[/!] ?```(?:rust,)?compile_fail(.*)$")
# Refusals of a macro, which have no code: `documented_refusals_name_their_error` (idl-macros) compares their text.
BY_TEXT = "crates/core/idl/src/lint.rs"
RUSTDOC = "../../../tools/test/rustdoc_codes.sh"


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def sources():
    for at, dirs, names in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in ("target", "third_party") and not d.startswith(".")]
        yield from (os.path.relpath(os.path.join(at, n), ROOT) for n in names if n.endswith(".rs"))


def examples():
    for path in sources():
        lines = read(path).split("\n")
        for i, line in enumerate(lines):
            m = FENCE.match(line)
            if m:
                end = next(j for j in range(i + 1, len(lines)) if "```" in lines[j])
                yield path, i + 1, m[1], lines[i + 1:end]


def compares(path):
    """Does the run of this file's examples compare their codes?"""
    if path.startswith("crates/core/idl/"):
        return f'build.rustdoc=\\"{{}}/{RUSTDOC}\\"' in read("tests/host/idl-tests/tests/run.rs")
    m = re.match(r"tests/host/[^/]+/", path)
    return bool(m) and f'\nrustdoc = "{RUSTDOC}"\n' in read(m[0] + ".cargo/config.toml")


class CompileFailCodes(unittest.TestCase):
    def test_every_refusal_names_its_error(self):
        found = list(examples())
        self.assertGreater(len(found), 40)
        for path, line, tags, body in found:
            by_text = path == BY_TEXT and any("// error: " in l for l in body)
            self.assertTrue(re.fullmatch(r",E\d{4}", tags) or by_text, f"{path}:{line} names no error")

    def test_codes_are_compared(self):
        for path in sorted({e[0] for e in examples()}):
            self.assertTrue(compares(path), f"{path}: its suite does not compare error codes")

    def test_only_rustdoc_sees_the_variable(self):
        for suite in sorted(os.listdir(os.path.join(ROOT, "tests/host"))):
            config = f"tests/host/{suite}/.cargo/config.toml"
            if os.path.exists(os.path.join(ROOT, config)):
                self.assertNotIn("RUSTC_BOOTSTRAP", read(config), f"{config} gives it to every build script")
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "rustdoc")
            with open(fake, "w", encoding="utf-8") as f:
                f.write('#!/bin/sh\necho "$RUSTC_BOOTSTRAP" "$#" "$2"\nexit 3\n')
            os.chmod(fake, 0o755)
            env = {"PATH": f"{d}:/usr/bin:/bin"}
            wrapper = os.path.join(ROOT, "tests/host/rings-tests", RUSTDOC)
            ran = subprocess.run([wrapper, "--test", "a b"], env=env, capture_output=True, text=True)
        self.assertEqual((ran.stdout, ran.returncode), ("1 2 a b\n", 3))


if __name__ == "__main__":
    unittest.main()
