#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Exercise the actual Make and shell discovery with isolated tool stubs."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../lib"))
import azos_tools  # noqa: E402

ROOT = Path(azos_tools.ROOT)


class Discovery(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.defpath)
        self.env.pop('LX_CC', None)
        self.env.pop('PYTHON', None)

    def stub(self, name, body):
        p = self.bin / name
        p.write_text('#!/bin/sh\n' + body + '\n')
        p.chmod(0o755)

    def compiler(self, kind, override=None):
        env = self.env.copy()
        if override is not None:
            env['LX_CC'] = override
        if kind == 'make':
            line = next(x for x in (ROOT / 'mk/userspace.mk').read_text().splitlines() if x.startswith('LX_CC ?='))
            cmd = ['make', '-s', '-f', '-', 'show']
            source = line + '\nshow:\n\t@printf "%s\\n" "$(LX_CC)"\n'
        else:
            text = (ROOT / 'tools/bench/lat_linux/run.sh').read_text()
            source = text[text.index('cc="${LX_CC:-}"'):text.index('lld="$(rustc')]
            source = 'set -eu\n' + source + '\nprintf "%s\\n" "$cc"\n'
            cmd = ['bash', '-s']
        return subprocess.check_output(cmd, input=source, text=True, env=env).strip()

    def test_compiler_discovery(self):
        for kind in ('make', 'shell'):
            with self.subTest(kind=kind):
                self.assertEqual(self.compiler(kind), 'clang')
                self.stub('brew', 'exit 1')
                self.assertEqual(self.compiler(kind), 'clang')
                prefix = self.root / 'llvm'
                (prefix / 'bin').mkdir(parents=True, exist_ok=True)
                clang = prefix / 'bin/clang'
                clang.write_text('stub')
                self.stub('brew', 'printf "%s\\n" "$TEST_PREFIX"')
                self.env['TEST_PREFIX'] = str(prefix)
                self.assertEqual(self.compiler(kind), 'clang')
                clang.chmod(0o755)
                self.assertEqual(self.compiler(kind), str(clang))
                self.assertEqual(self.compiler(kind, 'custom-cc'), 'custom-cc')
                clang.unlink()
                (self.bin / 'brew').unlink()

    def test_python_discovery(self):
        text = (ROOT / 'mk/kernel.mk').read_text()
        block = text[text.index('ifeq ($(origin PYTHON),undefined)'):text.index('\nendif', text.index('ifeq ($(origin PYTHON),undefined)')) + len('\nendif')]
        source = block + '\nshow:\n\t@printf "%s\\n" "$(PYTHON)"\n'
        self.stub('python3.14', 'exit 1')
        self.stub('python3.13', 'exit 0')
        env = dict(self.env, AZOS_OUT=str(self.root / 'out'))
        cmd = ['make', '-s', '-f', '-', 'show']
        self.assertEqual(subprocess.check_output(cmd, input=source, text=True, env=env).strip(), 'python3.13')
        env['PYTHON'] = 'custom-python'
        self.assertEqual(subprocess.check_output(cmd, input=source, text=True, env=env).strip(), 'custom-python')

    def test_pick_python_takes_the_first_accepted_and_falls_back_to_python3(self):
        pick = ['sh', str(ROOT / 'tools/build/pick_python.sh')]
        self.stub('python3', 'exit 1')
        self.stub('python3.14', 'exit 1')
        self.stub('python3.12', 'exit 0')
        self.stub('python3.11', 'exit 0')
        self.stub('mine', 'exit 0')
        out = lambda *args: subprocess.check_output(pick + list(args), text=True, env=self.env).strip()  # noqa: E731
        self.assertEqual(out(), 'python3.12')
        self.assertEqual(out('mine'), 'mine')
        self.assertEqual(out('absent-python'), 'python3.12')
        for name in ('python3.12', 'python3.11'):
            self.stub(name, 'exit 1')
        self.assertEqual(out(), 'python3')


if __name__ == '__main__':
    unittest.main()
