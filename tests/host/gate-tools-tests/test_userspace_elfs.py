#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/build"))
import userspace_elfs as ue  # noqa: E402

DB = """\
# Files
/o/build/a.elf: x.rs | /o/b.config
#  recipe to execute (from 'mk/userspace.mk', line 1):
\tcd userspace/services/a && $(USPACE_BUILD) $(RV_UFLAGS)
\tcp $(A_BUILT) $@
/o/build/aarch64/a.elf: x.rs
#  recipe to execute (from 'mk/userspace.mk', line 2):
\tcd userspace/services/a && export K=1 && $(USPACE_BUILD) $(AARCH64_UFLAGS)
/o/build/x86_64/a.elf: x.rs
\tcd userspace/services/a && $(USPACE_BUILD) $(X86_64_UFLAGS) --features f
/o/build/why.elf: x.rs
#  recipe to execute (from 'mk/userspace.mk', line 3):
\t$(SDK_BUILD_riscv64) --manifest-path userspace/services/why/Cargo.toml
/o/build/aarch64/why.elf: x.rs
\t$(SDK_CARGO_aarch64) --target-dir $(AZOS_OUT)/t -- build --release
/o/build/linux-vdso.so: x.rs
\tcd v && $(USPACE_BUILD) $(LXVDSO_UFLAGS_RISCV64)
/o/build/disk.img: a.elf
\tmcopy -i $@ a.elf ::A.ELF
FLAGS = $(RV_UFLAGS)
\tnot a recipe of a target
"""


class UserspaceElfs(unittest.TestCase):
    def test_each_isa_gets_own_rules(self):
        self.assertEqual(ue.elfs(DB.splitlines(), "riscv64"), ["/o/build/a.elf", "/o/build/why.elf", "/o/build/linux-vdso.so"])
        self.assertEqual(ue.elfs(DB.splitlines(), "aarch64"), ["/o/build/aarch64/a.elf", "/o/build/aarch64/why.elf"])
        self.assertEqual(ue.elfs(DB.splitlines(), "x86_64"), ["/o/build/x86_64/a.elf"])

    def test_comment_line_keeps_target(self):
        self.assertIn("/o/build/a.elf", ue.elfs(DB.splitlines(), "riscv64"))

    def test_non_cargo_rule_unlisted(self):
        for isa in ue.ISAS:
            self.assertNotIn("/o/build/disk.img", ue.elfs(DB.splitlines(), isa))

    def test_unknown_isa_refused(self):
        r = subprocess.run([sys.executable, str(ROOT / "tools/build/userspace_elfs.py"), "mips"], input="", capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)

    def test_check_refuses_unknown_isa(self):
        r = subprocess.run(["bash", str(ROOT / "tools/build/userspace_check.sh"), "mips"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
