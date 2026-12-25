# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""An image is rebuilt when the ISA flags of its configuration change, and only then: mk/kernel.mk's own
`user_isa_stamp` in a small makefile, with a stub for the flags printer. Canary: make the image's
prerequisite order-only (`| stamp`) and the second change builds nothing."""
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
STUB = "import sys\nprint(*[l.strip() for l in open(sys.argv[2]) if l.startswith('+')])\n"
IMAGE = "image: out/user-isa.flags\n\techo built >>log\n\ttouch $@\n"


def rule():
    text = (ROOT / "mk/kernel.mk").read_text()
    start = text.index("define user_isa_stamp\n")
    return text[start:text.index("endef\n", start) + len("endef\n")]


class UserIsaStamp(unittest.TestCase):
    def test_flags_rebuild_and_nothing_else_does(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "tools/build").mkdir(parents=True)
            # The flags are the lines of the configuration that start with `+`.
            (d / "tools/build/kconfig_to_cargo.py").write_text(STUB)
            (d / "Makefile").write_text(
                "PYTHON := python3\nTRIPLE = $(shell cat triple)\nfirst: image\n.PHONY: FORCE\nFORCE:\n" + rule()
                + "$(eval $(call user_isa_stamp,out/user-isa.flags,config,$$(TRIPLE)))\n" + IMAGE)

            def built(config, triple):
                (d / "config").write_text(config)
                (d / "triple").write_text(triple + "\n")
                subprocess.run(["make", "-s", "image"], cwd=d, check=True)
                # Some makes compare whole seconds: what this run left is older than anything the coming one writes.
                now = time.time()
                os.utime(d / "out/user-isa.flags", (now - 20, now - 20))
                os.utime(d / "image", (now - 10, now - 10))
                return (d / "log").read_text().count("built")

            self.assertEqual(built("+zbb\nother=1\n", "soft"), 1)
            self.assertEqual(built("+zbb\nother=2\n", "soft"), 1, "another symbol")
            self.assertEqual(built("+zba\nother=2\n", "soft"), 2, "a codegen flag")
            self.assertEqual(built("+zba\nother=2\n", "hard"), 3, "the target")
            self.assertEqual((d / "out/user-isa.flags").read_text(), "hard +zba\n")

    def test_every_isa_uses_it(self):
        text = (ROOT / "mk/kernel.mk").read_text()
        for elfs, stamp in [("RV_USER_ELFS", "OUT_BUILD"), ("AARCH64_USER_ELFS", "AARCH64_DIR"),
                            ("IMAGE_ELF_PATHS_X86_64", "X86_64_DIR")]:
            self.assertIn(f"\n$({elfs}): $({stamp})/user-isa.flags\n", text)


if __name__ == "__main__":
    unittest.main()
