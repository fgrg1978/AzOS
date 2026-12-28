# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/build"))
import limits_split  # noqa: E402


class LimitsRange(unittest.TestCase):
    def test_build_checks_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            (root / "Kconfig").write_text('config SLOTS\n    int "slots"\n    range 1 4\n', encoding="utf-8")
            config = root / "test.config"
            config.write_text("CONFIG_SLOTS=4\n", encoding="utf-8")
            self.assertEqual(limits_split.resolve(root, config)[0]["SLOTS"], "CONFIG_SLOTS=4")
            config.write_text("CONFIG_SLOTS=5\n", encoding="utf-8")
            with self.assertRaisesRegex(limits_split.SplitError, r"SLOTS=5 outside 1\.\.=4"):
                limits_split.resolve(root, config)


if __name__ == "__main__":
    unittest.main()
