# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host check for the native source vocabulary ratchet."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/lint"))

import native_not_unix  # noqa: E402


class NativeWords(unittest.TestCase):
    def test_native_words_stay_bounded(self):
        _, baseline, _ = native_not_unix.read_baseline()
        counts = native_not_unix.native_counts(ROOT)
        rises, _ = native_not_unix.compare(counts, baseline, "src")
        self.assertEqual(rises, [])


if __name__ == "__main__":
    unittest.main()
