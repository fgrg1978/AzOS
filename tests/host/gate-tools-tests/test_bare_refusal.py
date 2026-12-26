# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of the bare -1 rule of tools/lint/native_not_unix.py.  Run: python3 tests/host/gate-tools-tests/test_bare_refusal.py"""
import os
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/lint"))
import native_not_unix  # noqa: E402

HANDLER = "crates/core/syscall/src/plain.rs"


class BareRefusal(unittest.TestCase):
    def count(self, line, rel=HANDLER):
        with tempfile.TemporaryDirectory() as t:
            p = os.path.join(t, rel)
            os.makedirs(os.path.dirname(p))
            with open(p, "w", encoding="utf-8") as f:
                f.write(line + "\n")
            return native_not_unix.native_counts(t).get((rel, "bare_neg1"), 0)

    def test_handler_refusal_has_a_name(self):
        for line in ("return -1;", "else { return -1 };", "Err(-1)", "return SpawnEx::Failed(-1);", "return Ok(-1);", "_ => -1,",
                     "if off { -1 } else { 0 }", "if n == -1 && ended() {", "-1 if gone(fd) => stale(),", "Err(-1) => 0,",
                     "let mut r = -1i64;", "const E_PERM: i64 = -1;"):
            self.assertEqual(self.count(line), 1, line)

    def test_other_minus_one_is_free(self):
        for line in ("return REFUSED; // was -1", "let file = Open { fd: -1 };", "pin.unwrap_or(-1)", "before.map_or(-1, |h| h)", "let n = len -1;"):
            self.assertEqual(self.count(line), 0, line)
        self.assertEqual(self.count("return -1;", "crates/core/syscall/src/linux.rs"), 0, "the Linux personality speaks errno")

    def test_no_handler_answers_bare(self):
        held = {k: n for k, n in native_not_unix.native_counts(ROOT).items() if k[1] == "bare_neg1"}
        self.assertEqual(held, {})


if __name__ == "__main__":
    unittest.main()
