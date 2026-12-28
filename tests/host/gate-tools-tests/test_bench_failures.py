# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

import unittest
from pathlib import Path


class BenchFailures(unittest.TestCase):
    def test_ring_twins_report_failures(self):
        src = Path(__file__).resolve().parents[3] / "userspace/bench/vsbench/src"
        native = (src / "ioring.rs").read_text()
        linux = (src / "abi_linux.rs").read_text()
        formatter = native.split("fn batch_failure(", 1)[1].split("\n}", 1)[0]
        self.assertIn('abi.write(prefix);', formatter)
        self.assertIn("put_i(abi, last);", formatter)
        self.assertIn("put_u(abi, bad as u64);", formatter)
        for side in (native, linux):
            prefix = side.index('abi.write(b"[VSBENCH] ioring-batch ");')
            self.assertIn('batch_failure(abi, b": FAIL rc=", bad, last);', side[prefix:].split("}", 1)[0])
            self.assertIn('batch_failure(abi, b"[VSBENCH] ioring-deep: FAIL rc=", bad, last);', side)


if __name__ == "__main__":
    unittest.main()
