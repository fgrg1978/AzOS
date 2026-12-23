# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""`captest-row` puts a reservation on CPU 3 into the image: a row that boots it with fewer than four CPUs halts at admission."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
START = re.compile(r"^( *)([a-z]\w*)\(\) \{")
SMP = re.compile(r"-smp (\d+)")


def functions(text):
    """(name, body) of every shell function, a nested one also on its own."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = START.match(line)
        if not m or line.rstrip().endswith("}"):
            continue
        end = next((j for j in range(i + 1, len(lines)) if re.match(m[1] + r"\}", lines[j])), len(lines) - 1)
        yield m[2], "\n".join(l for l in lines[i:end + 1] if not l.lstrip().startswith("#"))


def short_of_cpus(text):
    """The functions that boot a `captest-row` image and name CPUs, but never four."""
    bad = []
    for name, body in functions(text):
        cpus = [int(n) for n in SMP.findall(body)]
        if not name.startswith("gate_rows_") and "captest-row" in body and cpus and max(cpus) < 4:
            bad.append(name)
    return bad


class RowCpus(unittest.TestCase):
    def test_captest_images_get_four_cpus(self):
        files = [*ROOT.glob("tools/gate/rows/*.sh"), *ROOT.glob("tools/gate/rows/*.d/*.sh"), *ROOT.glob("tools/gate/ci/area/*.sh")]
        texts = {f: f.read_text() for f in files}
        self.assertGreater(sum("captest-row" in t for t in texts.values()), 3)
        self.assertEqual({f.name: b for f, t in texts.items() if (b := short_of_cpus(t))}, {})

    def test_two_cpus_are_named(self):
        row = "    a_row() { # a_row <label>\n        x86_kbuild \"captest-row\" k\n        x86_qemu k l -smp %d\n    }\n"
        self.assertEqual(short_of_cpus(row % 2), ["a_row"])
        self.assertEqual(short_of_cpus(row % 4), [])


if __name__ == "__main__":
    unittest.main()
