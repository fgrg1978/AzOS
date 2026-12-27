#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""fast_keeps and fast_unseen (tools/gate/ci/area/gate-rows.sh): the tier's row list is read once, not once per row,
and every answer is still the list's.  Run: python3 tests/host/gate-tools-tests/test_row_list.py"""
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PIECE = (REPO / "tools/gate/ci/area/gate-rows.sh").read_text()
CORE = (REPO / "tools/gate/ci/area/gate-core.sh").read_text()
TEMPLATE = (REPO / "tools/gate/ci/ci_check.sh.in").read_text()


def fn(name, text=PIECE):
    m = re.search(r"^%s\(\) \{ .*; \}\n" % name, text, re.M) or re.search(r"^%s\(\) \{.*?^\}\n" % name, text, re.S | re.M)
    assert m, name
    return m.group(0)


FNS = "".join(fn(n) for n in ("row_table_load", "row_table_has", "fast_keeps", "fast_keeps_list", "fast_keeps_load",
                              "fast_unseen", "ci_key_isa", "ci_key_isa_load", "ci_has_line"))
KEYS = ["rv: a", "arm: a", "x86: a", "ktest 17 cpus canary (x86)", "a [b] * ? c", "-n", "x\\y", "é wide"]


def run(script, tier="rows", rows=None):
    rows = "\n".join(KEYS) if rows is None else rows
    return subprocess.run(["bash", "-c", "set -uo pipefail\n" + FNS + script], text=True, capture_output=True,
                          env={"PATH": "/usr/bin:/bin", "CI_TIER": tier, "CI_ROWS": rows, "FAST_ROWS": "fast: one\n"},
                          stdin=subprocess.DEVNULL)


def asks(keys, **kw):
    script = "".join('fast_keeps %s && echo yes || echo no\n' % shell(k) for k in keys)
    out = run(script, **kw)
    assert out.returncode == 0, out.stderr
    return out.stdout.split()


def shell(s):
    return "'" + s.replace("'", "'\\''") + "'"


class Keeps(unittest.TestCase):
    def test_every_listed_key_and_no_other(self):
        self.assertEqual(asks(KEYS), ["yes"] * len(KEYS))
        self.assertEqual(asks(["rv: ", "rv: a ", "x86: b", "", "a [b] * ? d", "*", "rv: a\nb"]), ["no"] * 7)

    def test_a_key_of_another_length_never_meets_a_glob(self):
        self.assertEqual(asks(["rv: *", "?"], rows="rv: abc\nx"), ["no", "no"])

    def test_the_list_of_the_tier_is_read(self):
        self.assertEqual(asks(["fast: one", "rv: a"], tier="fast"), ["yes", "no"])
        self.assertEqual(asks(["fast: one", "rv: a"]), ["no", "yes"])
        self.assertEqual(asks(["rv: a"], rows=""), ["no"])

    def test_a_new_tier_reads_its_own_list(self):
        out = run('fast_keeps "rv: a" && echo yes; CI_TIER=fast; fast_keeps "rv: a" || echo no; '
                  'fast_keeps "fast: one" && echo yes')
        self.assertEqual(out.stdout.split(), ["yes", "no", "yes"])

    def test_the_list_is_read_once(self):
        out = run('n=0; fast_keeps_load() { n=$((n + 1)); FAST_KEEPS_TIER="$CI_TIER"; FAST_KEEPS_FROM=""; }\n'
                  'for k in a b c d; do fast_keeps "$k"; done; echo "$n"')
        self.assertEqual(out.stdout.strip(), "1")

    def test_no_call_expands_the_whole_list(self):
        body = fn("fast_keeps")
        for name in ("CI_ROWS", "FAST_ROWS", "fast_keeps_list", "FAST_KEEPS_FROM"):
            self.assertNotIn(name, body, "fast_keeps reads the whole list on each call")


class Unseen(unittest.TestCase):
    def test_a_listed_key_no_row_used_is_named(self):
        seen = "".join("PAR_SEEN+=%s$'\\n'\n" % shell(k) for k in KEYS if k != "-n")
        out = run("PAR_SEEN=''\n" + seen + "fast_unseen")
        self.assertEqual((out.returncode, out.stdout), (0, "-n\n"))
        out = run("PAR_SEEN=''\n" + seen + "PAR_SEEN+=-n$'\\n'\nfast_unseen")
        self.assertEqual((out.returncode, out.stdout), (0, ""))

    def test_a_list_changed_after_it_was_read_is_told(self):
        seen = "".join("PAR_SEEN+=%s$'\\n'\n" % shell(k) for k in KEYS)
        out = run("PAR_SEEN=''\n" + seen + 'fast_keeps "rv: a"; CI_ROWS="rv: a"; fast_unseen')
        self.assertIn("changed after fast_keeps read it", out.stdout)
        out = run("PAR_SEEN=''\n" + seen + 'fast_keeps "rv: a"; fast_unseen')
        self.assertEqual(out.stdout, "")


class KeyIsa(unittest.TestCase):
    ISA = "rv\trv: a\narm\tarm: a\nx86\tx86: a\nany\ta [b] * ? c\nhost\trv: ab\nx-y\tbad isa\nrv\tlong one\textra"

    def isa(self, keys):
        script = "".join('ci_key_isa %s; echo "<$CI_KEY_ISA>"\n' % shell(k) for k in keys)
        out = subprocess.run(["bash", "-c", "set -uo pipefail\n" + FNS + script], text=True, capture_output=True,
                             env={"PATH": "/usr/bin:/bin", "CI_ROWS_ISA": self.ISA}, stdin=subprocess.DEVNULL)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.split("\n")[:-1]

    def test_each_key_gets_its_own_isa(self):
        self.assertEqual(self.isa(["rv: a", "arm: a", "x86: a", "a [b] * ? c", "rv: ab"]),
                         ["<rv>", "<arm>", "<x86>", "<any>", "<host>"])

    def test_an_unknown_key_gets_none(self):
        self.assertEqual(self.isa(["rv: ", "rv: *", "a [b] * ? d", "", "rv", "rv: a\tx", "bad isa", "long one"]),
                         ["<>"] * 8)

    def test_the_isa_list_is_read_once(self):
        body = fn("ci_key_isa")
        self.assertIn("CI_KEY_ISA_READ", body)
        for word in ("awk", "CI_ROWS_ISA", "$(", "#*"):
            self.assertNotIn(word, body.split("\n", 1)[1])

    def test_has_line(self):
        out = run('ci_has_line $\'a\\nb c\' "b c" && echo y; ci_has_line $\'a\\nb c\' "b" || echo n; '
                  'ci_has_line "a*" "ab" || echo n')
        self.assertEqual(out.stdout.split(), ["y", "n", "n"])


class Seen(unittest.TestCase):
    def test_seen_keys_are_appended_not_copied(self):
        texts = {"gate-core.sh": CORE, "gate-rows.sh": PIECE, "ci_check.sh.in": TEMPLATE}
        for name, text in texts.items():
            copy = re.search(r'PAR_SEEN="\$\{PAR_SEEN[^}]*\}[^"]', text)
            self.assertIsNone(copy, name + ": PAR_SEEN copied whole on each row")
        self.assertIn('PAR_SEEN+="${key}', CORE)
        self.assertIn('PAR_SEEN+="${CI_ROW_LABEL}', TEMPLATE)
        for name in ("fast_keeps", "fast_keeps_list", "fast_keeps_load"):
            self.assertIn("#@fn %s\n" % name, TEMPLATE)


if __name__ == "__main__":
    unittest.main()
