#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Every gate row with a TPM starts from the gate's one saved TPM state and has the bus tap's verdict on what crossed, and
the driver defines the helpers before the first row that calls them.
Run: python3 tests/host/gate-tools-tests/test_tpm_rows.py"""
import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/lib"))
sys.path.insert(0, str(REPO / "tools/gate"))
import gen_driver  # noqa: E402

ROWS = sorted((REPO / "tools/gate/rows").glob("*.sh"))
HELPERS = ("tpm_state_new", "tpm_swtpm_start", "tpm_swtpm_up", "tpm_swtpm_down", "tpm_bus_verdict")
START = re.compile(r"\btpm_swtpm_(?:up|start)\b")
DEF = re.compile(r"^( *)(\w+)\(\) *\{(.*)")


def functions(text):
    """name -> body of every function of several lines, without the bodies of the ones defined in it."""
    out, open_ = {}, []
    for line in text.splitlines():
        code = "" if line.lstrip().startswith("#") else line
        head = DEF.match(code)
        if head and not head[3].rstrip().endswith("}"):
            open_.append((head[1], head[2]))
            out[head[2]] = ""
        elif open_ and code.startswith(open_[-1][0] + "}"):
            open_.pop()
        elif open_:
            out[open_[-1][1]] += code + "\n"
    return out


def unjudged(text):
    """The functions that boot over swtpm, themselves or through another, and never ask the bus tap."""
    funcs = functions(text)
    bad = []
    for name in (f for f, body in funcs.items() if START.search(body)):
        if "tpm_bus_verdict" in funcs[name]:
            continue
        users = [f for f, body in funcs.items()
                 if f != name and not f.startswith("gate_rows_") and re.search(rf"\b{name}\b", body)]
        bad += [f for f in users if "tpm_bus_verdict" not in funcs[f]] if users else [name]
    return bad


class TpmRows(unittest.TestCase):
    def test_every_tpm_row_has_the_tap(self):
        booting = [p for p in ROWS if START.search(p.read_text())]
        self.assertGreaterEqual(len(booting), 5, booting)
        self.assertEqual({p.name: names for p in booting if (names := unjudged(p.read_text()))}, {})

    def test_a_row_without_the_tap_is_named(self):
        boot = "    boot() {\n        tpm_swtpm_up a b\n    }\n"
        self.assertEqual(unjudged(boot + "    row() {\n        boot\n    }\n"), ["row"])
        self.assertEqual(unjudged(boot + "    row() {\n        boot\n        tpm_bus_verdict b\n    }\n"), [])
        self.assertEqual(unjudged(boot), ["boot"])

    def test_every_tpm_row_starts_from_the_saved_state(self):
        for path in ROWS:
            text = path.read_text()
            self.assertNotRegex(text, r"\bswtpm socket\b", path.name)
            if START.search(text):
                self.assertIn("tpm_state_new", text, path.name)

    def test_the_driver_defines_the_helpers_before_the_rows(self):
        driver = gen_driver.render(REPO, gen_driver.Ci).splitlines()
        users = set()
        for path in ROWS:
            _, *parts = re.split(r"^(gate_rows_\w+)\(\)", path.read_text(), flags=re.M)
            users |= {name for name, body in zip(parts[::2], parts[1::2]) if "tpm_state_new" in body}
        calls = [i for i, line in enumerate(driver) if line.split()[:1] and line.split()[0] in users]
        self.assertGreaterEqual(len(calls), 5)
        for name in HELPERS:
            at = [i for i, line in enumerate(driver) if line.startswith(f"{name}() {{")]
            self.assertEqual(len(at), 1, name)
            self.assertLess(at[0], min(calls), name)


if __name__ == "__main__":
    unittest.main()
