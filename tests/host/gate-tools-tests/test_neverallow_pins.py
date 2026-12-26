#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""What the neverallow canary's run must show (tools/gate/neverallow_pins.py), on made-up suites and on the
tree's own rules and tests.  Run: python3 tests/host/gate-tools-tests/test_neverallow_pins.py"""
from pathlib import Path
import sys
import unittest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools/gate"))
import neverallow_pins as pins  # noqa: E402

RULES = """pub static RULES: &[Rule] = &[
    Rule {
        id: "one",
        always: true,
    },
    Rule {
        id: "two",
        always: true,
    },
];
"""
SUITE = """const SECOND: &str = "two";
fn rule(id: &str) -> u8 { RULES.iter().position(|r| r.id == id).unwrap() as u8 }

fn refused() -> Option<u8> {
    neverallow::check(&t, &SERVER).err().map(|r| r.rule)
}

/// Not `rule("two")`.
#[test]
fn first_is_refused() {
    assert_eq!(refused(), Some(rule("one")));
}

#[test]
#[cfg(feature = "x")]
fn second_is_refused() {
    assert_eq!(refused_by(&t), Some(SECOND), "RULES");
}

#[test]
fn both_are_listed() {
    let ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids, ["one", "two"]);
}

#[test]
fn about_something_else() {
    assert_eq!(1, 1);
}
"""


def run(*failed, counted=None):
    lines = [f"test s::{t} ... FAILED" for t in failed]
    count = len(failed) if counted is None else counted
    return "\n".join(["test s::other ... ok", *lines, f"test result: FAILED. 9 passed; {count} failed; 0 ignored"])


class Pins(unittest.TestCase):
    def faults(self, output, rules=RULES):
        return pins.faults(pins.rule_ids(rules), pins.tests_of("s", SUITE), output)

    def test_each_rule_with_its_failed_test_is_enough(self):
        self.assertEqual(self.faults(run("first_is_refused", "second_is_refused")), [])

    def test_a_rule_whose_test_did_not_fail_is_named(self):
        self.assertEqual(self.faults(run("first_is_refused")), ["two: no test that expects this rule's refusal failed"])

    def test_a_new_rule_without_a_test_is_named(self):
        rules = RULES.replace("];", '    Rule {\n        id: "three",\n    },\n];')
        self.assertEqual(self.faults(run("first_is_refused", "second_is_refused"), rules),
                         ["three: no test that expects this rule's refusal failed"])

    def test_a_list_of_the_rules_expects_no_refusal(self):
        self.assertEqual(len(self.faults(run("both_are_listed"))), 2)

    def test_a_failure_that_is_not_about_the_rules_is_named(self):
        for stray in ("about_something_else", "gone"):
            self.assertEqual(self.faults(run("first_is_refused", "second_is_refused", stray)),
                             [f"s::{stray} failed and does not ask the rules"])

    def test_a_run_that_stopped_early_is_red(self):
        named = ("first_is_refused", "second_is_refused")
        for output in ("", run(*named, counted=3), run(*named).rsplit("\n", 1)[0]):
            self.assertIn("did not end", self.faults(output)[0])

    def test_rules_written_another_way_are_not_missed(self):
        with self.assertRaises(SystemExit):
            pins.rule_ids(RULES.replace('id: "two"', "id: TWO"))

    def test_every_rule_of_the_tree_has_a_test_that_expects_it(self):
        rules, tests = pins.read_tree(REPO)
        expected = {i for text in tests.values() for i in pins.EXPECTED.findall(text)}
        self.assertEqual([r for r in rules if r not in expected], [])


if __name__ == "__main__":
    unittest.main()
