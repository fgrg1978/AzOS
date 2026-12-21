# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host tests of tools/gate/ci_split.py.  Run: python3 tests/host/gate-tools-tests/test_ci_split.py"""
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
sys.path.insert(0, os.path.join(ROOT, "tools/gate"))
import ci_shell  # noqa: E402
import ci_split  # noqa: E402
import gen_driver  # noqa: E402

SCRIPT = """#!/usr/bin/env bash
for ci_sub in rows canaries ci; do :; done
printf() { command printf "$@"; }
# first doc line
# second doc line
alpha_row() { echo alpha; }
CI_X=1
beta_row() { # beta <a>
    local a="$1"
    cat <<EOF
}
EOF
    if true; then
        inner() { :; }
    fi
}
mixed_row() { :; }; alpha_row
gamma_row() {
    echo gamma
}
alpha_row
"""

RULES = ci_split.layout("```layout\nstay ^printf$\narea/a.sh ^(alpha|beta)_row$\nb.sh .\n```")
TREE_RULES = "```layout\narea/a.sh ^a_.*$\narea/gate-x.sh .\n```\n"
PIECE = ci_split.HEADER + "\na_help() { :; }\n"
SHARED = ci_split.HEADER + "\nb_help() { :; }\n"
ROWS = {"a.sh": "gate_rows_a() {\n    a_help; b_help\n}\n", "b.sh": "gate_rows_b() {\n    b_help\n}\n"}


class CiSplit(unittest.TestCase):
    def setUp(self):
        self.driver, self.files = ci_split.split(SCRIPT, RULES)

    def test_split_shape_and_verify(self):
        self.assertEqual(sorted(self.files), ["area/a.sh", "b.sh"])
        self.assertIn("# first doc line\n# second doc line\nalpha_row()", self.files["area/a.sh"])
        self.assertIn("EOF\n}\nEOF", self.files["area/a.sh"])
        self.assertIn("inner() { :; }", self.files["area/a.sh"])
        self.assertIn("mixed_row() { :; }; alpha_row", self.driver)
        self.assertIn("printf() {", self.driver)
        self.assertIn("#@fn alpha_row\nCI_X=1\n#@fn beta_row\n", self.driver)
        self.assertNotIn("echo alpha", self.driver)
        self.assertEqual(ci_split.verify(SCRIPT, self.driver, self.files), [])

    def test_a_generator_directive_stays_in_the_driver(self):
        text = "#@slot s\n# doc\nf() { :; }\n"
        driver, files = ci_split.split(text, ci_split.layout("```layout\nx.sh .\n```"))
        self.assertEqual(driver, "#@slot s\n#@fn f\n")
        self.assertIn("# doc\nf()", files["x.sh"])
        self.assertNotIn("#@slot", files["x.sh"])

    def test_pieces_go_back_where_they_were(self):
        self.assertEqual(ci_split.expand(self.driver, ci_split.pieces(self.files)), SCRIPT)

    def test_canary_changed_body_is_caught(self):
        files = dict(self.files, **{"b.sh": self.files["b.sh"].replace("echo gamma", "echo gamma2")})
        self.assertIn("the driver with its pieces put back is not the original",
                      ci_split.verify(SCRIPT, self.driver, files))

    def test_canary_lost_function_is_caught(self):
        files = dict(self.files, **{"area/a.sh": self.files["area/a.sh"].replace("alpha_row() { echo alpha; }", "")})
        self.assertTrue(any("no piece defines" in p for p in ci_split.verify(SCRIPT, self.driver, files)))

    def test_canary_changed_driver_is_caught(self):
        driver = self.driver.replace("CI_X=1", "CI_X=2")
        self.assertIn("the driver with its pieces put back is not the original",
                      ci_split.verify(SCRIPT, driver, self.files))

    def test_canary_piece_without_a_driver_line_is_caught(self):
        driver = self.driver.replace("#@fn gamma_row\n", "")
        self.assertTrue(any("no `#@fn` line" in p for p in ci_split.verify(SCRIPT, driver, self.files)))

    def test_duplicate_and_unmatched_refused(self):
        with self.assertRaises(SystemExit):
            ci_split.split(SCRIPT + "alpha_row() { :; }\n", RULES)
        with self.assertRaises(SystemExit):
            ci_split.split(SCRIPT, ci_split.layout("```layout\nstay ^printf$\n```"))
        with self.assertRaises(ValueError):
            ci_split.pieces({"x.sh": "f() { :; }\n", "y.sh": "f() { :; }\n"})

    def test_piece_cannot_silently_drop_top_level_code(self):
        with self.assertRaisesRegex(ValueError, "x.sh:2: expected a function definition"):
            ci_split.pieces({"x.sh": "f() { :; }\nmode=strict\n"})

    def test_generator_puts_each_piece_at_its_line(self):
        with tempfile.TemporaryDirectory() as d:
            area = os.path.join(d, "tools/gate/ci/area")
            os.makedirs(area)
            os.makedirs(os.path.join(d, "tools/gate/rows"))
            with open(os.path.join(d, "tools/gate/ci/ci_check.sh.in"), "w") as fh:
                fh.write("#!/bin/bash\n#@fn f\nf\n")
            with open(os.path.join(area, "a.sh"), "w") as fh:
                fh.write(ci_split.HEADER + "\n# says f\nf() { echo f; }\n")
            self.assertEqual(gen_driver.render(d, gen_driver.Ci), "#!/bin/bash\n# says f\nf() { echo f; }\nf\n")
            os.remove(os.path.join(area, "a.sh"))
            with self.assertRaises(ValueError):
                gen_driver.render(d, gen_driver.Ci)

    def tree(self, template, pieces, rows):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        files = [("ci/ci_check.sh.in", template), ("ci/SPLIT.md", TREE_RULES)]
        files += [("ci/area/" + k, v) for k, v in pieces.items()] + [("rows/" + k, v) for k, v in rows.items()]
        for rel, text in files:
            path = os.path.join(d.name, "tools/gate", rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        return d.name

    def test_check_accepts_a_kept_layout(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        self.assertEqual(ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, ROWS)), [])

    def test_a_definition_has_one_home(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        root = self.tree("#@fn a_help\n#@fn b_help\nb_help() { :; }\n", pieces, ROWS)
        with open(os.path.join(root, "tools/gate/ci/disk.sh"), "w") as fh:
            fh.write("a_help() { :; }\n")
        problems = ci_split.check(root)
        self.assertIn("a_help is defined in area/a.sh and in ci/disk.sh", problems)
        self.assertIn("b_help is defined in area/gate-x.sh and in the driver", problems)

    def test_a_here_document_is_not_a_definition(self):
        text = "f() {\n    cat <<EOF\nsample() { :; }\nEOF\n}\ng() { :; }\n"
        self.assertEqual(ci_split.chunks(text.split("\n")), [(0, 4, "f"), (5, 5, "g")])
        text = "f() {\n    cat <<'EOF'\n}\n}\nEOF\n}\ng() { :; }\n"
        self.assertEqual(ci_split.chunks(text.split("\n")), [(0, 5, "f"), (6, 6, "g")])

    def test_only_command_words_count_as_a_use(self):
        words = ci_shell.code_words(
            'a_help x # b_help\n'
            'echo "c_help failed" "$(d_help)" \'e_help broke\'\n'
            'par label f_help 1; g_help|h_help; "i_help"\n'
            'cat <<EOF\nj_help\nEOF\n'
            'bash -c "\nk_help\n"\n'
            'n=${#arr[@]}; l_help\n'
            'why="$(m_help "$log" "x")"; echo "(a=$(n_help "$b")): c_help not"\n'
            'v=`o_help x`; echo `p_help` "`q_help`"; r_help\n')
        for used in ("a_help", "d_help", "f_help", "g_help", "h_help", "i_help", "k_help", "l_help", "m_help", "n_help",
                     "o_help", "p_help", "q_help", "r_help"):
            self.assertIn(used, words)
        for unused in ("b_help", "c_help", "e_help", "j_help"):
            self.assertNotIn(unused, words)

    def test_an_escaped_backtick_is_text_and_a_nested_one_is_code(self):
        words = ci_shell.code_words(
            'echo "run \\`a_help\\` first"; x="\\`b_help\\`"; echo \\`c_help\\`\n'
            'v=`echo \\`d_help\\` t_help`; w="`e_help \\"x\\"`"; f_help\n'
            'y="`echo \\`g_help\\``"; h_help\n')
        for used in ("d_help", "e_help", "f_help", "g_help", "h_help"):
            self.assertIn(used, words)
        for unused in ("a_help", "b_help", "c_help", "t_help"):
            self.assertNotIn(unused, words)

    def test_check_counts_commands_not_words_in_comments_or_messages(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        rows = dict(ROWS, **{"b.sh": 'x() {\n    b_help  # a_help\n    echo "a_help broke"\n}\n'})
        self.assertEqual(ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, rows)), [])

    def test_canary_check_needs_the_owning_area_to_call_the_helper(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        rows = {"a.sh": "gate_rows_a() {\n    b_help\n}\n", "b.sh": ROWS["b.sh"] + "y() {\n    a_help\n}\n"}
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, rows))
        self.assertEqual(len(problems), 2)
        self.assertIn("a_help of area/a.sh is also used by rows of b", problems[0])
        self.assertIn("a_help of area/a.sh is not called from the rows of a", problems[1])

    def test_a_piece_whose_area_has_no_rows_is_refused(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        rows = {"b.sh": ROWS["b.sh"] + "y() {\n    a_help\n}\n"}
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, rows))
        self.assertIn("area/a.sh is an area piece and tools/gate/rows has no rows of a", problems)
        self.assertIn("a_help of area/a.sh is also used by rows of b", problems)

    def test_an_empty_area_piece_still_needs_rows(self):
        pieces = {"a.sh": PIECE, "c.sh": ci_split.HEADER, "gate-x.sh": SHARED}
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, ROWS))
        self.assertEqual(problems, ["area/c.sh is an area piece and tools/gate/rows has no rows of c"])

    def test_a_helper_name_in_a_message_is_no_call(self):
        words = ci_shell.code_words(
            'echo a_help broke; b_help\n'
            'builtin printf %s c_help; d_help\n'
            'if x; then echo e_help $(f_help); fi\n'
            'par row g_help\n'
            'skip_row h_help && i_help\n')
        for used in ("b_help", "d_help", "f_help", "g_help", "i_help"):
            self.assertIn(used, words)
        for unused in ("a_help", "c_help", "e_help", "h_help"):
            self.assertNotIn(unused, words)

    def test_check_counts_a_row_runner_callback_but_not_an_echoed_name(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        rows = dict(ROWS, **{"b.sh": 'x() {\n    b_help\n    echo a_help broke >&2\n}\n'})
        self.assertEqual(ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, rows)), [])
        rows = dict(ROWS, **{"b.sh": 'x() {\n    par label a_help\n}\n'})
        self.assertIn("a_help of area/a.sh is also used by rows of b",
                      ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, rows)))

    def test_a_here_document_outside_a_definition_is_no_definition(self):
        text = "cat <<EOF\nsample() { :; }\nEOF\ng() { :; }\n"
        self.assertEqual(ci_split.chunks(text.split("\n")), [(3, 3, "g")])
        text = "f() { cat <<EOF; }\nsample() { :; }\nEOF\ng() { :; }\n"
        self.assertEqual(ci_split.chunks(text.split("\n")), [(0, 2, "f"), (3, 3, "g")])
        text = "# cat <<EOF\nh() { :; }\ng() { echo '<<EOF'; }\nEOF\n"
        self.assertEqual([c[2] for c in ci_split.chunks(text.split("\n"))], ["h", "g"])

    def test_split_and_check_survive_a_helper_with_a_here_document_definition(self):
        text = "#!/bin/bash\nh() {\n    cat <<EOF\nsample() { :; }\nEOF\n}\ncat <<EOF\nsample() { :; }\nEOF\nh\n"
        driver, files = ci_split.split(text, ci_split.layout("```layout\narea/a.sh ^h$\n```"))
        self.assertEqual(ci_split.verify(text, driver, files), [])
        self.assertEqual(driver.count("#@fn"), 1)

    def test_the_lint_row_of_the_generator_names_the_modules_it_imports(self):
        with open(os.path.join(ROOT, "tools/lint/areas/gate/lint_paths.tsv")) as fh:
            row = next(l.split("\t") for l in fh if l.startswith("gate driver generated\t"))[1].split()
        with open(os.path.join(ROOT, "tools/gate/gen_driver.py")) as fh:
            imported = [m for m in re.findall(r"^import (\w+)", fh.read(), re.M) if os.path.exists(os.path.join(ROOT, "tools/gate", m + ".py"))]
        self.assertIn("ci_split", imported)
        for m in imported:
            self.assertIn("tools/gate/%s.py" % m, row)

    @unittest.skipUnless(os.path.isdir(os.path.join(ci_split.GATE, "ci", ci_split.AREA)), "pre-split checkout")
    def test_checked_in_piece_layout(self):
        self.assertEqual(ci_split.check(ROOT), [])

    def test_canary_check_refuses_a_helper_another_area_uses(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        rows = dict(ROWS, **{"b.sh": "x() {\n    a_help\n}\n"})
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", pieces, rows))
        self.assertEqual(len(problems), 1)
        self.assertIn("a_help of area/a.sh is also used by rows of b", problems[0])

    def test_canary_check_refuses_a_helper_the_driver_uses(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\na_help\n", pieces, ROWS))
        self.assertIn("a_help of area/a.sh is also used by the driver", problems[0])

    def test_canary_check_refuses_a_definition_left_in_the_driver(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\nc_help() { :; }\n", pieces, ROWS))
        self.assertIn("c_help stays in the driver template", problems[0])

    def test_canary_check_refuses_a_definition_in_the_wrong_piece(self):
        problems = ci_split.check(self.tree("#@fn a_help\n#@fn b_help\n", {"a.sh": SHARED, "gate-x.sh": PIECE}, ROWS))
        self.assertEqual(sorted(p.split(" is in ")[0] for p in problems if " is in " in p), ["a_help", "b_help"])

    def test_canary_check_refuses_a_name_in_two_pieces_or_a_piece_without_a_line(self):
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED + PIECE}
        self.assertIn("defined in two pieces", ci_split.check(self.tree("#@fn a_help\n", pieces, ROWS))[0])
        pieces = {"a.sh": PIECE, "gate-x.sh": SHARED}
        self.assertIn("no `#@fn` line", ci_split.check(self.tree("#@fn a_help\n", pieces, ROWS))[0])


if __name__ == "__main__":
    unittest.main()
