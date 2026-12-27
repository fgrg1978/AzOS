# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
"""Host canaries for tools/dev/migrate_area_tables.py and its consumers."""

from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tools" / part) for part in ("lint", "build", "dev")]
import api_surface
import area_tables
import duplication_lint
import file_size_lint
import gen_elf_deps
import lint_select
import maintainers_lint
import migrate_area_registries
import migrate_area_tables
import mmio_accessors
import test_names
import unsafe_budget
import unsafe_location


class AreaTables(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.put("MAINTAINERS.tsv", "**\tbuild-gate\na/**\ta\nb/**\tb\n")

    def put(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def shard(self, name, area, text):
        return self.put(area_tables.AREAS / area / name, text)

    def test_budget_round_trip_and_duplicate(self):
        flat = self.root / unsafe_budget.BASELINE
        self.shard(flat.name, "build-gate", "@unsafe-share\t0\n")
        cur = {p: dict.fromkeys(unsafe_budget.FIELDS, i) | {"kernel": False, "forbid": 0}
               for i, p in enumerate(("a", "b"))}
        unsafe_budget.write_baseline(flat, *unsafe_budget.as_rows(cur))
        self.assertFalse(flat.exists())
        self.assertTrue((self.root / area_tables.AREAS / "b" / flat.name).exists())
        self.assertEqual(set(unsafe_budget.read_baseline(flat)[0]), {"a", "b"})
        self.shard(flat.name, "a", "b\t1\t1\t1\t1\t0\t-\n")
        with self.assertRaisesRegex(ValueError, "duplicate row b"):
            unsafe_budget.read_baseline(flat)

    def test_core_and_debt_feed_location_guard(self):
        core = self.shard("unsafe_core.tsv", "a", "a/src/hw.rs\ta\thardware\n")
        debt = self.shard("unsafe_debt.tsv", "b", "b/src/lib.rs\t1\n")
        sites = {"a/src/hw.rs": 1, "b/src/lib.rs": 1}
        with patch.object(unsafe_location, "sites", return_value=sites), redirect_stdout(io.StringIO()):
            self.assertEqual(0, unsafe_location.check(self.root))
            debt.write_text("")
            self.assertEqual(1, unsafe_location.check(self.root))
            debt.write_text("b/src/lib.rs\t1\n")
            core.write_text("")
            self.assertEqual(1, unsafe_location.check(self.root))

    def test_hooks_read_all_shards(self):
        if not (ROOT / "config/Kconfig.userspace").exists():
            subprocess.run([sys.executable, ROOT / "tools/build/gen_userspace_kconfig.py"],
                           cwd=ROOT, check=True)
        import kconfig_lint

        self.put("Kconfig", "config A\n\tbool\n")
        cargo = self.put("kernel/Cargo.toml", "[features]\nx-canary = []\ny-canary = []\n")
        self.shard("compile_time_hooks.tsv", "a", "x-canary\tconst\ta/src/lib.rs\n")
        second = self.shard("compile_time_hooks.tsv", "b", "y-canary\tconst\tb/src/lib.rs\n")
        errors, _ = kconfig_lint.lint(self.root, cargo, generate=False, kconfig=False)
        self.assertEqual(errors, [])
        second.unlink()
        errors, _ = kconfig_lint.lint(self.root, cargo, generate=False, kconfig=False)
        self.assertTrue(any("hook `y-canary` is not in" in error for error in errors))

    def test_name_and_mmio_readers(self):
        tests = {"b/src/lib.rs": [(1, "a_test_name_over_the_word_limit")]}
        self.shard("test_names.tsv", "a", "# names\n")
        names = self.shard("test_names.tsv", "b", "b/src/lib.rs\t1\n")
        with patch.object(test_names, "scan", return_value=tests), redirect_stdout(io.StringIO()):
            self.assertEqual(test_names.full_check(self.root)[0], 0)
            names.unlink()
            self.assertEqual(test_names.full_check(self.root)[0], 1)
        self.shard("mmio_accessors.tsv", "a", "1\ta/src/lib.rs\tregister\n")
        raw = self.shard("mmio_accessors.tsv", "b", "2\tb/src/lib.rs\tregister\n")
        path = self.root / mmio_accessors.RAW_BASELINE
        self.assertEqual(mmio_accessors.load_counts(path), {"a/src/lib.rs": 1, "b/src/lib.rs": 2})
        raw.unlink()
        errors = mmio_accessors.compare({"b/src/lib.rs": 2}, mmio_accessors.load_counts(path),
                                        path, "raw", "update")
        self.assertTrue(any("b/src/lib.rs" in error for error in errors))

    def test_registry_rows_keyed_by_two_columns(self):
        self.shard("hooks.tsv", "a", "f.rs\tH\t-\tconst\tn\n")
        self.shard("hooks.tsv", "b", "f.rs\tG\t-\tconst\tn\n")
        path = self.root / "tools/lint/hooks.tsv"
        self.assertEqual([f[1] for _, _, f in area_tables.rows(path)], ["H", "G"])
        self.shard("hooks.tsv", "b", "f.rs\tG\t-\tconst\tn\nf.rs\tH\t-\tconst\tn\n")
        with self.assertRaisesRegex(ValueError, "duplicate row f.rs\tH"):
            list(area_tables.lines(path))

    def test_rows_in_the_wrong_area_file_are_found(self):
        path = "tools/lint/hooks.tsv"
        self.shard("hooks.tsv", "a", "a/src/lib.rs\tH\t-\tconst\tn\nb/src/lib.rs\tG\t-\tconst\tn\n")
        self.shard("hooks.tsv", "b", "b/src/lib.rs\tI\t-\tconst\tn\n")
        found = area_tables.misplaced(self.root, path, lambda fields: fields[:1])
        self.assertEqual(len(found), 1)
        self.assertIn("row of a, belongs to b", found[0])
        self.assertEqual(area_tables.place(self.root, [["a/x"], ["b/x"], []], lambda fields: fields[:1]),
                         ["a", "b", "build-gate"])

    def test_lint_paths_sets_resolve_across_files(self):
        items = [("a:1", "k\t@t y\n"), ("b:1", "@s\t*.rs\n"), ("b:2", "@t\t@s x\n"), ("b:3", "*\tz\n")]
        rows, every, errors = lint_select.load_table(items)
        self.assertEqual((rows, every, errors), ({"k": ["*.rs", "x", "y"]}, ["z"], []))
        errors = lint_select.load_table([("a:1", "@u\t@u\n"), ("a:2", "k\t@none\n"), ("a:3", "k\tx\n")])[2]
        self.assertEqual(len(errors), 3)

    def test_registry_split_places_rows_by_owner(self):
        self.put("MAINTAINERS.tsv", "**\tbuild-gate\na/**\ta\nb/**\tb\n")
        self.put("tools/gate/gate_tier.sh", "")
        flat = self.put("tools/lint/hooks.tsv", "# h\na/src/lib.rs\tH\t-\tconst\tn\nb/src/lib.rs\tG\t-\tconst\tn\n")
        with redirect_stdout(io.StringIO()):
            migrate_area_registries.split(self.root, "hooks.tsv", lambda fields: fields[:1])
        self.assertFalse(flat.exists())
        merged = [row for _, _, row in area_tables.rows(flat)]
        self.assertEqual(merged, [["a/src/lib.rs", "H", "-", "const", "n"], ["b/src/lib.rs", "G", "-", "const", "n"]])
        self.assertEqual(area_tables.misplaced(self.root, "tools/lint/hooks.tsv", lambda fields: fields[:1]), [])

    def test_duplication_pairs_are_keyed_and_owned_by_the_first_file(self):
        self.shard("duplication.tsv", "a", "200\ta/x.rs\tb/y.rs\n150\ta/x.rs\ta/z.rs\n")
        self.shard("duplication.tsv", "b", "120\tb/y.rs\tb/y.rs\n")
        self.assertEqual(duplication_lint.load_baseline(self.root),
                         {("a/x.rs", "b/y.rs"): 200, ("a/x.rs", "a/z.rs"): 150, ("b/y.rs", "b/y.rs"): 120})
        self.shard("duplication.tsv", "b", "120\ta/x.rs\tb/y.rs\n")
        with self.assertRaisesRegex(ValueError, "duplicate row a/x.rs\tb/y.rs"):
            duplication_lint.load_baseline(self.root)
        duplication_lint.write_baseline(self.root, {("a/x.rs", "b/y.rs"): 200, ("b/y.rs", "b/y.rs"): 120})
        self.assertEqual(duplication_lint.load_baseline(self.root), {("a/x.rs", "b/y.rs"): 200, ("b/y.rs", "b/y.rs"): 120})
        self.assertIn("a/x.rs", (self.root / area_tables.AREAS / "a" / "duplication.tsv").read_text())
        self.assertNotIn("a/x.rs", (self.root / area_tables.AREAS / "b" / "duplication.tsv").read_text())

    def test_api_change_still_ratchets_against_flat_history(self):
        self.shard("REASONS.tsv", "a", "sample\t1\tinitial\n")
        source = self.put("a/src/lib.rs", "pub const API_LEVEL: u16 = 1;\npub fn old() {}\n")
        with patch.dict(api_surface.CRATES, {"sample": "a"}):
            self.assertEqual(api_surface.regen(["sample"], self.root), [])
            path = api_surface.snapshot_path(self.root, "sample")
            self.assertEqual(path.parent.name, "a")
            flat = f"{api_surface.DIR}/sample.tsv"
            history = {flat: path.read_text()}
            source.write_text("pub const API_LEVEL: u16 = 1;\n")
            self.assertEqual(api_surface.regen(["sample"], self.root), [])
            with patch.object(api_surface, "git_show", side_effect=lambda _, p: history.get(str(p))):
                errors = api_surface.check(["sample"], "old-base", self.root)
            self.assertTrue(any("without an API_LEVEL bump" in error for error in errors))
            source.write_text("pub const API_LEVEL: u16 = 2;\n")
            self.assertEqual(api_surface.regen(["sample"], self.root), [])
            with patch.object(api_surface, "git_show", side_effect=lambda _, p: history.get(str(p))):
                errors = api_surface.check(["sample"], "old-base", self.root)
            self.assertTrue(any("has no line" in error for error in errors))

    def test_each_arch_rule_requires_cargo_inputs(self):
        makefile = ("$(APP_ELF_X86_64): $(call cargo_elf_deps,$(APP_DIR))\n"
                    "\tcd $(APP_DIR) && $(USPACE_BUILD) $(X86_64_UFLAGS)\n")
        gen_elf_deps.validate_rules(makefile)
        with self.assertRaisesRegex(ValueError, "missing Cargo ELF prerequisites"):
            gen_elf_deps.validate_rules(makefile.replace("$(call cargo_elf_deps,$(APP_DIR))", ""))

    def test_transitive_build_input_schedules_elf(self):
        if not (make := shutil.which("gmake") or shutil.which("make")):
            self.fail("GNU Make is required")
        app = self.put("app/Cargo.toml", '[package]\nname="app"\nversion="0.1.0"\n'
                       '[dependencies]\nmid={path="../mid"}\n[workspace]\n')
        self.put("app/src/main.rs", "fn main() {}\n")
        self.put("mid/Cargo.toml", '[package]\nname="mid"\nversion="0.1.0"\n'
                 '[build-dependencies]\nleaf={path="../leaf"}\n')
        self.put("mid/src/lib.rs", "")
        self.put("mid/build.rs", "fn main() {}\n")
        self.put("leaf/Cargo.toml", '[package]\nname="leaf"\nversion="0.1.0"\n')
        leaf = self.put("leaf/src/lib.rs", "")
        self.put("app/Cargo.lock", '''version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["mid"]

[[package]]
name = "mid"
version = "0.1.0"
dependencies = ["leaf"]

[[package]]
name = "leaf"
version = "0.1.0"
''')
        graph = gen_elf_deps.generate(self.root, [app.parent.name])
        deps = self.put(gen_elf_deps.OUTPUT, gen_elf_deps.render(graph))
        self.put("mk/vars.mk", "")
        self.put(gen_elf_deps.RULES, "APP_DIR := app\n"
                 "include mk/userspace-deps.mk\n"
                 "cargo_elf_deps = $(CARGO_ELF_DEPS_$(1))\n"
                 "app.elf: $(call cargo_elf_deps,$(APP_DIR))\n\t@echo rebuild\n")
        target = self.put("app.elf", "")
        files = [self.root / p for p in graph["app"] if "*" not in p]
        for path in files + [leaf, self.root / "app/src/main.rs", self.root / "mid/src/lib.rs"]:
            if path.exists():
                os.utime(path, (10, 10))
        os.utime(target, (20, 20))

        def dry_run():
            return migrate_area_tables.make(self.root, ["-f", str(gen_elf_deps.RULES), "app.elf"])

        with patch.dict(os.environ, {"MAKE": make}):
            self.assertNotIn("rebuild", dry_run())
            os.utime(leaf, (30, 30))
            self.assertIn("rebuild", dry_run())
            deps.write_text(deps.read_text().replace("leaf/src/*.rs", "").replace("leaf/src/lib.rs", ""))
            self.assertNotIn("rebuild", dry_run())
        with patch.object(gen_elf_deps, "ROOT", self.root), patch.object(sys, "argv", ["gen_elf_deps", "--check"]):
            with patch("sys.stderr", new_callable=io.StringIO) as stderr:
                self.assertEqual(gen_elf_deps.main(), 1)
            self.assertIn("is stale", stderr.getvalue())

        deps.unlink()
        self.put("Makefile", "include mk/vars.mk\ninclude mk/userspace.mk\n.PHONY: all\nall: app.elf\n")
        self.put("mk/vars.mk", "APP_DIR := app\nAPP_ELF := app.elf\n")
        self.put("extra", "fixture")
        self.put(gen_elf_deps.RULES, r"""# Native ELF rules

LX_CC ?= clang
PORTS_DIR := .
PORTS_NAMES := app

$(APP_ELF): $(APP_DIR)/src/main.rs \
    extra
	@cd $(APP_DIR) && $(USPACE_BUILD)

define port_rule
$(4)/$$(PORTS_BIN_$(1)).elf: $$(PORTS_SRC) $(6) $$(SDK_KEY_$(2))
endef
""")
        for isa in ("aarch64", "riscv64", "x86_64"):
            self.put(f"config/defconfigs/generic-sbc-{isa}-dev+qemu+linux+gui.config", "")
        with patch.dict(os.environ, {"MAKE": make}), redirect_stdout(io.StringIO()) as proof:
            migrate_area_tables.migrate_make(self.root)
        self.assertIn("ELF prerequisite sets are supersets", proof.getvalue())
        body = (self.root / gen_elf_deps.RULES).read_text()
        self.assertIn("$(APP_ELF): $(call cargo_elf_deps,$(APP_DIR)) extra", body)
        self.assertIn("leaf/src/*.rs", deps.read_text())

    def test_file_size_baseline_is_sharded_by_owner(self):
        path = self.root / file_size_lint.BASELINE
        self.shard("file_size.tsv", "a", "# SPDX\n# head\na/big.rs\t2100\n")
        self.shard("file_size.tsv", "b", "b/big.rs\t2200\n")
        self.assertEqual(file_size_lint.load_baseline(self.root), {"a/big.rs": 2100, "b/big.rs": 2200})
        file_size_lint.write_baseline(self.root, {"a/big.rs": 2050, "b/new.rs": 2001})
        self.assertEqual(file_size_lint.load_baseline(self.root), {"a/big.rs": 2050, "b/new.rs": 2001})
        self.assertEqual(sorted(p.parent.name for p in area_tables.shards(path)), ["a", "b"])
        self.assertEqual(path.read_text().splitlines()[-2:], ["a/big.rs\t2050", "b/new.rs\t2001"])
        self.assertIn("Generated from", path.read_text())
        self.assertEqual(area_tables.flat_errors(self.root, file_size_lint.BASELINE), [])
        path.write_text("a/big.rs\t2100\n")
        self.assertEqual(len(area_tables.flat_errors(self.root, file_size_lint.BASELINE)), 1)
        path.unlink()
        self.assertEqual(len(area_tables.flat_errors(self.root, file_size_lint.BASELINE)), 1)
        file_size_lint.write_baseline(self.root, {"a/big.rs": 2050, "b/new.rs": 2001})
        self.assertEqual(area_tables.flat_errors(self.root, file_size_lint.BASELINE), [])
        self.assertTrue((self.root / area_tables.AREAS / "a/file_size.tsv").read_text().startswith("# SPDX\n"))
        self.assertEqual(area_tables.misplaced(self.root, file_size_lint.BASELINE, lambda f: f[:1]), [])
        self.shard("file_size.tsv", "b", "a/other.rs\t2050\n")
        self.assertEqual(len(area_tables.misplaced(self.root, file_size_lint.BASELINE, lambda f: f[:1])), 1)
        self.shard("file_size.tsv", "b", "a/big.rs\t2050\n")
        with self.assertRaisesRegex(ValueError, "duplicate row a/big.rs"):
            file_size_lint.load_baseline(self.root)

    def test_maintainers_table_reads_one_shard_per_subsystem(self):
        flat = self.root / maintainers_lint.TABLE
        flat.unlink()
        self.put("MAINTAINERS.d/a.tsv", "# c\na/**\ta\n")
        self.put("MAINTAINERS.d/b.tsv", "b/**\tb\nb/x/**\tb\n")
        rules = maintainers_lint.read_table(flat)
        self.assertEqual(maintainers_lint.judge(["a/f", "b/x/g"], rules)[2], {"a/f": "a", "b/x/g": "b"})
        self.put("MAINTAINERS.d/b.tsv", "b/**\ta\n")
        with self.assertRaisesRegex(ValueError, "row of a in the shard of b"):
            maintainers_lint.read_table(flat)
        self.put("MAINTAINERS.d/b.tsv", "b/**\tb\nb/x/**\tb\n")
        flat.write_text("**\tbuild-gate\n")
        self.assertEqual(maintainers_lint.judge(["a/f"], maintainers_lint.read_table(flat))[2], {"a/f": "a"})
        self.assertEqual(len(maintainers_lint.flat_errors(self.root)), 1)
        flat.write_text(maintainers_lint.flat_text(self.root))
        self.assertEqual(maintainers_lint.flat_errors(self.root), [])
        self.assertIn("a/**\ta\n", flat.read_text())
        self.put("MAINTAINERS.d/b.tsv", "b/**\tb\n")
        self.assertEqual(len(maintainers_lint.flat_errors(self.root)), 1)


if __name__ == "__main__":
    unittest.main()
