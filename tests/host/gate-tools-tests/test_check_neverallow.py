# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools/lint"))
import check_neverallow  # noqa: E402


class NoKey(unittest.TestCase):
    def test_micro_topology_is_judged_without_a_key(self):
        root = Path(check_neverallow.ROOT)
        real, calls = subprocess.run, []

        def run(args, **kwargs):
            if str(args[1]).endswith("micro_topology.py"):
                calls.append(args)
                return real([*args, "--priv", "/nonexistent"], **kwargs)
            raise AssertionError(args)

        with tempfile.TemporaryDirectory() as tmp:
            config = SimpleNamespace(key=(), micro=True, features=[], isa_feature=None, path="", name="micro")
            with (
                patch.object(check_neverallow, "CONFIG_DIR", tmp),
                patch.object(check_neverallow, "configs", return_value=[config]),
                patch.object(check_neverallow, "run_checker", return_value=(0, "neverallow: ok")) as checker,
                patch.object(check_neverallow.subprocess, "run", run),
                patch.object(sys, "argv", ["check_neverallow.py"]),
            ):
                check_neverallow.main()
            files = [Path(f) for f in checker.call_args.args[2]]
            self.assertEqual([f.name for f in files], ["CAPS.TOM", "SCHED.TOM"])
            self.assertEqual(files[1].read_bytes(), (root / "micro/topology/SCHED.TOM").read_bytes())
            self.assertFalse((files[0].parent / "CAPS.SIG").exists())
            signed = real([sys.executable, str(root / "tools/build/micro_topology.py"), tmp, "--priv", "/nonexistent"], capture_output=True)
            self.assertNotEqual(signed.returncode, 0, "the micro image's own build still needs its key")
        self.assertEqual(len(calls), 1)


class GeneratorFailure(unittest.TestCase):
    def run_with_generator(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            generator = Path(tmp) / "tools/build/micro_topology.py"
            generator.parent.mkdir(parents=True)
            generator.write_text(source, encoding="ascii")
            config = SimpleNamespace(key=(), micro=True, features=[], isa_feature=None)
            with (
                patch.object(check_neverallow, "ROOT", tmp),
                patch.object(check_neverallow, "CONFIG_DIR", tmp),
                patch.object(check_neverallow, "configs", return_value=[config]),
                patch.object(check_neverallow, "run_checker") as checker,
                patch.object(sys, "argv", ["check_neverallow.py"]),
                self.assertRaises(SystemExit) as failure,
            ):
                check_neverallow.main()
            checker.assert_not_called()
            return str(failure.exception.code)

    def test_keeps_signer_diagnostic_and_traceback_cause(self):
        message = self.run_with_generator(
            "import sys\n"
            "sys.stderr.write('signer refused the topology\\n')\n"
            "raise NotADirectoryError('cannot create micro-topology')\n"
        )
        self.assertIn("micro_topology.py failed (rc 1)", message)
        self.assertIn("signer refused the topology", message)
        self.assertIn("NotADirectoryError: cannot create micro-topology", message)

    def test_reports_exit_status_with_non_utf8_output(self):
        message = self.run_with_generator(
            "import sys\n"
            "sys.stdout.buffer.write(b'\\xff')\n"
            "sys.stderr.buffer.write(b'cannot write caf\\xe9\\n')\n"
            "sys.exit(23)\n"
        )
        self.assertIn("micro_topology.py failed (rc 23)", message)
        self.assertIn("cannot write caf\ufffd", message)


class NestedModuleSymbols(unittest.TestCase):
    def test_symbols_read_only_in_nested_modules_are_scanned(self):
        src = Path(check_neverallow.TOPOLOGY_SRC)
        top = "".join(p.read_text(encoding="utf-8") for p in src.glob("*.rs"))
        nested = "".join(p.read_text(encoding="utf-8") for p in src.glob("*/**/*.rs"))
        only_nested = set(re.findall(r"azos_limits::([A-Z][A-Z0-9_]*)", nested)) - set(
            re.findall(r"azos_limits::([A-Z][A-Z0-9_]*)", top))
        self.assertTrue(only_nested)
        self.assertLessEqual(only_nested, set(check_neverallow.limits_read_by_topology()))

    def test_configurations_differing_in_a_nested_symbol_get_distinct_keys(self):
        self.assertIn("DECISD_SEAL_MARK", check_neverallow.limits_read_by_topology())
        keys = [check_neverallow.Config("c", "c.config", {"CONFIG_DECISD_SEAL_MARK": v}, micro=True).key
                for v in ("y", "n")]
        self.assertNotEqual(keys[0], keys[1])


class BinaryCache(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.builds = []
        self.dep_info = True
        self.tree(self.tmp / "tree")
        self.checkout(self.tmp / "tree")
        self.config = self.tmp / "out" / "x.config"
        self.config.parent.mkdir()
        self.config.write_bytes(b"CONFIG_A=y\n")
        env = patch.dict(os.environ, {"NEVERALLOW_BIN_CACHE": str(self.tmp / "cache")})
        env.start()
        self.addCleanup(env.stop)
        for name, value in (("toolchain", lambda: "rustc test"),
                            ("build_checker", self.fake_build)):
            patcher = patch.object(check_neverallow, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tree(self, root):
        (root / "host").mkdir(parents=True)
        (root / "crates/a/src").mkdir(parents=True)
        (root / "crates/a/Cargo.toml").write_text("[package]\n")
        (root / "crates/a/src/lib.rs").write_text("pub const A: u32 = 1;\n")

    def checkout(self, root):
        for name, value in (("ROOT", str(root)), ("HOST_CRATE", str(root / "host")),
                            ("TARGET_DIR", str(self.tmp / "target"))):
            patcher = patch.object(check_neverallow, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.root = root

    def fake_build(self, feats, env):
        self.builds.append(feats)
        target = Path(env["CARGO_TARGET_DIR"])
        target.mkdir(exist_ok=True)
        exe = target / "topo_neverallow"
        planted = "PLANTED" in (self.root / "crates/a/src/lib.rs").read_text() + self.config.read_text()
        exe.write_text("#!/bin/sh\necho 'neverallow: REFUSED rule 0'\nexit 1\n" if planted
                       else "#!/bin/sh\necho 'neverallow: ok'\n")
        exe.chmod(0o755)
        if self.dep_info:
            (target / "topo_neverallow.d").write_text(
                f"{exe}: {self.root}/crates/a/src/lib.rs {self.config} {target}/generated.rs\n")
        return str(exe), None

    def check(self, features=("dev-key",)):
        rc, out = check_neverallow.run_checker(str(self.config), list(features))
        self.assertEqual((rc, out), (0, "neverallow: ok"))
        return len(self.builds)

    def test_unchanged_inputs_build_once(self):
        self.assertEqual(self.check(), 1)
        self.assertEqual(self.check(), 1)

    def test_an_edited_source_rebuilds(self):
        self.check()
        (self.root / "crates/a/src/lib.rs").write_text("pub const A: u32 = 2;\n")
        self.assertEqual(self.check(), 2)

    def test_an_edited_package_manifest_rebuilds(self):
        self.check()
        (self.root / "crates/a/Cargo.toml").write_text("[package]\nname = \"a\"\n")
        self.assertEqual(self.check(), 2)

    def test_a_changed_configuration_rebuilds(self):
        self.check()
        self.config.write_bytes(b"CONFIG_A=n\n")
        self.assertEqual(self.check(), 2)

    def test_other_features_rebuild(self):
        self.check()
        self.assertEqual(self.check(("dev-key", "emit-target-riscv64")), 2)

    def test_a_changed_toolchain_rebuilds(self):
        self.check()
        with patch.object(check_neverallow, "toolchain", lambda: "rustc other"):
            self.assertEqual(self.check(), 2)

    def test_a_changed_build_variable_rebuilds(self):
        self.check()
        with patch.dict(os.environ, {"TOPOLOGY_PUBKEY_PATH": "/some/key"}):
            self.assertEqual(self.check(), 2)

    def test_a_failed_build_is_not_kept(self):
        with patch.object(check_neverallow, "build_checker", return_value=(None, (101, "validation FAIL"))) as b:
            for _ in range(2):
                self.assertEqual(check_neverallow.run_checker(str(self.config), ["dev-key"]), (101, "validation FAIL"))
            self.assertEqual(b.call_count, 2)
        self.assertEqual(self.check(), 1)

    def test_a_build_with_no_dep_info_is_not_kept(self):
        self.dep_info = False
        self.assertEqual(self.check(), 1)
        self.assertEqual(self.check(), 2)

    def test_without_the_variable_nothing_is_cached(self):
        with patch.dict(os.environ):
            del os.environ["NEVERALLOW_BIN_CACHE"]
            self.check()
            self.assertEqual(self.check(), 2)
        self.assertFalse((self.tmp / "cache").exists())

    def test_a_cache_that_cannot_be_written_still_runs_the_checker(self):
        (self.tmp / "file").write_text("x")
        with patch.dict(os.environ, {"NEVERALLOW_BIN_CACHE": str(self.tmp / "file" / "cache")}):
            self.assertEqual(self.check(), 1)
            self.assertEqual(self.check(), 2)

    def test_a_read_only_cache_still_hits(self):
        self.check()
        with patch.object(os, "utime", side_effect=PermissionError):
            self.assertEqual(self.check(), 1)

    def test_off_builds_every_time(self):
        with patch.dict(os.environ, {"NEVERALLOW_BIN_CACHE": "off"}):
            self.check()
            self.assertEqual(self.check(), 2)

    def test_another_checkout_of_the_same_sources_hits(self):
        self.check()
        other = self.tmp / "other"
        shutil.copytree(self.tmp / "tree", other)
        self.checkout(other)
        self.assertEqual(self.check(), 1)
        (other / "crates/a/src/lib.rs").write_text("pub const A: u32 = 3;\n")
        self.assertEqual(self.check(), 2)

    def refused(self):
        rc, out = check_neverallow.run_checker(str(self.config), ["dev-key"])
        return rc, out

    def test_a_preset_change_that_plants_a_violation_misses_and_fails(self):
        self.assertEqual(self.refused(), (0, "neverallow: ok"))
        self.assertEqual(self.refused(), (0, "neverallow: ok"))
        self.assertEqual(len(self.builds), 1)
        self.config.write_bytes(b"CONFIG_A=y\nCONFIG_PLANTED=y\n")
        self.assertEqual(self.refused(), (1, "neverallow: REFUSED rule 0"))
        self.assertEqual(len(self.builds), 2)
        self.assertEqual(self.refused(), (1, "neverallow: REFUSED rule 0"))
        self.assertEqual(len(self.builds), 2)

    def test_a_source_change_that_plants_a_violation_misses_and_fails(self):
        self.assertEqual(self.refused(), (0, "neverallow: ok"))
        (self.root / "crates/a/src/lib.rs").write_text("pub const A: u32 = 1; // PLANTED\n")
        self.assertEqual(self.refused(), (1, "neverallow: REFUSED rule 0"))
        self.assertEqual(len(self.builds), 2)

    def test_removing_the_violation_misses_again_and_passes(self):
        self.config.write_bytes(b"CONFIG_PLANTED=y\n")
        self.assertEqual(self.refused()[0], 1)
        self.config.write_bytes(b"CONFIG_A=y\n")
        self.assertEqual(self.refused(), (0, "neverallow: ok"))
        self.assertEqual(len(self.builds), 2)

    def test_the_cache_keeps_the_newest_entries(self):
        with patch.object(check_neverallow, "BIN_CACHE_KEEP", 2):
            for n in range(4):
                self.config.write_bytes(f"CONFIG_A={n}\n".encode())
                self.check()
        self.assertEqual(len(list((self.tmp / "cache").iterdir())), 2)


if __name__ == "__main__":
    unittest.main()
