#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez

import contextlib
import io
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "."))
import fetch

class BootstrapTests(unittest.TestCase):
    def invoke(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            result = fetch.main(["bootstrap", *args])
        return result, output.getvalue()

    def test_dry_run_only_lists_pins(self):
        with patch.object(fetch, "run") as run, patch.object(fetch, "sh") as sh, \
                patch.object(fetch, "status") as status, patch.object(fetch.tpv, "check_manifest") as validate:
            result, output = self.invoke("--dry-run")
        self.assertEqual(result, 0)
        for probe in (run, sh, status, validate):
            probe.assert_not_called()
        commands = [shlex.split(line[4:]) for line in output.splitlines() if line.startswith("  $ ")]
        pins = fetch.manifest(fetch.ROOT)["trees"]
        self.assertEqual(commands[:len(pins)], [
            ["bash", "tools/build/third_party_fetch.sh", t["name"]] for t in pins
        ])
        for tree in pins:
            self.assertIn(f"{tree['upstream']} {tree['commit']}", output)
        self.assertIn("and its pinned dlmalloc-rs", output)
        channel, components = fetch.toolchain_spec(fetch.ROOT)
        args = [arg for component in components for arg in ("-c", component)]
        self.assertEqual(commands[len(pins):], [
            ["rustup", "toolchain", "install", channel, "--profile", "minimal", *args],
            ["cargo", f"+{channel}", "--config", "net.offline=false", "install",
             "cbindgen", "--locked", "--version", "=0.29.2", "--root",
             os.path.expanduser("~/azos-tools/cbindgen")],
            ["bash", "tools/build/lx_kbuild/run.sh", "bootstrap-image"],
        ])
        for item in ("python-build", "qemu", "cargo-deny", "x86-ucode"):
            self.assertIn(f"{item}: outside the pinned fetch set", output)

    def test_invalid_args_and_inputs_stop(self):
        with patch.object(fetch, "run") as run, patch.object(fetch.tpv, "check_manifest", return_value=["pin mismatch"]):
            self.assertEqual(self.invoke("--unknown")[0], 2)
            self.assertEqual(self.invoke()[0], 1)
            with patch.object(fetch, "toolchain_spec", return_value=("nightly", [])):
                self.assertEqual(self.invoke("--dry-run")[0], 1)
            with patch.object(fetch.os.path, "realpath", return_value="/home/Mobile Documents/azos"), \
                    patch.object(fetch.tpv, "check_manifest") as validate:
                self.assertEqual(self.invoke()[0], 1)
                validate.assert_not_called()
        run.assert_not_called()

    def test_stops_on_fetch_failure(self):
        with patch.object(fetch.tpv, "check_manifest", return_value=[]), \
                patch.object(fetch, "bootstrap_tree_ready", return_value=False), \
                patch.object(fetch, "run", return_value=7) as run:
            self.assertEqual(self.invoke()[0], 1)
        run.assert_called_once()

    def test_reuses_complete_checkouts(self):
        with patch.object(fetch.tpv, "check_manifest", return_value=[]), \
                patch.object(fetch, "tree_state", return_value="ok"), \
                patch.object(fetch, "status", return_value="ok"), \
                patch.object(fetch, "run", return_value=0) as run, patch.object(fetch, "sh") as sh:
            image = ["bash", "tools/build/lx_kbuild/run.sh", "bootstrap-image"]
            for prefix in ("-", "+", "U", ""):
                with self.subTest(prefix=prefix):
                    run.reset_mock()
                    sh.return_value = (0, f"{prefix}{'a' * 40} dlmalloc-rs")
                    self.assertEqual(self.invoke()[0], 0)
                    commands = [call.args[0] for call in run.call_args_list]
                    relibc = [["bash", "tools/build/third_party_fetch.sh", "relibc"]] if prefix else []
                    self.assertEqual(commands, relibc + [image])

    def test_cached_cargo_requires_exact_version(self):
        item = next(it for it in fetch.INVENTORY if it["id"] == "cbindgen")
        with patch.object(fetch, "which", return_value="/mock/cbindgen"), \
                patch.object(fetch.shutil, "which", return_value="/pinned/cbindgen"), patch.object(fetch, "sh") as sh:
            sh.return_value = (0, f"cbindgen 1{item['version']}")
            self.assertNotEqual(fetch.status(fetch.ROOT, item), "ok")
            sh.return_value = (0, f"cbindgen {item['version']}")
            self.assertEqual(fetch.status(fetch.ROOT, item), "ok")
            sh.assert_called_with("/pinned/cbindgen", "--version")

    def test_container_uses_pinned_base(self):
        source = Path(fetch.ROOT) / "tools/build/lx_kbuild"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name in ("run.sh", "Containerfile", "IMAGE"):
                shutil.copy(source / name, d)
            record = (d / "IMAGE").read_text()
            base = next(line[5:] for line in record.splitlines() if line.startswith("base="))
            fake = d / "fake-podman"
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n'
                            'if [ "$1 $2" = "image exists" ]; then test "$3" = "$CACHED"; fi\n')
            fake.chmod(0o755)
            calls = d / "calls"
            env = dict(os.environ, PODMAN=str(fake), AZOS_OUT=tmp, CALLS=str(calls), CACHED="")

            def image():
                return subprocess.run(["bash", str(d / "run.sh"), "bootstrap-image"],
                                      env=env, capture_output=True, text=True)

            result = image()
            self.assertEqual(result.returncode, 0, result.stderr)
            info, exists_tag, exists_base, pull, build = calls.read_text().splitlines()
            self.assertEqual((info, exists_base, pull), ("info", f"image exists {base}", f"pull {base}"))
            tag = exists_tag.split()[-1]
            self.assertTrue(build.startswith(f"build --pull=never -t {tag} "))
            self.assertEqual((d / "IMAGE").read_text(), record)

            calls.unlink()
            env["CACHED"] = tag
            self.assertEqual(image().returncode, 0)
            self.assertEqual(calls.read_text().splitlines(), ["info", exists_tag])

            calls.unlink()
            env["CACHED"] = base
            self.assertEqual(image().returncode, 0)
            self.assertEqual(calls.read_text().splitlines(), ["info", exists_tag, exists_base, build])

            calls.unlink()
            candidates = [(base, "floating:latest"), (base, base[:-1] + ("0" if base[-1] != "0" else "1"))]
            for old, new in candidates:
                with self.subTest(base=new):
                    (d / "IMAGE").write_text(record.replace(old, new))
                    result = image()
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertFalse(calls.exists())
            (d / "IMAGE").write_text(record.replace(base, "floating:latest"))
            recipe = d / "Containerfile"
            recipe.write_text(recipe.read_text().replace(base, "floating:latest"))
            self.assertEqual(image().returncode, 1)
            self.assertFalse(calls.exists())

    def test_dry_run_writes_no_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name in ("tools/build/fetch.py", "tools/lint/third_party_versions.py", "tools/lib/azos_tools.py",
                         "third_party/MANIFEST.json", "rust-toolchain.toml", "tools/build/lx_kbuild/IMAGE"):
                dest = d / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(Path(fetch.ROOT) / name, dest)
            env = dict(os.environ)
            env.pop("PYTHONDONTWRITEBYTECODE", None)
            result = subprocess.run([sys.executable, str(d / "tools/build/fetch.py"), "bootstrap", "--dry-run"],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(d.rglob("__pycache__")), [])


def run_tests():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BootstrapTests)
    return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()


if __name__ == "__main__":
    sys.exit(0 if run_tests() else 1)
