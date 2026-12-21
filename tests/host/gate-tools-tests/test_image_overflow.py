# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
# SPDX-FileCopyrightText: 2026 Fernando Rodriguez
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]


class ImageOverflowTests(unittest.TestCase):
    def check_release(self, command, image, out):
        env = {**os.environ, "AZOS_OUT": str(out)}
        env.pop("CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS", None)
        subprocess.run(command, cwd=ROOT, env=env, check=True)

        # Canary: override Cargo's release profile for the actual image build.
        env["CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS"] = "false"
        result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"error: {image} requires overflow checks", result.stdout + result.stderr)

    def test_micro_requires_overflow_checks(self):
        with tempfile.TemporaryDirectory() as out:
            # Type checking only needs the three include_bytes! inputs.
            topology = Path(out) / "topology"
            topology.mkdir()
            for name in ("CAPS.TOM", "CAPS.SIG", "SCHED.TOM"):
                (topology / name).touch()
            command = ["make", "micro-check", f"MICRO_TOPO_DIR={topology}",
                       "-o", str(topology / "CAPS.SIG")]
            self.check_release(command, "azos_micro", out)

    def test_monitor_requires_overflow_checks(self):
        with tempfile.TemporaryDirectory() as out:
            command = ["bash", "tools/build/hyp_mon.sh", "aarch64", f"{out}/hyp-mon.bin"]
            self.check_release(command, "hyp-mon", out)

    def test_only_the_final_crate_unchecked_is_refused(self):
        # Canary: cargo rustc passes the override only to hello, leaving its dependencies checked.
        with tempfile.TemporaryDirectory() as target:
            cmd = ["cargo", "rustc", "--release", "--target-dir", target, "--target",
                   str(ROOT / "sdk/targets/aarch64-unknown-azos.json")]
            env = dict(os.environ, CARGO_NET_OFFLINE="true")
            env.pop("RUSTUP_TOOLCHAIN", None)
            for args in ([], ["--", "-Coverflow-checks=no"]):
                result = subprocess.run(cmd + args, cwd=ROOT / "userspace/tests/hello",
                                        env=env, capture_output=True, text=True)
                if args:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("evaluation panicked: ring-3 images require overflow checks", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_sdk_enables_checks_from_outside_userspace(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work) / "aarch64.config"
            config.write_text("CONFIG_ARCH_AARCH64=y\n")
            cmd = [sys.executable, "tools/build/sdk_cargo.py", "--isa", "aarch64",
                   "--kconfig", str(config), "--build-std", "core", "--target-dir", work,
                   "--", "build", "--release", "--manifest-path", "userspace/tests/hello/Cargo.toml"]
            env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="false",
                       CARGO_ENCODED_RUSTFLAGS="-Coverflow-checks=no")
            env.pop("RUSTUP_TOOLCHAIN", None)
            result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
