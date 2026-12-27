// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `make` builds the SDK again when what it takes from its configuration changes (mk/userspace.mk), whichever file is newer.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn age(path: &Path, seconds: u64) {
    let then = SystemTime::now() - Duration::from_secs(seconds);
    File::options().append(true).open(path).unwrap().set_modified(then).unwrap();
}

/// Whether make plans the x86_64 SDK for `config`, put in the place of one configuration file with its own mtime (another
/// file is an SDK of its own). The stub in the place of `sdk_cargo.py --inputs` prints the lines that start with `+`.
fn rebuilt(dir: &Path, config: &str) -> bool {
    let sdk = dir.join("sdk/x86_64-cfg");
    let cfg = dir.join("cfg");
    fs::copy(dir.join(config), &cfg).unwrap();
    File::options().append(true).open(&cfg).unwrap().set_modified(fs::metadata(dir.join(config)).unwrap().modified().unwrap()).unwrap();
    let out = Command::new("make")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
        .env_remove("MAKEFLAGS")
        .args(["-s", "-f", "tests/host/stdrt-tests/tests/sdk_config.mk", "probe", "SDK_SRC="])
        .arg(format!("AZOS_OUT={}", dir.display()))
        .arg(format!("PYTHON=sh {}/inputs.sh", dir.display()))
        .arg(format!("KCONFIG_CONFIG={}/primary.config", dir.display()))
        .arg(format!("X86_64_KCONFIG={}", cfg.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    // Some makes compare whole seconds: what this run left is older than anything the coming one writes.
    age(&dir.join("build/sysimage.mode"), 30); // out-dir-lint: ok
    age(&sdk.join("config.inputs"), 20);
    age(&sdk.join("key"), 10);
    String::from_utf8(out.stdout).unwrap().lines().any(|l| l == "rebuilt")
}

/// Mutant `sdk-config-by-time`.
#[test]
fn sdk_follows_its_configuration() {
    let scratch = Scratch(std::env::temp_dir().join(format!("azos-sdk-config-{}", std::process::id())));
    let dir = scratch.0.as_path();
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("inputs.sh"), "[ \"$4\" = --kconfig ] && grep '^+' \"$5\"\n").unwrap();
    fs::write(dir.join("primary.config"), "CONFIG_ARCH_RISCV64=y\n").unwrap();
    for (name, text) in [("one", "+quarantine=64\n"), ("other", "+quarantine=128\n"), ("log", "+quarantine=64\nlog=2\n")] {
        fs::write(dir.join(name), text).unwrap();
    }
    age(&dir.join("one"), 1000);
    age(&dir.join("other"), 1000);
    assert!(rebuilt(dir, "one"), "the first build");
    assert!(!rebuilt(dir, "one"), "nothing changed");
    assert!(rebuilt(dir, "other"), "an older file of another value");
    assert!(rebuilt(dir, "one"), "and back");
    assert!(!rebuilt(dir, "log"), "a newer file of the same values");
}
