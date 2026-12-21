// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scheduled(root: &Path, scratch: &Path, newer: Option<&Path>) -> BTreeSet<String> {
    let mut make = Command::new("make");
    make.current_dir(root)
        .env_remove("MAKEFLAGS")
        .arg("-s")
        .args([
            "-f",
            "tests/host/stdrt-tests/tests/crng_rebuild.mk",
            "probe",
        ])
        .arg(format!("AZOS_OUT={}", scratch.display()))
        .args([
            "tp_tag=",
            "BUSYBOX_COMMIT=",
            "BUSYBOX_URL=",
            "TOPOLOGY_PRIVKEY_PATH=",
            "TOPOLOGY_PUBKEY_PATH=",
        ]);
    for config in [
        "KCONFIG_CONFIG",
        "RV_USER_KCONFIG",
        "AARCH64_USER_KCONFIG",
        "X86_64_KCONFIG",
    ] {
        make.arg(format!("{config}={}/config", scratch.display()));
    }
    if let Some(path) = newer {
        make.arg("-W").arg(path);
    }
    let output = make.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|s| s.strip_prefix("rebuilt ").map(str::to_owned))
        .collect()
}

#[test]
fn crng_inputs_rebuild_consumers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let tmp = Command::new("mktemp")
        .arg("-d")
        .arg(std::env::temp_dir().join("crng-rebuild.XXXXXX"))
        .output()
        .unwrap();
    assert!(tmp.status.success());
    let scratch = Scratch(PathBuf::from(String::from_utf8(tmp.stdout).unwrap().trim()));
    fs::write(scratch.0.join("config"), "").unwrap();

    let mut consumers = scheduled(&root, &scratch.0, None);
    for isa in ["build/", "build/aarch64/", "build/x86_64/"] { // out-dir-lint: ok
        for name in ["mlsrv.elf", "companion_client.elf"] {
            assert!(consumers.contains(&format!("{isa}{name}")));
        }
        // These programs issue raw syscalls and have no AzOS runtime.
        for name in ["hello.elf", "syscall_test.elf", "lxhello.elf"] {
            assert!(consumers.remove(&format!("{isa}{name}")));
        }
    }
    assert!(consumers.contains("build/board/mlsrv.elf")); // out-dir-lint: ok
    assert!(
        scheduled(&root, &scratch.0, None).is_empty(),
        "idle build scheduled work"
    );

    for input in ["src/user.rs", "Cargo.toml"] {
        let path = Path::new("crates/core/crypto/crng").join(input);
        assert_eq!(
            scheduled(&root, &scratch.0, Some(&path)),
            consumers,
            "{input}"
        );
    }
}
