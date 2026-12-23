// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which keys a release image may embed (`release_key::release_key_refusal`).
//! Canary `update-canary-release-key`: the policy refuses nothing.

use crate::release_key::{release_key_refusal, release_key_refusal_as};
use std::fs;
use std::path::PathBuf;

/// A keys directory holding a test key, a development key and the fleet's.
fn keys_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("azos-release-key-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("test_pub.bin"), [1u8; 32]).unwrap();
    fs::write(d.join("dev_pub.bin"), [2u8; 32]).unwrap();
    fs::write(d.join("prod_pub.bin"), [3u8; 32]).unwrap();
    d
}

#[test]
fn a_release_build_refuses_the_test_and_the_development_key() {
    let d = keys_dir("refuse");
    for (key, name) in [([1u8; 32], "test_pub.bin"), ([2u8; 32], "dev_pub.bin")] {
        let why = release_key_refusal(&key, &d, true).unwrap_or_default();
        assert!(why.contains(name), "{name}: {why:?}");
    }
    assert_eq!(release_key_refusal(&[3u8; 32], &d, true), None, "the fleet's own key");
    assert_eq!(release_key_refusal(&[9u8; 32], &d, true), None, "a key named by no file");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_release_build_refuses_a_missing_or_zero_key() {
    let d = keys_dir("zero");
    assert!(release_key_refusal(&[], &d, true).is_some(), "no file read");
    assert!(release_key_refusal(&[0u8; 32], &d, true).is_some(), "the zero key");
    assert_eq!(release_key_refusal(&[], &d, false), None, "a build that does not ask for one");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_renamed_copy_of_the_test_key_is_still_the_test_key() {
    let d = keys_dir("copy");
    fs::remove_file(d.join("dev_pub.bin")).unwrap();
    fs::write(d.join("other_pub.bin"), [7u8; 32]).unwrap();
    assert!(release_key_refusal(&[7u8; 32], &d, true).unwrap().contains("other_pub.bin"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn release_rotation_needs_root() {
    let d = keys_dir("rootreq");
    for key in [&[][..], &[0u8; 32]] {
        let why = release_key_refusal_as(key, &d, true, "root_pub.bin").unwrap_or_default();
        assert!(why.contains("ROOT_PUBKEY_PATH") && why.contains("root_pub.bin"), "{why:?}");
    }
    fs::write(d.join("test_root_pub.bin"), [4u8; 32]).unwrap();
    assert!(release_key_refusal_as(&[4u8; 32], &d, true, "root_pub.bin").unwrap().contains("test_root_pub.bin"));
    assert_eq!(release_key_refusal_as(&[5u8; 32], &d, true, "root_pub.bin"), None, "a fleet root");
    assert_eq!(release_key_refusal_as(&[], &d, false, "root_pub.bin"), None, "rotation off asks for no root");
    let _ = fs::remove_dir_all(&d);
}

fn build_script(d: &std::path::Path) -> PathBuf {
    use std::process::Command;
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../crates/core");
    let config_lib = d.join("libazos_config.rlib");
    assert!(Command::new("rustc").args(["--edition=2021", "--crate-name=azos_config", "--crate-type=rlib"])
        .arg(src.join("azos-config/src/lib.rs")).arg("-o").arg(&config_lib).status().unwrap().success());
    let script = d.join("ota-build");
    assert!(Command::new("rustc").args(["--edition=2021", "--extern"])
        .arg(format!("azos_config={}", config_lib.display())).arg(src.join("ota/build.rs"))
        .arg("-o").arg(&script).status().unwrap().success());
    script
}

#[test]
fn root_asked_only_with_rotation() {
    use std::process::Command;
    let d = keys_dir("rootbuild");
    let manifest = d.join("crates/core/ota");
    fs::create_dir_all(&manifest).unwrap();
    fs::create_dir_all(d.join("tools/keys")).unwrap();
    for (file, byte) in [("update", 7), ("module", 8), ("root", 9)] {
        fs::write(d.join(file), [byte; 32]).unwrap();
    }
    let script = build_script(&d);
    let config = d.join("config");
    for (release, rotation, root, allowed) in [
        (true, true, "root", true),
        (true, true, "absent", false),
        (true, false, "absent", true),
        (false, true, "absent", true),
    ] {
        fs::write(&config, if release { "CONFIG_BUILD_TYPE_RELEASE=y" } else { "CONFIG_BUILD_TYPE_DEV=y" }).unwrap();
        let mut run = Command::new(&script);
        run.env("CARGO_MANIFEST_DIR", &manifest).env("OUT_DIR", &d).env("CARGO_CFG_TARGET_OS", "none")
            .env("KCONFIG_CONFIG", &config).env("MODULE_PUBKEY_PATH", d.join("module"))
            .env("PROD_PUBKEY_PATH", d.join("update")).env("TOPOLOGY_PUBKEY_PATH", d.join("topology"))
            .env("ROOT_PUBKEY_PATH", d.join(root));
        if rotation {
            run.env("CARGO_FEATURE_KEY_ROTATION", "1");
        }
        let out = run.output().unwrap();
        assert_eq!(out.status.success(), allowed, "release={release} rotation={rotation} root={root}: {}",
            String::from_utf8_lossy(&out.stderr));
    }
    fs::remove_dir_all(d).unwrap();
}

#[test]
fn rotation_checks_signers_and_keys() {
    use std::process::Command;
    let d = keys_dir("rotation");
    let manifest = d.join("crates/core/ota");
    let keys = d.join("tools/keys");
    fs::create_dir_all(&manifest).unwrap();
    fs::create_dir_all(&keys).unwrap();
    for (file, byte) in [("update", 7), ("module", 8), ("root", 9), ("tools/keys/test_root_pub.bin", 10)] {
        fs::write(d.join(file), [byte; 32]).unwrap();
    }
    let script = build_script(&d);

    for release in [false, true] {
        let config = d.join("config");
        fs::write(&config, if release { "CONFIG_BUILD_TYPE_RELEASE=y" } else { "CONFIG_BUILD_TYPE_DEV=y" }).unwrap();
        for (root, allowed) in [("root", true), ("module", false), ("update", false), ("tools/keys/test_root_pub.bin", !release)] {
            let run = Command::new(&script).env("CARGO_MANIFEST_DIR", &manifest).env("OUT_DIR", &d)
                .env("CARGO_CFG_TARGET_OS", "none").env("KCONFIG_CONFIG", &config)
                .env("MODULE_PUBKEY_PATH", d.join("module")).env("PROD_PUBKEY_PATH", d.join("update"))
                .env("TOPOLOGY_PUBKEY_PATH", d.join("topology")).env("ROOT_PUBKEY_PATH", d.join(root))
                .output().unwrap();
            assert_eq!(run.status.success(), allowed, "{root}, release={release}: {}", String::from_utf8_lossy(&run.stderr));
        }
    }
    fs::remove_dir_all(d).unwrap();
}
