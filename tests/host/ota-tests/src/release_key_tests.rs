// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which keys a release image may embed (`release_key::release_key_refusal`).
//! Canary `update-canary-release-key`: the policy refuses nothing.

use crate::release_key::release_key_refusal;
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
