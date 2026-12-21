// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every image the gate starts from the shell (`tools/lint/test_images.tsv`) resolves
//! to its own syscall row through the lookup the kernel uses.

use crate::seccomp::profile_named;

const TABLE: &str = include_str!("../../../../tools/lint/test_images.tsv");

/// **Canary.** Drop `THIRDPARTY_NATIVE_PROFILES` from `thirdparty_profiles`:
/// `HELLOC.ELF` resolves to nothing, red.
#[test]
fn every_test_image_has_row() {
    let images: Vec<&str> = TABLE
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').next().unwrap_or(""))
        .collect();
    assert!(!images.is_empty(), "test_images.tsv lists no image");
    for image in images {
        let p = profile_named(image.as_bytes()).unwrap_or_else(|| panic!("{image}: no seccomp row resolves"));
        assert_eq!(p.image, image);
        assert!(!p.syscalls.is_empty(), "{image}: its row allows no call");
    }
}
