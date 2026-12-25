// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The program check a fast repeat leaves out (feature `image-digest-skip-canary`, tools/gate CI_FAST).
//! One kept kernel boots a changed test program: bytes no table knows take the row of the shipped name they were opened
//! under on the boot volume, and the console says so. Only the lookup of a program changes: a package's program, the
//! signatures of the topology and of updates, and the second hash of a streamed image are checked as ever.
//! kernel/src/boot/early.rs refuses the feature outside a QEMU build with the test keys, kernel/build.rs outside
//! BUILD_TYPE_DEV, and tools/gate/console_judge.py turns any run but a fast one red on its `[FAST]` line.

/// The digest an exec site looks up the program at `path` by: what its bytes hash to.
#[cfg(not(feature = "image-digest-skip-canary"))]
#[inline(always)]
pub fn bound_digest(_path: &[u8], digest: [u8; 32]) -> [u8; 32] {
    digest
}

#[cfg(feature = "image-digest-skip-canary")]
pub fn bound_digest(path: &[u8], digest: [u8; 32]) -> [u8; 32] {
    use azos_caps::seccomp::{digest_named, image_for_digest};
    if image_for_digest(&digest).is_some() {
        return digest;
    }
    let Some(shipped) = path.strip_prefix(b"/fat/").and_then(digest_named) else { return digest };
    azos_records::kwarn!(
        "[FAST] {}: not the bytes this kernel was built for, started under the row of its name",
        core::str::from_utf8(path).unwrap_or("?"),
    );
    shipped
}
