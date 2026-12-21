// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What boot makes of a slot's signature check. Dependency-free so the host suite `#[path]`-includes it.

/// An unsigned image is refused. Fixed when the kernel is built (`secure-boot-enforced`): no runtime
/// store can turn the check off, and install and boot read the same value.
pub const REQUIRE_SIG: bool = cfg!(feature = "secure-boot-enforced");

/// What `secure_boot_verify_slot` decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootTrust {
    /// Signature matches the embedded key.
    Verified,
    /// No signature file. A dev build still boots, and warns.
    Unverified,
    /// A signature was present and did not check out.
    Failed,
}

impl BootTrust {
    // REQ-006
    #[must_use]
    pub fn is_bootable(self) -> bool {
        match self {
            BootTrust::Verified => true,
            BootTrust::Unverified => !REQUIRE_SIG || cfg!(feature = "update-canary-require-sig-off"),
            BootTrust::Failed => false,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            BootTrust::Verified   => "verified",
            BootTrust::Unverified => "unverified",
            BootTrust::Failed     => "failed",
        }
    }
}
