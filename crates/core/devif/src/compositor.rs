// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The compositor's endpoint: the badge of a safety display's call right.
//!
//! The `Compositor` object itself is `userspace/lib/compositor`; what the
//! kernel needs to know is here, because the seeder (`azos_ipc::cap_seed`)
//! stamps the badge and the crates under `crates/` cannot depend on userspace.

/// The endpoint a topology row declares for the compositor.
pub const ENDPOINT: &str = "endpoint.compositor";

/// The badge the kernel stamps on a calling grant of [`ENDPOINT`] that carries
/// `EXEC` beside the call right and no `READ` (`READ` serves the endpoint): the
/// call right of a safety display. The compositor puts the windows attached
/// through it above every other window, so a client with the plain call right
/// cannot cover them. A window's own right has bit 31 and the input server's
/// trusted badge is on another endpoint, so no plain caller can look like it.
pub const SAFETY_BADGE: u32 = 1 << 29;

/// The badge the kernel stamps on a calling grant of [`ENDPOINT`] with rights
/// `perms` (`CapPerms` bits), `None` for a plain grant.
pub const fn grant_badge(perms: u8) -> Option<u32> {
    use azos_abi::cap::CapPerms;
    if cfg!(feature = "safety-badge-any-canary") || (perms & CapPerms::EXEC.bits() != 0 && perms & CapPerms::READ.bits() == 0) {
        Some(SAFETY_BADGE)
    } else {
        None
    }
}
