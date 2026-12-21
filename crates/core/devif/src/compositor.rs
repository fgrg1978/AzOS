// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The compositor's endpoint and safety display badge.

pub const ENDPOINT: &str = "endpoint.compositor";

/// The compositor keeps safety displays above ordinary windows.
/// This badge is distinct from window rights (bit 31) and the input server's badge on its own endpoint.
pub const SAFETY_BADGE: u32 = 1 << 29;

/// The seeder stamps the badge on calling grants with `EXEC` and without `READ`.
/// A plain calling grant has no badge, and `READ` is for serving the endpoint.
pub const fn grant_badge(perms: u8) -> Option<u32> {
    use azos_abi::cap::CapPerms;
    if cfg!(feature = "safety-badge-any-canary") || (perms & CapPerms::EXEC.bits() != 0 && perms & CapPerms::READ.bits() == 0) {
        Some(SAFETY_BADGE)
    } else {
        None
    }
}
