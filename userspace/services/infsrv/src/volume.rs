// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const OWN: &[u8] = b"/fat";

/// An 8.3 name: the FAT32 driver matches short names only.
pub const POLICY_PATH: &[u8] = b"/fat/POLICY.GGF\0";

/// A `DSIG` sidecar signed with the same key as `CAPS.SIG`, named in 8.3 with the base name:
/// `POLICY.GGF.SIG` has two dots and the FAT32 driver could never open it.
pub const POLICY_SIG_PATH: &[u8] = b"/fat/POLICY.SIG\0";
