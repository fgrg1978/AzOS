// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub const OWN: &[u8] = b"/fat";

/// 8.3, because the FAT32 driver matches short names only.
pub const POLICY_PATH: &[u8] = b"/fat/POLICY.GGF\0";

/// DSIG sidecar, same key as `CAPS.SIG`. `POLICY.GGF.SIG` has two dots, so FAT32 never opens it.
pub const POLICY_SIG_PATH: &[u8] = b"/fat/POLICY.SIG\0";
