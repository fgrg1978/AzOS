// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One instance of the bus and the partition table, so the handler and the minter see the same statics.

pub use syscall_test_drivers::platform;
pub use syscall_test_drivers::hwbus;
pub use syscall_test_drivers::partition;

/// No disk is known here: no row's grant of one resolves.
pub mod install {
    pub const ON: bool = false;
}

pub mod registry {
    pub fn grantable(_guid: &[u8; 16]) -> bool {
        false
    }
}
