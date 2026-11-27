// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One instance of the bus and the partition table, so the handler and the minter see the same statics.

pub use syscall_test_drivers::platform;
pub use syscall_test_drivers::hwbus;
pub use syscall_test_drivers::partition;
