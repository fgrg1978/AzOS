// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The simulated slave is offset from UTC; its master sends TAI (UTC plus the leap offset).
//! The forward and reverse delays can differ.

#[path = "../../../../userspace/services/ptpd/src/wire.rs"]
pub mod wire;
#[path = "../../../../userspace/services/ptpd/src/bmc.rs"]
pub mod bmc;
#[path = "../../../../userspace/services/ptpd/src/port.rs"]
pub mod port;
#[path = "../../../../userspace/services/ptpd/src/link.rs"]
pub mod link;
#[path = "../../../../userspace/services/ptpd/src/masters.rs"]
pub mod masters;
// `row` is the test of the topology row below.
#[path = "../../../../userspace/services/ptpd/src/row.rs"]
pub mod clock_view;

#[path = "../../../../userspace/services/ptpd/src/l2.rs"]
pub mod l2;

#[cfg(any(fuzzing, test))]
pub mod fuzz_entry;

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod row;

#[cfg(test)]
mod l2_tests;

#[cfg(test)]
mod master_tests;

#[cfg(test)]
mod view_tests;
