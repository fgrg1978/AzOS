// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod fuzz_entry;

#[cfg(kani)]
pub mod kani_stub;

mod estop {
    pub const RELEASE_DEVICE_ID_BYTES: usize = 16;
}

#[path = "../../../../crates/core/actuation/src/estop_ingress.rs"]
pub mod estop_ingress;
