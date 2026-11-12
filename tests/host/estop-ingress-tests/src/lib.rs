// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host crate of the e-stop ingress's fuzz target and Kani proofs: the real
//! `estop_ingress.rs`, pulled in by path, with nothing else of the actuation
//! crate. Fuzz target: `tests/fuzz/estop-ingress-fuzz`.

pub mod fuzz_entry;

#[cfg(kani)]
pub mod kani_stub;

/// The one item of `crate::estop` the module names.
#[allow(dead_code)]
mod estop {
    pub const RELEASE_DEVICE_ID_BYTES: usize = 16;
}

#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/estop_ingress.rs"]
pub mod estop_ingress;
