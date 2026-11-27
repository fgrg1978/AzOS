// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub mod scan;

pub fn repo() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize().expect("repo root")
}

#[cfg(test)]
mod mapping;

#[cfg(test)]
mod keys;

#[cfg(test)]
mod entries;

// Crate root so `crate::sysregs` and `super::{rdmsr, wrmsr}` in the included files resolve.

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../../arch/aarch64/src/sysregs.rs"]
pub mod sysregs;

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../../arch/aarch64/src/cpu/cfi.rs"]
pub mod a64_cfi;

#[cfg(test)]
pub fn rdmsr(_msr: u32) -> u64 {
    unreachable!("host test: no MSRs")
}
#[cfg(test)]
pub fn wrmsr(_msr: u32, _v: u64) {
    unreachable!("host test: no MSRs")
}
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../../arch/x86_64/src/cpu/cfi.rs"]
pub mod x86_cfi;

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../../arch/aarch64/src/ext/mitigations.rs"]
pub mod a64_mitigations;

#[cfg(test)]
mod mitigations;
