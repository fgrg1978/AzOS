// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The three ISA glues, as the kernel sees them: `&dyn Hypervisor`.

use azos_arch_api::Hypervisor;

#[expect(dead_code, reason = "the harness exercises RISC-V virtualization through host stubs")]
#[path = "../../../../arch/riscv/src/ext/hv/mod.rs"]
pub mod rv;

#[expect(dead_code, reason = "the harness exercises Arm virtualization through host stubs")]
#[path = "../../../../arch/aarch64/src/ext/hv/mod.rs"]
pub mod arm;

pub use azos_arch_x86_64::hv as x86;

/// The fake is first, so `real` can skip it.
pub fn all() -> Vec<(&'static str, Box<dyn Hypervisor>)> {
    vec![
        ("fake", Box::new(crate::fakes::FakeHv::default())),
        ("riscv64", Box::new(rv::HvImpl)),
        ("aarch64", Box::new(arm::HvImpl)),
        ("x86_64", Box::new(x86::HvImpl)),
    ]
}

pub fn real() -> Vec<(&'static str, Box<dyn Hypervisor>)> {
    all().into_iter().skip(1).collect()
}
