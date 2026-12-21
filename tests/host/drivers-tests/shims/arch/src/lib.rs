// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for `azos_arch`: the facade is `target_arch`-gated, but `mmu.rs` is pure arithmetic, so tests use the kernel's `PAGE_SIZE`.
#[path = "../../../../../../arch/riscv/src/mmu.rs"]
pub mod mmu;

pub use mmu::{PAGE_SHIFT, PAGE_SIZE};

pub trait Cpu {
    fn hart_id(&self) -> usize;
}

pub struct Arch;

pub static ARCH: Arch = Arch;

impl Cpu for Arch {
    fn hart_id(&self) -> usize {
        0
    }
}
