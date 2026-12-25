// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![cfg(not(target_os = "uefi"))]

//! Off x86_64 the platform modules are absent and the contract methods are `todo!()`.

pub mod cpu;
pub mod ext;
/// Top-level, not `ext::hv`: it builds on `crate::mmu`, and host tests include `ext/mod.rs` without this.
#[path = "ext/hv/mod.rs"]
pub mod hv;
pub use hv::HvImpl;
pub mod fork_regs;
/// Restore on the way to ring 3. There is no #NM trap.
pub mod fp;
pub mod user_copy;
pub mod user_fp;
pub mod mmu;
pub mod pmu;
pub mod tlb;
pub mod trap;
pub mod spin;
pub mod seed;
#[cfg(all(feature = "lat-trace", target_arch = "x86_64"))]
pub mod lat_hook;

// x86_64 only. The host stub exports the contract, and pulls `firmware` in through `#[path]`.
#[cfg(target_arch = "x86_64")]
pub mod firmware;
#[cfg(target_arch = "x86_64")]
pub mod irq;
#[cfg(target_arch = "x86_64")]
pub mod timer;
#[cfg(target_arch = "x86_64")]
pub mod smp;

/// Host builds take the `todo!` arm. This crate is also the facade's fake ISA.
macro_rules! on_x86 {
    ($e:expr, $msg:literal) => {{
        #[cfg(target_arch = "x86_64")]
        {
            $e
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            todo!($msg)
        }
    }};
}

pub mod api_impl;
mod platform_impl;
mod lines;

pub use azos_arch_api::{
    ArchEntry, ArchPlatform, FirmwareMemory, MemorySource, Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu,
    MmuError, PagePerms, ThreadPointer, Vector, PAGE_SHIFT, PAGE_SIZE,
};
pub use azos_arch_api::{CasOrder, SpinWait};
pub use azos_arch_api::Pmu;
pub use azos_arch_api::WiredLines;
pub use azos_arch_api::ioport;

pub use api_impl::{UserAccess, X86_64, X86_64_ARCH};
