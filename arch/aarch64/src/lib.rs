// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 `azos_arch_api`. Asm is `cfg(target_arch = "aarch64")` because the workspace default target is RISC-V.

#![no_std]
#![cfg_attr(not(target_arch = "aarch64"), allow(dead_code, reason = "aarch64-only items have no user on the RISC-V workspace target, and that build denies warnings"))]

pub use azos_arch_api::{
    Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu, MmuError,
    PagePerms, Vector,
};
pub use azos_arch_api::{ArchEntry, ArchPlatform, FirmwareMemory, MemorySource, ThreadPointer, PAGE_SHIFT, PAGE_SIZE};
pub use azos_arch_api::{CasOrder, SpinWait};
pub use azos_arch_api::Pmu;
pub use azos_arch_api::WiredLines;
// Empty off x86_64: the ports drivers reserve (`ioport::reserve`).
pub use azos_arch_api::ioport;

pub mod api_impl;
#[cfg(target_arch = "aarch64")]
mod platform_impl;
#[cfg(target_arch = "aarch64")]
mod lines;
pub mod cache;
pub mod cpu;
pub mod ext;
pub use ext::hv::HvImpl;
pub mod firmware;
pub mod fork_regs;
pub mod fp;
pub mod user_copy;
pub mod user_fp;
pub mod irq;
pub mod mmu;
pub mod pmu;
pub mod seed;
pub mod smp;
// LSE CAS, `LDAXR`+`WFE`, or LL/SC.
pub mod spin;
pub mod sysregs;
pub mod tlb;
pub mod timer;
pub mod trap;

#[cfg(all(feature = "lat-trace", target_arch = "aarch64"))]
pub mod lat_hook;

pub const ARCH_ID: azos_arch_api::ArchId =
    azos_arch_api::ArchId::Aarch64;
