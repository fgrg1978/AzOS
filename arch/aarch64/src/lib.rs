// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 (ARMv8-A) implementation of `azos_arch_api`.
//!
//! The workspace default target is RISC-V, so asm is
//! `cfg(target_arch = "aarch64")`. On that target the crate is declarations
//! plus trait impls that fail at link time if called; `make check` still
//! sees the type surface. Callers always see [`api_impl::Aarch64`].

#![no_std]
// aarch64-only items have no user on the RISC-V workspace target, and that
// build denies warnings.
#![cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]

pub use azos_arch_api::{
    Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu, MmuError,
    PagePerms, Vector,
};
pub use azos_arch_api::{ArchEntry, ArchPlatform, FirmwareMemory, ThreadPointer, PAGE_SHIFT, PAGE_SIZE};
pub use azos_arch_api::{CasOrder, SpinWait};
pub use azos_arch_api::Pmu;
// Empty off x86_64: the ports drivers reserve (`ioport::reserve`).
pub use azos_arch_api::ioport;

pub mod api_impl;
#[cfg(target_arch = "aarch64")]
mod platform_impl;
pub mod cache;
pub mod cpu;
/// aarch64-only extras (`ext/`).
pub mod ext;
/// This ISA's `azos_arch_api::Hypervisor` (Kconfig VIRT), reached as `azos_arch::HvImpl`.
pub use ext::hv::HvImpl;
/// PSCI (CPU_ON, SYSTEM_OFF, SYSTEM_RESET) and semihosting `SYS_EXIT`.
pub mod firmware;
pub mod fork_regs;
/// FP/SIMD save and restore, and the NEON kernels.
pub mod fp;
/// [`azos_arch_api::UserFp`]: lazy user FP/SIMD state.
pub mod user_fp;
/// Interrupt controllers: GICv3 and its ITS, GICv2, or BCM2836.
pub mod irq;
pub mod mmu;
/// PMUv3 counters behind `Pmu` (Kconfig `A64_PMU`).
pub mod pmu;
/// FEAT_RNG `RNDRRS`: the entropy pool's CPU seed.
pub mod seed;
/// Secondary bring-up: redistributor walk, PSCI, spin-table pen.
pub mod smp;
// LSE CAS, `LDAXR`+`WFE`, or LL/SC.
pub mod spin;
pub mod sysregs;
/// The root each PE translates through, for the page-table free check.
pub mod tlb;
pub mod timer;

// Masked-window tracer (`LAT_TRACE`).
#[cfg(all(feature = "lat-trace", target_arch = "aarch64"))]
pub mod lat_hook;

/// Architectural identifier surfaced through arch-api.
pub const ARCH_ID: azos_arch_api::ArchId =
    azos_arch_api::ArchId::Aarch64;
