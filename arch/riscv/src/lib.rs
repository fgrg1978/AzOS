// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

// Callers need not depend on `azos_arch_api`.
pub use azos_arch_api::{
    Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu, MmuError,
    PagePerms, Vector,
};
pub use azos_arch_api::{ArchEntry, ArchPlatform, FirmwareMemory, MemorySource, ThreadPointer, PAGE_SHIFT, PAGE_SIZE};
pub use azos_arch_api::{CasOrder, SpinWait};
pub use azos_arch_api::Pmu;
pub use azos_arch_api::WiredLines;
// Empty off x86_64.
pub use azos_arch_api::ioport;
// Sv39's base page must match the contract's.
const _: () = assert!(mmu::PAGE_SIZE == PAGE_SIZE && mmu::PAGE_SHIFT == PAGE_SHIFT);

pub mod cache;
pub mod cpu;
/// RISC-V-only extras.
pub mod ext;
/// This ISA's hypervisor (Kconfig VIRT).
pub use ext::hv::HvImpl;
/// SBI calls into M-mode firmware.
pub mod firmware;
/// V-extension kernels and their context.
pub mod fp;
pub mod user_copy;
/// A task's F/D register file.
pub mod user_fp;
pub use ext::ipi;
/// PLIC, APLIC, and IMSIC.
pub mod irq;
mod lines;
pub mod mmu;
/// Zicntr and the SBI PMU (Kconfig `RV_PMU`).
pub mod pmu;
// Zkr `seed` CSR.
pub mod seed;
// Zacas / Zawrs / Zihintpause, LR/SC fallback.
pub mod spin;
pub mod timer;
pub mod tlb;
pub mod trap;

pub mod api_impl;
mod platform_impl;

// Sv39 has one base page. A `page-16k`/`page-64k` feature here is a
// configuration error: `azos_limits` refuses it from `.config`, this from
// the feature.
const _: () = assert!(
    azos_arch_api::PAGE_SIZE == mmu::PAGE_SIZE,
    "riscv64 (Sv39) has only a 4 KiB base page: drop the page-16k/page-64k feature",
);

// Masked-window tracer (Kconfig `LAT_TRACE`).
#[cfg(feature = "lat-trace")]
pub mod lat_hook;
