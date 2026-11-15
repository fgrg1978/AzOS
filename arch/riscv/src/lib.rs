// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

// The cross-ISA contract, re-exported at the crate root exactly as
// `arch-aarch64` does it. Without this the traits are only reachable by
// naming `azos_arch_api` directly, which every consuming crate would
// then need as a dependency just to have `Interrupts` in scope — and the
// facade in `arch/facade` could not offer an ISA-neutral surface at all.
pub use azos_arch_api::{
    Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu, MmuError,
    PagePerms, Vector,
};
// The rest of the arch contract (`ArchPlatform`, `ArchEntry`) and the page
// geometry, under the same ISA-neutral names on every ISA.
pub use azos_arch_api::{ArchEntry, ArchPlatform, FirmwareMemory, ThreadPointer, PAGE_SHIFT, PAGE_SIZE};
// Spin-wait and CAS: the trait and its ordering type.
pub use azos_arch_api::{CasOrder, SpinWait};
// The performance counters (`ARCH.cycles()`, `.instructions()`, `.event(sel)`).
pub use azos_arch_api::Pmu;
// Ring-3 port I/O's seam, and the ports the kernel's drivers reserve
// (`ioport::reserve`, where each binds; empty off x86_64).
pub use azos_arch_api::ioport;
// Sv39 has one base page size: the contract's must agree with `mmu`'s.
const _: () = assert!(mmu::PAGE_SIZE == PAGE_SIZE && mmu::PAGE_SHIFT == PAGE_SHIFT);

pub mod cache;
pub mod cpu;
/// RISC-V-only extras (`ext/`).
pub mod ext;
/// This ISA's `azos_arch_api::Hypervisor` (Kconfig VIRT), reached as `azos_arch::HvImpl`.
pub use ext::hv::HvImpl;
/// The SBI calls into the M-mode firmware (OpenSBI).
pub mod firmware;
/// The V-extension kernels and their context state.
pub mod fp;
/// The F/D register file of a task: the save, load and zero routines.
pub mod user_fp;
/// The interrupt controllers: PLIC, APLIC, IMSIC.
pub mod irq;
pub mod mmu;
/// The Zicntr counters and the SBI PMU extension behind `Pmu` (Kconfig `RV_PMU`).
pub mod pmu;
// Zkr `seed` CSR: the entropy pool's CPU seed source.
pub mod seed;
// SpinWait: Zacas / Zawrs / Zihintpause, LR/SC fallback.
pub mod spin;
pub mod tlb;
pub mod trap;

// B0.2 — adapter that implements the cross-ISA `azos_arch_api`
// traits in terms of the legacy free-function modules above. Pure
// additive; existing callers are unaffected.
pub mod api_impl;
mod platform_impl;

// Sv39 has one base page. A `page-16k`/`page-64k` feature (the aarch64
// granule choice) reaching a riscv64 build is a configuration error, not a
// page size: azos_limits refuses it from `.config`, this refuses it from
// the feature side.
const _: () = assert!(
    azos_arch_api::PAGE_SIZE == mmu::PAGE_SIZE,
    "riscv64 (Sv39) has only a 4 KiB base page: drop the page-16k/page-64k feature",
);

// Masked-window tracer hooks (Kconfig `LAT_TRACE`). Absent by default.
#[cfg(feature = "lat-trace")]
pub mod lat_hook;
