// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! x86_64 port: the arch contract and the x86 platform (boot information,
//! ACPI, LAPIC/IOAPIC, timer, AP start, paging, mitigations). The same
//! `azos_kernel` runs on it under QEMU (PVH on microvm/q35; the Limine path
//! is built).
//!
//! Off x86_64 the platform modules are not compiled, and the contract
//! methods are `todo!()`s naming the x86 mechanism (the `on_x86!` macro below): that is
//! the facade's host-side fake ISA (`azos_arch/stub`).
//!
//! Off x86_64 it exports the contract and the ISA-private modules listed
//! below, and nothing that stands in for another ISA's (`apic`, ...; `cpu`,
//! `fork_regs`, `fp`, `mmu`, `tlb`, `trap`, `seed` and `spin` share a name
//! with riscv64's/aarch64's but not their functions). So `cargo check` of a shared crate against it (the facade's
//! `stub` feature, or a bare-metal `x86_64` target) fails exactly where that
//! crate still reaches past the contract into an ISA module, and that error
//! list is what a port must add.
//!
//! The same crate is the facade's host-side fake ISA (`azos_arch/stub`):
//! the method list is one list, so the port and the stub cannot drift.
//!
//! Beyond the contract, ISA-private modules: [`cpu`] (the GS-relative
//! per-CPU area, `syscall` MSRs, the boot-path instructions, the FS base, and
//! `cpu::features`: the baseline / n-probe-require `X86_*` model every ISA
//! uses), [`fp`] (FP save at switch, restore on the way to ring 3: never a
//! #NM trap), [`trap`] (`gdt` / `idt`: descriptor tables and their pure
//! encoders), [`fork_regs`], [`mmu`] (paging, PTE encoding, CR3/CR4, the
//! table walker), [`tlb`] (the CR3 publication and the IPI shootdown) and
//! [`ext`] (the mitigations, the retpoline thunk, split-lock detection).
//!
//! What an x86_64 port adds beyond these methods: `kernel/src/entry/x86_64/`
//! (boot hooks, `ArchEntry`, `TrapContext`, `boot.S`/`trap_entry.S`/
//! `context_switch.S`), `arch/x86_64/boot/linker-x86_64.ld`, ACPI MADT next to the DTB
//! for CPU discovery, LAPIC/IOAPIC in `crates/drivers/irqchip`, and the
//! `compile_error!("x86_64: ...")` branches the shared crates carry.

pub mod cpu;
/// x86_64-only extras (`ext/`): the speculation mitigations, the retpoline
/// thunk, split-lock detection.
pub mod ext;
/// Hypervisor primitives (`ext/hv/`; Kconfig `X86_SVM` / `X86_VMX`): the probe,
/// the VMCB / NPT encoders, the exit decode and the `VMRUN` stub. A
/// top-level module (not `ext::hv`) because it builds on `crate::mmu`, which
/// `tests/host/arch-tests` includes `ext/mod.rs` without.
#[path = "ext/hv/mod.rs"]
pub mod hv;
/// This ISA's `azos_arch_api::Hypervisor` (Kconfig VIRT), reached as `azos_arch::HvImpl`.
pub use hv::HvImpl;
pub mod fork_regs;
/// FP save at a switch, restore on the way to ring 3: never a #NM trap.
pub mod fp;
/// [`azos_arch_api::UserFp`]: the ring-3 FP/SIMD state.
pub mod user_fp;
pub mod mmu;
/// The Intel and AMD counters behind `Pmu` (Kconfig `X86_PMU`).
pub mod pmu;
pub mod tlb;
/// The GDT/TSS and the IDT: pure encoders and tables.
pub mod trap;
// SpinWait: PAUSE, LOCK CMPXCHG, WAITPKG UMONITOR/UMWAIT.
pub mod spin;
// RDSEED / RDRAND: the entropy pool's CPU seed source.
pub mod seed;
/// Masked-window tracer hooks (Kconfig `LAT_TRACE`).
#[cfg(all(feature = "lat-trace", target_arch = "x86_64"))]
pub mod lat_hook;

// The platform: boot information, ACPI, LAPIC/IOAPIC, the clock
// and timer, AP start. x86_64 only, so the host stub still exports just the
// contract; `firmware` and `irq::encode` are pure and host-tested through
// `#[path]` (tests/host/x86-platform-tests).
#[cfg(target_arch = "x86_64")]
pub mod firmware;
#[cfg(target_arch = "x86_64")]
pub mod irq;
#[cfg(target_arch = "x86_64")]
pub mod timer;
#[cfg(target_arch = "x86_64")]
pub mod smp;

/// The x86 body on x86_64; on the host (this crate is also the facade's fake
/// ISA) the `todo!()` naming it.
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

pub use azos_arch_api::{
    ArchEntry, ArchPlatform, FirmwareMemory, Boot, Cpu, HartStartError, InterruptState, Interrupts, Mmu,
    MmuError, PagePerms, ThreadPointer, Vector, PAGE_SHIFT, PAGE_SIZE,
};
// Spin-wait and CAS: the trait and its ordering type.
pub use azos_arch_api::{CasOrder, SpinWait};
// The performance counters (`ARCH.cycles()`, `.instructions()`, `.event(sel)`).
pub use azos_arch_api::Pmu;
// Ring-3 port I/O's seam, and the ports the kernel's drivers reserve
// (`ioport::reserve`, where each binds; empty off x86_64).
pub use azos_arch_api::ioport;

pub use api_impl::{UserAccess, X86_64, X86_64_ARCH};
