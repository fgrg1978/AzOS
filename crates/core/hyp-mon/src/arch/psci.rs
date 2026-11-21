// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PSCI and SMC filter.
//!
//! `HCR_EL2.TSC` traps every SMC from EL1. An HVC on a PSCI id is handled here
//! too (QEMU virt's conduit is HVC). The allow list is enforced; anything else
//! is refused and recorded. `CPU_ON`, `CPU_SUSPEND`, and `SYSTEM_SUSPEND`
//! entry points are replaced with the monitor's, so a powered-on or resumed PE
//! re-enters EL2 before EL1. Forwarding below the monitor is `smc #0`.

use crate::state::HYP;
use azos_hyp_api::{Kind, DENIED, NOT_SUPPORTED};
use super::mmu::pe_slots;
use super::ptcheck::affinity;

// PSCI / SMCCC ids, 32- and 64-bit forms.
const PSCI_VERSION: u64 = 0x8400_0000;
const PSCI_CPU_OFF: u64 = 0x8400_0002;
/// `power_state.StateType` (bit 16) of `CPU_SUSPEND`: a power-down state.
const POWER_DOWN: u64 = 1 << 16;
const PSCI_CPU_ON_64: u64 = 0xC400_0003;
const PSCI_AFFINITY_INFO_64: u64 = 0xC400_0004;
const PSCI_CPU_SUSPEND_64: u64 = 0xC400_0001;
const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;
const PSCI_SYSTEM_SUSPEND_64: u64 = 0xC400_000E;
const PSCI_FEATURES: u64 = 0x8400_000A;
const SMCCC_VERSION: u64 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u64 = 0x8000_0001;
const SMCCC_ARCH_WORKAROUND_1: u64 = 0x8000_8000;
const SMCCC_ARCH_WORKAROUND_2: u64 = 0x8000_7FFF;
const SMCCC_ARCH_WORKAROUND_3: u64 = 0x8000_3FFF;


#[inline]
fn reg(regs: *mut u64, n: usize) -> u64 {
    unsafe { *regs.add(n) }
}
#[inline]
fn set(regs: *mut u64, n: usize, v: u64) {
    unsafe { *regs.add(n) = v };
}

fn mpidr() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, MPIDR_EL1", out(reg) v) };
    v
}

fn this_pe() -> u32 {
    (mpidr() & 0xff) as u32
}

fn allowed(id: u64) -> bool {
    matches!(
        id,
        PSCI_VERSION
            | PSCI_FEATURES
            | PSCI_CPU_OFF
            | PSCI_AFFINITY_INFO_64
            | PSCI_SYSTEM_OFF
            | PSCI_SYSTEM_RESET
            | SMCCC_VERSION
            | SMCCC_ARCH_FEATURES
            | SMCCC_ARCH_WORKAROUND_1
            | SMCCC_ARCH_WORKAROUND_2
            | SMCCC_ARCH_WORKAROUND_3
    )
}

/// A trapped SMC (EC 0x17). `HCR_EL2.TSC` makes this the only SMC path; the
/// `hyp-tsc-off-canary` clears TSC, so no SMC traps. Advances ELR past the `smc`.
pub fn smc(regs: *mut u64, _esr: u64) {
    dispatch(regs, true);
    // EL1 resumes after the trapped `smc`.
    let elr: u64;
    unsafe { core::arch::asm!("mrs {}, ELR_EL2", out(reg) elr) };
    unsafe { core::arch::asm!("msr ELR_EL2, {}", in(reg) elr + 4) };
}

/// A PSCI call that arrived as an HVC. ELR already points past it.
pub fn hvc_call(regs: *mut u64) {
    dispatch(regs, false);
}

fn dispatch(regs: *mut u64, _trapped_smc: bool) {
    let id = reg(regs, 0);
    match id {
        PSCI_CPU_ON_64 => cpu_on(regs),
        PSCI_CPU_SUSPEND_64 | PSCI_SYSTEM_SUSPEND_64 => {
            suspend(regs, id == PSCI_SYSTEM_SUSPEND_64)
        }
        PSCI_CPU_OFF => {
            super::pin::unpin_this_pe();
            forward(regs)
        }
        _ if allowed(id) => forward(regs),
        _ => {
            crate::record(Kind::CallRefused, this_pe(), id, id, 0);
            set(regs, 0, NOT_SUPPORTED as u64);
        }
    }
}

/// `CPU_ON`: power the target on at the monitor's secondary entry, and keep
/// the kernel's context in the slot keyed by its full affinity. Resume is the
/// one legal EL1 entry. Before the lock, the first requested entry is legal.
fn cpu_on(regs: *mut u64) {
    let target = reg(regs, 1);
    let entry = reg(regs, 2);
    let ctx = reg(regs, 3);
    let legal = HYP.legal_entry_or_set(entry);
    if entry != legal || entry == 0 {
        crate::record(Kind::EntryRefused, this_pe(), entry, target, 0);
        set(regs, 0, DENIED as u64);
        return;
    }
    let Some((slot, fresh)) = pe_slots().record(affinity(target), ctx) else {
        crate::record(Kind::CallRefused, this_pe(), PSCI_CPU_ON_64, target, 0);
        set(regs, 0, DENIED as u64);
        return;
    };
    // Firmware sees the monitor entry and the slot; the monitor resumes at the legal entry.
    set(regs, 2, secondary_entry_pa());
    set(regs, 3, slot as u64);
    forward(regs);
    // A target firmware refused never entered: its slot is free again.
    if fresh && reg(regs, 0) != 0 && !cfg!(feature = "hyp-cpu-on-leak-canary") {
        pe_slots().release(slot, affinity(target));
    }
}

/// `CPU_SUSPEND` / `SYSTEM_SUSPEND`. A power-down returns through the monitor,
/// so the entry is substituted and the kernel's context is kept in this PE's
/// slot: firmware hands the slot back in x0, not the kernel's context. The
/// entry sits one register apart in the two calls.
fn suspend(regs: *mut u64, system: bool) {
    let (ei, ci) = if system { (1, 2) } else { (2, 3) };
    let entry = reg(regs, ei);
    if entry != 0 {
        let legal = HYP.legal_entry_or_set(entry);
        if entry != legal {
            crate::record(Kind::EntryRefused, this_pe(), entry, 0, 0);
            set(regs, 0, DENIED as u64);
            return;
        }
        let Some((slot, _)) = pe_slots().record(affinity(mpidr()), reg(regs, ci)) else {
            set(regs, 0, DENIED as u64);
            return;
        };
        set(regs, ei, secondary_entry_pa());
        set(regs, ci, slot as u64);
    }
    // A power-down loses core state and comes back through the entry, so it pins
    // again. The pin drops only when the call is forwarded.
    if system || reg(regs, 1) & POWER_DOWN != 0 {
        super::pin::unpin_this_pe();
    }
    forward(regs);
}

/// Forward the (possibly rewritten) call to the conduit below via `smc #0`.
fn forward(regs: *mut u64) {
    let mut x0 = reg(regs, 0);
    let x1 = reg(regs, 1);
    let x2 = reg(regs, 2);
    let x3 = reg(regs, 3);
    unsafe {
        core::arch::asm!(
            "smc #0",
            inout("x0") x0,
            inout("x1") x1 => _,
            inout("x2") x2 => _,
            inout("x3") x3 => _,
        );
    }
    set(regs, 0, x0);
}

fn secondary_entry_pa() -> u64 {
    // PIC image: a GOT function pointer would be the link address, not the PA.
    let pa: u64;
    unsafe {
        core::arch::asm!(
            "adrp {t}, _hyp_secondary_entry",
            "add {t}, {t}, :lo12:_hyp_secondary_entry",
            t = out(reg) pa,
            options(nomem, nostack, pure),
        );
    }
    pa
}

/// EL1 entry for a PE that came through the substituted `CPU_ON` or resume
/// path: the one legal entry. Called from `_hyp_secondary_entry`.
#[no_mangle]
pub extern "C" fn hyp_secondary_resume(_slot: u64) -> u64 {
    // Locked kernel-half registers, with writes to them trapped, before EL1 runs.
    super::pin::unpin_this_pe();
    super::pt::enter_pe();
    HYP.legal_entry()
}

/// The context the kernel asked to find in x0 (its hart id), by slot.
#[no_mangle]
pub extern "C" fn hyp_secondary_ctx(slot: u64) -> u64 {
    pe_slots().ctx_of(slot as usize)
}
