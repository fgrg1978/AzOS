// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `HCR_EL2.TSC` traps every SMC from EL1. QEMU virt delivers PSCI over HVC, so those ids are handled here too.
//! `CPU_ON`, `CPU_SUSPEND`, and `SYSTEM_SUSPEND` are given the monitor's entry. A PE that powers on or resumes hits EL2 before EL1.

use crate::state::{SpinLock, HYP};
use azos_hyp_api::{Kind, DENIED, NOT_SUPPORTED};
use super::mmu::pe_slots;
use super::ops;
use super::ptcheck::{affinity, PeSlots};

/// Taking a core's slot and reserving its context are one step.
static SLOTS: SpinLock = SpinLock::new();

fn with_slots<R>(f: impl FnOnce(&PeSlots<{ super::MAX_PES }>) -> R) -> R {
    SLOTS.lock();
    let r = f(pe_slots());
    SLOTS.unlock();
    r
}

const PSCI_VERSION: u64 = 0x8400_0000;
const PSCI_CPU_OFF: u64 = 0x8400_0002;
/// `CPU_SUSPEND` `power_state.StateType`, bit 16. Set when the state powers the core down.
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

fn this_pe() -> u32 {
    (ops::mpidr() & 0xff) as u32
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

/// Trapped SMC (EC 0x17). `HCR_EL2.TSC` makes this the only SMC path. The `hyp-tsc-off-canary` clears TSC, so no SMC traps. ELR advances past the `smc`.
pub fn smc(regs: *mut u64, _esr: u64) {
    dispatch(regs, true);
    ops::skip_insn();
}

/// PSCI that arrived as an HVC. ELR already points past the call.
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

/// Firmware is handed the monitor's secondary entry. The kernel context stays in the slot keyed by full affinity. Resume is the one legal EL1 entry, which the lock names: before it no core starts.
fn cpu_on(regs: *mut u64) {
    let target = reg(regs, 1);
    let entry = reg(regs, 2);
    let ctx = reg(regs, 3);
    if !HYP.accepts_entry(entry) {
        crate::record(Kind::EntryRefused, this_pe(), entry, target, 0);
        set(regs, 0, DENIED as u64);
        return;
    }
    let Some((slot, fresh)) = with_slots(|s| s.record(affinity(target), ctx)) else {
        crate::record(Kind::CallRefused, this_pe(), PSCI_CPU_ON_64, target, 0);
        set(regs, 0, DENIED as u64);
        return;
    };
    // Firmware is given the monitor entry and the slot. Resume uses the legal entry.
    set(regs, 2, ops::secondary_entry());
    set(regs, 3, slot as u64);
    forward(regs);
    // Firmware refused this target, so the PE never entered. The slot is free again.
    if reg(regs, 0) != 0 && !cfg!(feature = "hyp-cpu-on-leak-canary") {
        with_slots(|s| s.cancel(slot, affinity(target), fresh));
    }
}

/// A power-down comes back through the monitor. The entry is swapped, and this PE's slot holds the kernel context. Firmware returns the slot in x0, where that context was.
/// The two calls keep the entry one register apart.
fn suspend(regs: *mut u64, system: bool) {
    let (ei, ci) = if system { (1, 2) } else { (2, 3) };
    let entry = reg(regs, ei);
    let mut reserved = None;
    if entry != 0 {
        if !HYP.accepts_entry(entry) {
            crate::record(Kind::EntryRefused, this_pe(), entry, 0, 0);
            set(regs, 0, DENIED as u64);
            return;
        }
        let aff = affinity(ops::mpidr());
        let Some((slot, fresh)) = with_slots(|s| s.record(aff, reg(regs, ci))) else {
            set(regs, 0, DENIED as u64);
            return;
        };
        reserved = Some((slot, aff, fresh));
        set(regs, ei, ops::secondary_entry());
        set(regs, ci, slot as u64);
    }
    // A power-down loses core state and returns through the entry, so this PE pins again. The pin drops only when the call is forwarded.
    if system || reg(regs, 1) & POWER_DOWN != 0 {
        super::pin::unpin_this_pe();
    }
    forward(regs);
    // Back here, the core did not power down: nobody resumes with that context.
    if let Some((slot, aff, fresh)) = reserved {
        with_slots(|s| s.cancel(slot, aff, fresh));
    }
}

fn forward(regs: *mut u64) {
    let x0 = ops::smc([reg(regs, 0), reg(regs, 1), reg(regs, 2), reg(regs, 3)]);
    set(regs, 0, x0);
}

/// The one legal EL1 entry for a PE that arrived on the substituted `CPU_ON` or resume path.
#[no_mangle]
pub extern "C" fn hyp_secondary_resume(_slot: u64) -> u64 {
    // Kernel-half registers are the locked ones, and writes to them trap, before EL1 runs.
    super::pin::unpin_this_pe();
    super::pt::enter_pe();
    HYP.legal_entry()
}

/// Context the kernel wants in x0, its hart id, looked up by slot.
#[no_mangle]
pub extern "C" fn hyp_secondary_ctx(slot: u64) -> u64 {
    with_slots(|s| s.take_ctx(slot as usize))
}
