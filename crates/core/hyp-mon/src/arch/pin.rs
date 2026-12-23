// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A pinned PE cannot write `SCTLR_EL1`, `TCR_EL1`, or `TTBR1_EL1`. It cannot turn the MMU off or point it at tables the monitor never saw.
//! FEAT_FGT traps those three through `HFGWTR_EL2`. The other path is `HCR_EL2.TVM`, which traps every virtual-memory write.
//! Each PE is armed when it calls in, not at the lock. Coming up, a PE still writes these registers. A secondary does that after the lock.
//! Canary `hyp-pin-off-canary`: the call succeeds and arms nothing.

use super::ops;
use super::ptcheck::{affinity, extensions, has_hcrx, write_allowed, Extensions, Locked, PinTable, Vm};
use super::sysreg::*;
use crate::state::HYP;
use azos_hyp_api::{Kind, DENIED, INV_PINNED, OK, PIN_FGT, PIN_TVM};

/// Pinned PEs, by full affinity. A core that is off, or powered down, drops out.
static PINNED: PinTable<{ super::MAX_PES }> = PinTable::new();

fn pe() -> u32 {
    (ops::mpidr() & 0xff) as u32
}

/// On this PE, before EL1, install [`fgt_open`]. That mask leaves the kernel's registers untrapped.
pub fn init_pe() {
    hold_translation_extensions();
    if !has_fgt(ops::mmfr0()) {
        return;
    }
    ops::write_fgt(&fgt_open(&IdRegs { dfr0: ops::dfr0(), pfr1: ops::pfr1(), mmfr3: ops::mmfr3() }));
}

/// `HCRX_EL2` comes out of reset UNKNOWN, so a core that has it is written 0. Descriptor bits are checked directly, so `TCR2_EL1` is zeroed and `HCRX_EL2` keeps trapping EL1 accesses to `TCR2_EL1` and `PIR_EL1`.
fn hold_translation_extensions() {
    let (mmfr1, mmfr3) = (ops::mmfr1(), ops::mmfr3());
    if has_hcrx(mmfr1) {
        ops::clear_hcrx();
    }
    if extensions(mmfr1, mmfr3) == Extensions::Trap {
        ops::clear_tcr2();
    }
}

pub fn this_pe_pinned() -> bool {
    PINNED.contains(affinity(ops::mpidr()))
}

/// This PE is going off or down. It comes back through the monitor and pins again.
pub fn unpin_this_pe() {
    PINNED.remove(affinity(ops::mpidr()));
}

pub fn walk_regs() -> Locked {
    let (ttbr1, tcr, sctlr) = ops::el1_walk();
    Locked { ttbr1, tcr, sctlr }
}

/// FEAT_FGT sets `fgt_bits` in `HFGWTR_EL2`. The fallback is `HCR_EL2.TVM`, which traps every virtual-memory register.
fn arm(fgt: bool, fgt_bits: u64) {
    if fgt {
        ops::trap_fgt(fgt_bits);
    } else {
        ops::trap_tvm();
    }
}

/// After the pool lock, trap `TTBR1_EL1` and `TCR_EL1` before the first EL1 instruction. `SCTLR_EL1` stays writable until [`pin`].
pub fn arm_entry() {
    arm(has_fgt(ops::mmfr0()), HFGWTR_TCR_EL1 | HFGWTR_TTBR1_EL1);
}

/// `(status, mode, PEs pinned)`. A PE whose `TTBR1_EL1` or `TCR_EL1` is not the locked value is recorded and parked, and `kernel-tables` stops being reported.
pub fn pin() -> (i64, u64, u64) {
    if !super::s2::locked() {
        return (DENIED, 0, 0);
    }
    if super::pt::pe_error().is_some() {
        let live = walk_regs();
        crate::record(Kind::CallRefused, pe(), azos_hyp_api::CALL_PIN, live.ttbr1, live.tcr);
        HYP.clear_invariant(azos_hyp_api::INV_KERNEL_TABLES);
        ops::park();
    }
    let fgt = has_fgt(ops::mmfr0());
    if !cfg!(feature = "hyp-pin-off-canary") {
        arm(fgt, HFGWTR_PIN);
        PINNED.insert(affinity(ops::mpidr()));
        HYP.set_invariant(INV_PINNED);
    }
    (OK, if fgt { PIN_FGT } else { PIN_TVM }, PINNED.count())
}

/// Trapped `MSR` from EL1. A refused register is recorded and dropped. Any other write (`TVM` only) is performed. The instruction is skipped either way.
pub fn trap(regs: *mut u64, esr: u64) {
    let t = sysreg_trap(esr);
    let reg = t.as_ref().and_then(reg_of);
    match (&t, reg) {
        (Some(t), Some(r)) if !t.read => {
            // SAFETY: `regs` holds x0..x30 as the vector saved them; Rt 31 is XZR.
            let v = if t.rt == 31 { 0 } else { unsafe { *regs.add(t.rt as usize) } };
            let vm = match r {
                Reg::Sctlr => Some(Vm::Sctlr),
                Reg::Tcr => Some(Vm::Tcr),
                Reg::Ttbr1 => Some(Vm::Ttbr1),
                _ => None,
            };
            // A refused register is written only when the value matches the lock.
            let carry = !refused(r) || vm.is_some_and(|vm| write_allowed(vm, v, super::pt::locked_regs()));
            if !carry {
                crate::record(Kind::SysregRefused, pe(), esr, encoding(t), v);
            } else {
                ops::write_el1(r, v);
            }
        }
        _ => {
            crate::record(Kind::UnexpectedTrap, pe(), esr, ops::elr(), 0);
        }
    }
    ops::skip_insn();
}
