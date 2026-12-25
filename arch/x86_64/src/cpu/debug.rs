// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `DR0`-`DR3` (addresses), `DR6` (cause) and `DR7` (what is armed), per CPU. Ring 3 cannot reach them.
//! A watchpoint on kernel memory could fire inside the `#DB` path itself, so [`plan`] takes ring-3 addresses only.

/// Nothing armed. Bit 10 always reads 1.
pub const DR7_OFF: u64 = 1 << 10;
/// `DR6` with no cause in it: the bits that are 1 when idle.
pub const DR6_IDLE: u64 = 0xFFFF_0FF0;
/// `DR6`: which of the four addresses matched.
pub const DR6_SLOTS: u64 = 0xF;
/// The first address past ring 3 with four-level tables.
const USER_END: u64 = 1 << 47;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Before the instruction at the address runs.
    Execute = 0,
    Write = 1,
    ReadWrite = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    pub addr: u64,
    /// 1, 2, 4 or 8 bytes; 1 for [`Kind::Execute`].
    pub len: u8,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchError {
    Length,
    /// The hardware ignores the low bits, so the range watched would be another.
    Unaligned,
    /// The first or last byte is not ring 3's.
    NotUser,
}

/// The `DR7` bits that arm `slot` for `kind` and `len`.
const fn arm_bits(slot: usize, kind: Kind, len: u8) -> u64 {
    let size = match len {
        2 => 1,
        4 => 3,
        8 => 2,
        _ => 0,
    };
    1 << (slot * 2 + 1) | (kind as u64 | size << 2) << (16 + slot * 4)
}

/// What [`load`] takes: `DR0`-`DR3` and `DR7`, checked. `DR7.GD` is never in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    addr: [u64; 4],
    dr7: u64,
}

impl Plan {
    pub const NONE: Plan = Plan { addr: [0; 4], dr7: DR7_OFF };

    /// Execution breakpoints on two kernel instructions, slots 0 and 1. On the `#DB` entry itself the CPU would never leave it, so this is for a
    /// test that names its addresses. A kernel data watchpoint has no constructor: it could fire on the `#DB` frame and lose it.
    pub const fn kernel_execute(first: u64, second: u64) -> Plan {
        Plan { addr: [first, second, 0, 0], dr7: DR7_OFF | arm_bits(0, Kind::Execute, 1) | arm_bits(1, Kind::Execute, 1) }
    }

    pub const fn parts(&self) -> ([u64; 4], u64) {
        (self.addr, self.dr7)
    }
}

pub fn plan(watches: &[Option<Watch>; 4]) -> Result<Plan, WatchError> {
    let (mut addr, mut dr7) = ([0; 4], DR7_OFF);
    for (slot, w) in watches.iter().enumerate() {
        let Some(w) = w else { continue };
        if !matches!((w.kind, w.len), (_, 1) | (Kind::Write | Kind::ReadWrite, 2 | 4 | 8)) {
            return Err(WatchError::Length);
        }
        if w.addr % u64::from(w.len) != 0 {
            return Err(WatchError::Unaligned);
        }
        if w.addr.checked_add(u64::from(w.len)).is_none_or(|end| end > USER_END) {
            return Err(WatchError::NotUser);
        }
        addr[slot] = w.addr;
        dr7 |= arm_bits(slot, w.kind, w.len);
    }
    Ok(Plan { addr, dr7 })
}

/// RFLAGS to leave a ring-0 `#DB` with. RF: an execution breakpoint faults before its instruction and would match again.
/// TF: the kernel never steps itself.
pub const fn resume_flags(rflags: u64) -> u64 {
    (rflags & !crate::cpu::RFLAGS_TF) | crate::cpu::RFLAGS_RF
}

/// The one accessor of each register. An access has no memory effect of its own; what it arms is [`Plan`]'s to check.
#[cfg(target_arch = "x86_64")]
mod regs {
    use super::{Plan, DR6_IDLE, DR7_OFF};
    use core::arch::asm;

    /// The local and global enables of the four slots.
    const DR7_ENABLES: u64 = 0xFF;

    #[inline(always)]
    fn swap_dr7(new: u64) -> u64 {
        let old: u64;
        // SAFETY: CPL 0; `new` is `DR7_OFF`, a `Plan`'s, or what this returned. Not `nomem`: accesses on either side stay on their side of it.
        unsafe { asm!("mov {0}, dr7", "mov dr7, {1}", out(reg) old, in(reg) new, options(nostack, preserves_flags)) };
        old
    }

    /// The cause of this `#DB`. The CPU sets bits and never clears them.
    #[inline(always)]
    pub fn take_cause() -> u64 {
        let cause: u64;
        // SAFETY: CPL 0; `DR6_IDLE` leaves bits 63:32 zero.
        unsafe { asm!("mov {0}, dr6", "mov dr6, {1}", out(reg) cause, in(reg) DR6_IDLE, options(nomem, nostack, preserves_flags)) };
        cause
    }

    /// Nothing is armed on this CPU until [`resume`] is given what this returns.
    #[inline(always)]
    pub fn quiet() -> u64 {
        swap_dr7(DR7_OFF)
    }

    #[inline(always)]
    pub fn resume(armed: u64) {
        if armed & DR7_ENABLES != 0 {
            swap_dr7(armed);
        }
    }

    pub fn load(p: &Plan) {
        quiet();
        // SAFETY: CPL 0, and nothing is armed while the addresses change.
        unsafe {
            asm!("mov dr0, {}", "mov dr1, {}", "mov dr2, {}", "mov dr3, {}",
                in(reg) p.addr[0], in(reg) p.addr[1], in(reg) p.addr[2], in(reg) p.addr[3], options(nomem, nostack, preserves_flags));
        }
        resume(p.dr7);
    }

    /// Firmware or a debugger before the kernel may have left breakpoints armed.
    pub fn reset_this_cpu() {
        load(&Plan::NONE);
        take_cause();
    }
}
#[cfg(target_arch = "x86_64")]
pub use regs::{load, quiet, reset_this_cpu, resume, take_cause};
