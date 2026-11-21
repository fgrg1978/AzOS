// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The resource-partition tag follows the task (`azos_arch_api::qos`: riscv64
//! Ssqosid `srmcfg`, aarch64 MPAM, x86_64 RDT CLOS).
//!
//! Every memory request a hart issues carries a small id that a cache or
//! bandwidth controller apportions by. A task's id is its Domain's
//! `partition_id` (`domain::partition_of`): the tag in force for the
//! `partition_id` of its topology task row ([`effective`]), inherited by a
//! child Domain. On a context switch the incoming task's id is made the
//! hart's ([`HartTags::retag`], called from `asid::prepare_switch`, the one
//! place all three switch sites pass through), and only when it differs from
//! what this hart already holds: a kernel with no partitioned row writes the
//! tag once per hart (the first switch-in, since the register's reset value
//! is the hardware's, not ours).
//!
//! The kernel's own work for a task (a syscall, a fault) runs under that
//! task's tag, as on Linux: it is the task's cache footprint. A kernel task
//! and the idle task are in Domain 0's partition, the default.
//!
//! This file is pure (no arch dependency, host-tested): the seam is the
//! `write` closure, the arch calls live in `asid.rs` and `scheduler/budget.rs`.

use core::sync::atomic::{AtomicU32, Ordering};

/// Kconfig `NR_CPUS`: one slot per CPU id.
pub const HARTS: usize = azos_limits::NR_CPUS;

/// What a slot holds before its hart has written once.
const UNKNOWN: u32 = u32::MAX;

/// The tag each hart holds, as this kernel last wrote it. A slot is touched
/// only by its own hart, with interrupts masked (the switch path), so
/// `Relaxed` is the whole protocol.
pub struct HartTags([AtomicU32; HARTS]);

impl HartTags {
    pub const fn new() -> Self {
        Self([const { AtomicU32::new(UNKNOWN) }; HARTS])
    }

    /// Make `want` the tag of CPU `cpu`: `write(want)` unless the hart already
    /// holds it. `true` when `write` ran and succeeded. A `write` that answers
    /// `false` (the hardware cannot tag `want`) leaves the slot as it was, so
    /// the next switch asks again instead of believing a write that did not
    /// happen. A CPU id past the table (never, with `NR_CPUS` right) writes
    /// every time.
    #[inline(always)]
    pub fn retag(&self, cpu: usize, want: u16, write: impl FnOnce(u16) -> bool) -> bool {
        let Some(slot) = self.0.get(cpu) else { return write(want) };
        if slot.load(Ordering::Relaxed) == want as u32 {
            return false;
        }
        let done = write(want);
        if done {
            slot.store(want as u32, Ordering::Relaxed);
        }
        done
    }

    /// The tag CPU `cpu` holds as last written; `None` before its first write.
    pub fn held(&self, cpu: usize) -> Option<u16> {
        self.0.get(cpu).map(|s| s.load(Ordering::Relaxed)).filter(|&v| v != UNKNOWN).map(|v| v as u16)
    }
}

/// The tags of every hart (`asid::prepare_switch`).
pub static TAGS: HartTags = HartTags::new();

/// The tag a Domain whose row asks for `want` runs under on `c`
/// (`azos_arch_api::qos::tag`), or the default partition when it does not
/// fit (refused, never masked). On a machine whose controller isolates,
/// only an id the plan holds (`planned`) is tagged: an unplanned id keeps
/// the reset share, the whole cache, and would overlap every planned slice.
pub const fn effective(want: u16, c: azos_arch_api::qos::Controller, planned: bool) -> u16 {
    match azos_arch_api::qos::tag(want, c.tag_max) {
        Ok(t) if !c.isolates() || planned || cfg!(feature = "qos-unplanned-tag-canary") => t,
        _ => 0,
    }
}
