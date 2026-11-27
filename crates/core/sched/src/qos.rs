// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task's partition id is written to the hart on switch, and only when it differs.
//! Kernel work for that task keeps the tag. An unplanned id on an isolating controller stays 0.

use core::sync::atomic::{AtomicU32, Ordering};

pub const HARTS: usize = azos_limits::NR_CPUS;

const UNKNOWN: u32 = u32::MAX;

/// Tag last written on each hart. Only that hart writes its slot, irqs masked, so `Relaxed` is enough.
pub struct HartTags([AtomicU32; HARTS]);

impl HartTags {
    pub const fn new() -> Self {
        Self([const { AtomicU32::new(UNKNOWN) }; HARTS])
    }

    /// Write `want` unless this hart already holds it. A failed `write` leaves the slot, so the next switch retries.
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

    pub fn held(&self, cpu: usize) -> Option<u16> {
        self.0.get(cpu).map(|s| s.load(Ordering::Relaxed)).filter(|&v| v != UNKNOWN).map(|v| v as u16)
    }
}

pub static TAGS: HartTags = HartTags::new();

/// Tag for `want` on `c`, or 0 when an isolating controller was not planned for that id.
pub const fn effective(want: u16, c: azos_arch_api::qos::Controller, planned: bool) -> u16 {
    match azos_arch_api::qos::tag(want, c.tag_max) {
        Ok(t) if !c.isolates() || planned || cfg!(feature = "qos-unplanned-tag-canary") => t,
        _ => 0,
    }
}
