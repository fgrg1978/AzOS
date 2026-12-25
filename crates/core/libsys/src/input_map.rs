// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Checked views of the kernel's console input mappings.

use azos_input_wire::event::{DROPS_OFFSET, REGION_BYTES, RING_CAP};
use azos_rings::region::{RingSleep, RingStep, SpscRing};
use core::sync::atomic::{AtomicU32, Ordering};

pub struct EventRing(SpscRing);

impl EventRing {
    /// # Safety
    /// The mapping remains readable and writable for this view's life and has one consumer.
    pub unsafe fn from_mapping(base: usize, len: usize) -> Option<Self> {
        if base == 0 || base % 64 != 0 || len < REGION_BYTES { return None; }
        Some(Self(SpscRing { base, cap: RING_CAP }))
    }


    pub fn pop(&mut self) -> Option<u64> {
        match self.0.try_pop() {
            (RingStep::Blocked, _) => None,
            (_, word) => Some(word),
        }
    }

    pub fn announce(&mut self) -> bool {
        matches!(self.0.consumer_sleep(), RingSleep::Wait { .. })
    }

    pub fn woke(&mut self) {
        self.0.consumer_woke();
    }

    pub fn drops(&self) -> u32 {
        // SAFETY: the constructor checked alignment and the counter's bounds.
        unsafe { &*((self.0.base + DROPS_OFFSET) as *const AtomicU32) }.load(Ordering::Acquire)
    }
}

#[cfg(target_os = "azos")]
pub fn open_events() -> Option<EventRing> {
    let (base, len) = writable_region(azos_abi::cap::SHM_INPUT_EVENTS)?;
    // SAFETY: the kernel granted this process the live input mapping.
    unsafe { EventRing::from_mapping(base, len) }
}

#[cfg(target_os = "azos")]
fn writable_region(key: u32) -> Option<(usize, usize)> {
    use azos_abi::cap::{targets::Shm, CapPerms};
    let cap = crate::caps::find::<Shm>(key).ok()?;
    if crate::caps::info(cap).ok()?.rights & CapPerms::WRITE.bits() == 0 { return None; }
    let region = crate::mem::acquire(cap).ok()?;
    if !region.writable { return None; }
    let base = crate::mem::map(cap).ok()?;
    Some((base.as_ptr() as usize, region.pages.checked_mul(crate::page_size())?))
}

#[cfg(target_os = "azos")]
pub fn open_screen() -> Option<azos_input_wire::screen::Viewer> {
    let (base, len) = writable_region(azos_abi::cap::SHM_CONSOLE_SCREEN)?;
    // SAFETY: a live writable kernel screen mapping; Viewer checks its geometry.
    unsafe { azos_input_wire::screen::Viewer::open(base as *mut u8, len) }
}
