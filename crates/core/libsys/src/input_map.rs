// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Checked views of the kernel's console input mappings.

use azos_input_wire::event::{DROPS_OFFSET, REGION_BYTES, RING_CAP};
use azos_rings::region::{RingSleep, RingStep, SharedMap, SharedWords, SpscRing};
use core::sync::atomic::{AtomicU32, Ordering};

pub struct EventRing {
    ring: SpscRing<'static>,
    page: SharedWords<'static, REGION_BYTES>,
}

impl EventRing {
    /// The consumer's view of the ring in a writable `map`. `None` when that is shorter than `REGION_BYTES`.
    pub fn new(map: SharedMap<'static>) -> Option<Self> {
        Some(Self { ring: SpscRing::new(map, RING_CAP)?, page: map.words()? })
    }

    pub fn pop(&mut self) -> Option<u64> {
        match self.ring.try_pop() {
            (RingStep::Blocked, _) => None,
            (_, word) => Some(word),
        }
    }

    pub fn announce(&mut self) -> bool {
        matches!(self.ring.consumer_sleep(), RingSleep::Wait { .. })
    }

    pub fn woke(&mut self) {
        self.ring.consumer_woke();
    }

    pub fn drops(&self) -> u32 {
        self.page.word::<AtomicU32, DROPS_OFFSET>().load(Ordering::Acquire)
    }
}

#[cfg(target_os = "azos")]
pub fn open_events() -> Option<EventRing> {
    EventRing::new(writable_region(azos_abi::cap::SHM_INPUT_EVENTS)?)
}

#[cfg(target_os = "azos")]
fn writable_region(key: u32) -> Option<SharedMap<'static>> {
    use azos_abi::cap::{targets::Shm, CapPerms};
    let cap = crate::caps::find::<Shm>(key).ok()?;
    if crate::caps::info(cap).ok()?.rights & CapPerms::WRITE.bits() == 0 { return None; }
    let (region, map) = crate::mem::map_whole(cap).ok()?;
    region.writable.then_some(map)
}

#[cfg(target_os = "azos")]
pub fn open_screen() -> Option<azos_input_wire::screen::Viewer> {
    let map = writable_region(azos_abi::cap::SHM_CONSOLE_SCREEN)?;
    // SAFETY: a live writable kernel screen mapping; Viewer checks its geometry.
    unsafe { azos_input_wire::screen::Viewer::open(map.base() as *mut u8, map.len()) }
}
