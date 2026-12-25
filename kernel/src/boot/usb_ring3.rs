// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One region per placed USB class driver, created before any task is seeded and published for its row (`azos_usb::ring3`).
//! Each slice of the window is pages one controller reaches, mapped once and for it alone, and never handed to ring 3 as an address. Nothing in the region is trusted: every check is `Bridge`'s.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use azos_dma::{Direction, DmaDomain};
use azos_ipc::kregion::{self, Region};
use azos_ipc::memobj::{memobj_create_kernel, MemSpec, MemPerms};
use azos_rings::region::atomic_at;
use azos_sched::futex::Key;
use azos_usb::ring3::{DoorSleep, Layout, View, Window};

use azos_records::kwarn;

#[derive(Clone, Copy)]
pub(crate) struct Placed {
    pub(crate) obj: u32,
    pub(crate) view: View,
    phys: u64,
}

pub(crate) fn create(which: Region, layout: Layout, what: &str) -> Option<Placed> {
    let pages = layout.total.div_ceil(azos_arch::PAGE_SIZE);
    let Some((obj, phys)) = memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadWrite, true)) else {
        kwarn!("[USB] no memory for the {} driver's region: it is not served", what);
        return None;
    };
    azos_ipc::cap_seed::set_shm_inspect_minter(kregion::seed_mint_any);
    let base = azos_mm::addr::phys_to_virt(phys) as usize;
    // SAFETY: a new object the kernel alone references: zeroed, contiguous, and
    // `layout.total` bytes long (`pages` rounds up).
    let view = unsafe { View::create(base, layout) };
    kregion::publish(which, obj);
    Some(Placed { obj, view, phys: phys as u64 })
}

impl Placed {
    /// The one mapping of the slice of controller `index`, in its own domain. `None` when the domain refuses or the controller cannot address it.
    pub(crate) fn window(&self, index: usize, domain: &dyn DmaDomain, mask: u64, what: &str) -> Option<Window> {
        let (at, len) = (self.view.slice(index), self.view.layout.slice_len());
        let pa = self.phys + (at - self.view.base) as u64;
        match domain.map(pa, len, Direction::Bidirectional) {
            Ok(bus) if bus.0.checked_add(len as u64 - 1).is_some_and(|end| end <= mask) => Some(Window {
                cpu: at as *mut u8,
                bus: bus.0,
                len,
            }),
            Ok(bus) => {
                kwarn!("[USB] the {} driver's window is above what controller {} reaches: it serves none of its devices", what, index);
                // The region is never destroyed, so pages the controller may still reach get no other owner.
                if let Err(e) = azos_dma::unmap_kept(domain, bus, len) {
                    kwarn!("[USB] the {} driver's window stays mapped for controller {}: {:?}", what, index, e);
                }
                None
            }
            Err(e) => {
                kwarn!("[USB] the {} driver's window was not mapped for controller {}: {:?}", what, index, e);
                None
            }
        }
    }
}

pub(crate) struct Door {
    base: AtomicUsize,
    obj: AtomicU32,
}

impl Door {
    pub(crate) const fn new() -> Door {
        Door { base: AtomicUsize::new(0), obj: AtomicU32::new(0) }
    }

    pub(crate) fn arm(&self, p: &Placed) {
        self.obj.store(p.obj, Ordering::Relaxed);
        self.base.store(p.view.base, Ordering::Release);
    }

    /// Wake the `usb` task when the driver rings the kernel door. The wait is bounded, so a ring that raced the announcement costs one period and not a stall.
    pub(crate) fn run(&self, layout: Layout, wake: fn()) -> ! {
        let base = loop {
            match self.base.load(Ordering::Acquire) {
                0 => azos_syscall::sleep::sleep_ms(100),
                b => break b,
            }
        };
        let obj = self.obj.load(Ordering::Relaxed);
        let view = View { base, layout };
        loop {
            let seen = view.kernel_door();
            if let DoorSleep::Wait { addr, expected } = view.sleep_kernel(seen) {
                let off = (addr - base) as u32;
                let word = atomic_at::<AtomicU32>(addr, 0);
                let look = || Some((Key::Shared { obj, offset: off }, word.load(Ordering::Acquire)));
                let deadline = azos_time::now().saturating_add(azos_syscall::sleep::ms_to_ticks(DOOR_PERIOD_MS));
                let _ = azos_sched::futex::wait(&look, &|| true, expected, Some(deadline));
            }
            view.woke_kernel();
            wake();
        }
    }
}

/// How long the door task sleeps without a ring.
const DOOR_PERIOD_MS: u64 = 1_000;
