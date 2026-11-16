// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's half of a USB class driver placed in ring 3, whatever the
//! class (`azos_usb::ring3`).
//!
//! The kernel makes one region per placed driver at boot, before any task is
//! seeded (the driver's row is granted it), and publishes it
//! (`azos_ipc::kregion`). When the controller is up it maps the region's
//! window in the controller's DMA domain and gives the class's proxy a
//! `Bridge` over it. From then on the `usb` task runs the proxy after every
//! turn of the core, and a door task wakes the `usb` task the moment the driver
//! queues something, so a transfer costs the controller's time and not
//! `USB_POLL_MS`.
//!
//! Nothing in the region is trusted: every check is `Bridge`'s. What this file
//! owns is the memory: the window is pages the controller reaches, mapped
//! once, and never handed to ring 3 as an address.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use azos_dma::{Direction, DmaDomain};
use azos_ipc::kregion::{self, Region};
use azos_ipc::memobj::{memobj_create_kernel, MemSpec, MemPerms};
use azos_rings::region::atomic_at;
use azos_sched::futex::Key;
use azos_usb::ring3::{DoorSleep, Layout, View, Window};

use azos_drv_sys::kwarn;

/// A class driver's region, as the kernel made it.
#[derive(Clone, Copy)]
pub(crate) struct Placed {
    pub(crate) obj: u32,
    pub(crate) view: View,
    phys: u64,
}

/// Make the region of `layout` and publish it as `which`.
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
    /// Map the window in the controller's domain: the one mapping the
    /// controller will reach for this driver. `None` when the domain refuses or
    /// the controller cannot address it.
    pub(crate) fn window(&self, domain: &dyn DmaDomain, mask: u64, what: &str) -> Option<Window> {
        let l = self.view.layout;
        let pa = self.phys + l.window as u64;
        match domain.map(pa, l.window_len, Direction::Bidirectional) {
            Ok(bus) if bus.0.checked_add(l.window_len as u64 - 1).is_some_and(|end| end <= mask) => Some(Window {
                cpu: self.view.window() as *mut u8,
                bus: bus.0,
                len: l.window_len,
            }),
            Ok(bus) => {
                let _ = domain.unmap(bus, l.window_len);
                kwarn!("[USB] the {} driver's window is above what the controller reaches", what);
                None
            }
            Err(e) => {
                kwarn!("[USB] the {} driver's window was not mapped for the controller: {:?}", what, e);
                None
            }
        }
    }
}

/// The addresses a door task needs, set once when the driver is armed.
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

    /// The task body: wake the `usb` task whenever the driver rings the kernel
    /// door. A wait is bounded, so a ring that raced the announcement costs
    /// one period and not a stall.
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
                let deadline = azos_drv_sys::timebase::now().saturating_add(azos_syscall::sleep::ms_to_ticks(DOOR_PERIOD_MS));
                let _ = azos_sched::futex::wait(&look, &|| true, expected, Some(deadline));
            }
            view.woke_kernel();
            wake();
        }
    }
}

/// How long the door task sleeps without a ring.
const DOOR_PERIOD_MS: u64 = 1_000;
