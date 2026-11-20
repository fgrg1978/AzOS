// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel-owned regions a topology row grants a task: `input.events` (the
//! ring the input drivers publish into, whose consumer moves the tail),
//! `input.focus` (the input server's word saying who holds the keyboard, which
//! the drivers read) and `console.screen` (the framebuffer console's screen
//! region, whose reader writes the overlay words), all for reading AND
//! writing; `fs.share` (the names and data the kernel exchanges with a ring-3
//! file server, `azos_fs::endpoint`) and `klog.ack` (the log sink's page, where
//! it says which security records it lost), for reading and writing; and
//! `usb.hid` (the region of the ring-3 USB HID driver, `azos_usb::ring3`), also
//! for reading and writing; and `klog.ring` (the structured kernel log, whose readers keep their own
//! cursors) and `klog.sec` (its security ring alone, the region's last pages)
//! for reading only.
//!
//! Like the introspection regions ([`crate::inspect_region`]): the kernel
//! creates a contiguous memory object at boot and publishes its packed
//! reference here ([`publish`]); a row names it (`MemObj input.events`), the
//! kernel seeds the capability ([`seed_mint`], called from `cap_seed`), and the
//! task finds the `Cap<Shm>` with `SYS_CAP_INFO(Shm, SHM_INPUT_EVENTS |
//! SHM_CONSOLE_SCREEN | SHM_KLOG_RING | ...)` ([`lookup_resource`]). After the map
//! the task's accesses are loads and stores.
//!
//! # Authority
//!
//! Each region has the one set of rights its row must ask for ([`Region::perms`]).
//! The input ring and the screen are exactly `READ|WRITE|MAP` ([`RW`]): a
//! holder reads the region, writes the words its layout leaves to the reader,
//! and maps it. The kernel log is exactly `READ|MAP` ([`VIEW`]): the kernel is
//! the only writer. In both cases `DUP` and `TRANSFER` are refused, so the
//! holder cannot hand the region on. The kernel's writers keep their own copy
//! of every number they index with (see `azos_input_wire::screen`), so what a
//! holder writes into a region can make the screen wrong but not the kernel's
//! memory accesses.

use crate::cap::{ty, CapHandle, CapPerms};
use core::sync::atomic::{AtomicU32, Ordering};

/// No region published.
const NONE: u32 = u32::MAX;
static INPUT_EVENTS: AtomicU32 = AtomicU32::new(NONE);
static INPUT_FOCUS: AtomicU32 = AtomicU32::new(NONE);
static CONSOLE_SCREEN: AtomicU32 = AtomicU32::new(NONE);
static KLOG_RING: AtomicU32 = AtomicU32::new(NONE);
static FS_SHARE: AtomicU32 = AtomicU32::new(NONE);
static KLOG_ACK: AtomicU32 = AtomicU32::new(NONE);
static KLOG_SEC: AtomicU32 = AtomicU32::new(NONE);
static USB_HID: AtomicU32 = AtomicU32::new(NONE);

/// What a row asks for and the capability carries.
pub const RW: CapPerms = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP);

/// What a row for a read-only region asks for and the capability carries.
pub const VIEW: CapPerms = CapPerms::READ.union(CapPerms::MAP);

/// The target of the input event ring's row.
pub const TARGET_INPUT_EVENTS: &str = "input.events";
/// The target of the input focus word's row (the input server's alone).
pub const TARGET_INPUT_FOCUS: &str = "input.focus";
/// The target of the console screen region's row.
pub const TARGET_CONSOLE_SCREEN: &str = "console.screen";
/// The target of the structured kernel log's row.
pub const TARGET_KLOG_RING: &str = "klog.ring";
/// The target of the ring-3 file server's shared region's row.
pub const TARGET_FS_SHARE: &str = "fs.share";
/// The target of the log sink's page (`logd`'s row alone).
pub const TARGET_KLOG_ACK: &str = "klog.ack";
/// The target of the kernel log's security ring alone.
pub const TARGET_KLOG_SEC: &str = "klog.sec";
/// The target reserved for the security telemetry region: no producer, no
/// [`Region`], so a row asking for it is refused until one exists.
pub const TARGET_KLOG_TEL: &str = "klog.tel";
/// The target of the region shared with the ring-3 USB HID driver (its row's alone).
pub const TARGET_USB_HID: &str = "usb.hid";

/// Which region.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Region {
    InputEvents,
    InputFocus,
    ConsoleScreen,
    KlogRing,
    FsShare,
    KlogAck,
    KlogSec,
    UsbHid,
}

impl Region {
    fn slot(self) -> &'static AtomicU32 {
        match self {
            Region::InputEvents => &INPUT_EVENTS,
            Region::InputFocus => &INPUT_FOCUS,
            Region::ConsoleScreen => &CONSOLE_SCREEN,
            Region::KlogRing => &KLOG_RING,
            Region::FsShare => &FS_SHARE,
            Region::KlogAck => &KLOG_ACK,
            Region::KlogSec => &KLOG_SEC,
            Region::UsbHid => &USB_HID,
        }
    }

    /// The rights a row for this region asks for, and the capability carries.
    pub const fn perms(self) -> CapPerms {
        match self {
            Region::InputEvents | Region::InputFocus | Region::ConsoleScreen | Region::FsShare | Region::KlogAck | Region::UsbHid => RW,
            Region::KlogRing | Region::KlogSec => VIEW,
        }
    }

    fn of_target(target: &str) -> Option<Region> {
        match target {
            TARGET_INPUT_EVENTS => Some(Region::InputEvents),
            TARGET_INPUT_FOCUS => Some(Region::InputFocus),
            TARGET_CONSOLE_SCREEN => Some(Region::ConsoleScreen),
            TARGET_KLOG_RING => Some(Region::KlogRing),
            TARGET_FS_SHARE => Some(Region::FsShare),
            TARGET_KLOG_ACK => Some(Region::KlogAck),
            TARGET_KLOG_SEC => Some(Region::KlogSec),
            TARGET_USB_HID => Some(Region::UsbHid),
            _ => None,
        }
    }
}

/// Publish the packed `Cap<Shm>` reference of `region`. Boot, before any task
/// is seeded.
pub fn publish(region: Region, packed: u32) {
    region.slot().store(packed, Ordering::Release);
}

fn published(region: Region) -> Option<u32> {
    let r = region.slot().load(Ordering::Acquire);
    (r != NONE).then_some(r)
}

/// Is `target` one of these regions' names?
pub fn is_target(target: &str) -> bool {
    Region::of_target(target).is_some()
}

/// The topology minter. `None` for another target, a region that is not
/// published, any rights but exactly the region's own ([`Region::perms`]), or
/// a full table.
pub fn seed_mint(tid: u32, target: &str, perms: CapPerms) -> Option<CapHandle> {
    let which = Region::of_target(target)?;
    if perms != which.perms() {
        return None;
    }
    let region = published(which)?;
    crate::cap::objref::grant_packed::<crate::cap::targets::Shm>(tid, perms, region).map(|c| c.raw())
}

/// The minter the kernel installs for every kernel-owned region target
/// (`cap_seed::set_shm_inspect_minter`): the regions of this module, else the
/// introspection regions.
pub fn seed_mint_any(tid: u32, target: &str, perms: CapPerms) -> Option<CapHandle> {
    if is_target(target) {
        seed_mint(tid, target, perms)
    } else {
        crate::inspect_region::seed_mint(tid, target, perms)
    }
}

/// `SYS_CAP_INFO`'s `Shm` resource, translated: a key (`azos_abi::cap::SHM_*`)
/// becomes the published region's index, which is what a `Shm` lookup
/// compares. Any other value, and a key whose region is not published, is
/// returned as given (it then matches nothing: a key is above every pool
/// index).
pub fn lookup_resource(resource: u32) -> u32 {
    use azos_abi::cap::{SHM_CONSOLE_SCREEN, SHM_FS_SHARE, SHM_INPUT_EVENTS, SHM_INPUT_FOCUS, SHM_KLOG_ACK, SHM_KLOG_RING, SHM_KLOG_SEC, SHM_USB_HID};
    let region = match resource {
        SHM_INPUT_EVENTS => Region::InputEvents,
        SHM_INPUT_FOCUS => Region::InputFocus,
        SHM_CONSOLE_SCREEN => Region::ConsoleScreen,
        SHM_KLOG_RING => Region::KlogRing,
        SHM_FS_SHARE => Region::FsShare,
        SHM_KLOG_ACK => Region::KlogAck,
        SHM_KLOG_SEC => Region::KlogSec,
        SHM_USB_HID => Region::UsbHid,
        _ => return resource,
    };
    match published(region) {
        Some(r) => crate::cap::objref::resource_index(ty::SHM, r),
        None => resource,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azos_abi::cap::{SHM_CONSOLE_SCREEN, SHM_INPUT_EVENTS, SHM_INPUT_FOCUS, SHM_KLOG_RING};
    use std::sync::{Mutex, MutexGuard};

    /// The published refs are process-wide statics: one test at a time.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn serial() -> MutexGuard<'static, ()> {
        ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bound(tid: u32) -> u32 {
        azos_sched::shim_bind(tid, tid as usize);
        tid
    }

    fn clear() {
        publish(Region::InputEvents, NONE);
        publish(Region::InputFocus, NONE);
        publish(Region::ConsoleScreen, NONE);
        publish(Region::KlogRing, NONE);
        publish(Region::FsShare, NONE);
        publish(Region::KlogAck, NONE);
        publish(Region::KlogSec, NONE);
        publish(Region::UsbHid, NONE);
    }

    #[test]
    fn an_unpublished_region_is_neither_minted_nor_translated() {
        let _g = serial();
        clear();
        assert!(seed_mint(bound(40), TARGET_INPUT_EVENTS, RW).is_none());
        assert!(seed_mint(40, TARGET_CONSOLE_SCREEN, RW).is_none());
        assert_eq!(lookup_resource(SHM_INPUT_EVENTS), SHM_INPUT_EVENTS);
        assert_eq!(lookup_resource(SHM_CONSOLE_SCREEN), SHM_CONSOLE_SCREEN);
        assert!(seed_mint(40, TARGET_KLOG_RING, VIEW).is_none());
        assert_eq!(lookup_resource(SHM_KLOG_RING), SHM_KLOG_RING);
        assert!(seed_mint(40, TARGET_FS_SHARE, RW).is_none());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_FS_SHARE), azos_abi::cap::SHM_FS_SHARE);
    }

    /// The telemetry name and key are reserved: no row can ask for the target
    /// and the key translates to nothing.
    #[test]
    fn telemetry_target_is_reserved() {
        let _g = serial();
        assert_eq!(TARGET_KLOG_TEL, "klog.tel");
        assert!(!is_target(TARGET_KLOG_TEL));
        assert!(seed_mint(41, TARGET_KLOG_TEL, VIEW).is_none());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_KLOG_TEL), azos_abi::cap::SHM_KLOG_TEL);
    }

    /// The log is granted `READ|MAP` and nothing else: a row that asks to
    /// write it (or for the other regions' rights) is refused, and the other
    /// regions refuse the log's rights.
    #[test]
    fn the_sinks_page_is_read_write_and_its_own() {
        let _g = serial();
        publish(Region::KlogRing, 2);
        publish(Region::KlogAck, 3);
        let tid = bound(43);
        assert!(seed_mint(tid, TARGET_KLOG_ACK, VIEW).is_none(), "the page is written by its holder");
        assert!(seed_mint(tid, TARGET_KLOG_ACK, RW.union(CapPerms::DUP)).is_none());
        assert!(seed_mint(tid, TARGET_KLOG_ACK, RW).is_some());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_KLOG_ACK), crate::cap::objref::resource_index(ty::SHM, 3));
        assert_ne!(lookup_resource(azos_abi::cap::SHM_KLOG_ACK), lookup_resource(SHM_KLOG_RING), "a key names one region");
        clear();
    }

    #[test]
    fn the_kernel_log_is_read_only() {
        let _g = serial();
        publish(Region::InputEvents, 0);
        publish(Region::KlogRing, 2);
        let tid = bound(42);
        for perms in [RW, CapPerms::RW, VIEW.union(CapPerms::WRITE), VIEW.union(CapPerms::DUP), VIEW.union(CapPerms::TRANSFER), CapPerms::READ] {
            assert!(seed_mint(tid, TARGET_KLOG_RING, perms).is_none(), "{perms:?}");
        }
        assert!(seed_mint(tid, TARGET_INPUT_EVENTS, VIEW).is_none(), "the input ring is not a view");
        assert!(seed_mint(tid, TARGET_KLOG_RING, VIEW).is_some());
        assert_eq!(lookup_resource(SHM_KLOG_RING), crate::cap::objref::resource_index(ty::SHM, 2));
        clear();
    }

    /// The security ring alone is a view like the log: `READ|MAP` and nothing
    /// else, under a key of its own that names another region than the log's.
    #[test]
    fn the_security_ring_alone_is_read_only_and_its_own() {
        let _g = serial();
        clear();
        let tid = bound(44);
        assert!(seed_mint(tid, TARGET_KLOG_SEC, VIEW).is_none(), "not published");
        assert_eq!(lookup_resource(azos_abi::cap::SHM_KLOG_SEC), azos_abi::cap::SHM_KLOG_SEC);
        publish(Region::KlogRing, 2);
        publish(Region::KlogSec, 4);
        for perms in [RW, CapPerms::RW, VIEW.union(CapPerms::WRITE), VIEW.union(CapPerms::DUP), VIEW.union(CapPerms::TRANSFER), CapPerms::READ] {
            assert!(seed_mint(tid, TARGET_KLOG_SEC, perms).is_none(), "{perms:?}");
        }
        assert!(seed_mint(tid, TARGET_KLOG_SEC, VIEW).is_some());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_KLOG_SEC), crate::cap::objref::resource_index(ty::SHM, 4));
        assert_ne!(lookup_resource(azos_abi::cap::SHM_KLOG_SEC), lookup_resource(SHM_KLOG_RING), "a key names one region");
        clear();
    }

    #[test]
    fn only_read_write_map_is_granted_and_only_for_a_known_target() {
        let _g = serial();
        publish(Region::InputEvents, 0);
        publish(Region::ConsoleScreen, 1);
        let tid = bound(41);
        for perms in [
            CapPerms::READ.union(CapPerms::MAP),
            CapPerms::RW,
            RW.union(CapPerms::DUP),
            RW.union(CapPerms::TRANSFER),
            CapPerms::WRITE,
        ] {
            assert!(seed_mint(tid, TARGET_INPUT_EVENTS, perms).is_none(), "{perms:?}");
        }
        assert!(seed_mint(tid, "input.", RW).is_none());
        assert!(seed_mint(tid, "inspect.public", RW).is_none());
        assert!(seed_mint(tid, TARGET_INPUT_EVENTS, RW).is_some());
        assert!(seed_mint(tid, TARGET_CONSOLE_SCREEN, RW).is_some());
        // The focus word: unpublished, nothing; published, exactly RW.
        assert!(seed_mint(tid, TARGET_INPUT_FOCUS, RW).is_none());
        publish(Region::InputFocus, 2);
        assert!(seed_mint(tid, TARGET_INPUT_FOCUS, VIEW).is_none());
        assert!(seed_mint(tid, TARGET_INPUT_FOCUS, RW.union(CapPerms::DUP)).is_none());
        assert!(seed_mint(tid, TARGET_INPUT_FOCUS, RW).is_some());
        clear();
    }

    #[test]
    fn a_key_translates_to_the_region_index() {
        let _g = serial();
        publish(Region::InputEvents, 0);
        publish(Region::ConsoleScreen, 1);
        assert_eq!(lookup_resource(SHM_INPUT_EVENTS), crate::cap::objref::resource_index(ty::SHM, 0));
        assert_eq!(lookup_resource(SHM_CONSOLE_SCREEN), crate::cap::objref::resource_index(ty::SHM, 1));
        assert_eq!(lookup_resource(SHM_INPUT_FOCUS), SHM_INPUT_FOCUS, "the focus word is not published here");
        publish(Region::InputFocus, 3);
        assert_eq!(lookup_resource(SHM_INPUT_FOCUS), crate::cap::objref::resource_index(ty::SHM, 3));
        assert_ne!(lookup_resource(SHM_INPUT_FOCUS), lookup_resource(SHM_INPUT_EVENTS), "a region of its own");
        assert_eq!(lookup_resource(3), 3, "any other value stays");
        clear();
    }
}
