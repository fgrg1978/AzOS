// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel-owned MemObjs a topology row grants. Rights are exactly [`Region::perms`]: `DUP` and `TRANSFER` are refused.
//! What a holder writes can make the screen wrong. Kernel writers keep their own index copies, so it cannot change a kernel access.

use crate::cap::{ty, CapHandle, CapPerms};
use crate::memobj::{memobj_create_kernel, MemSpec};
use azos_bytepipe::SharedMap;
use core::sync::atomic::{AtomicU32, Ordering};

/// A kernel object that is never released, as the kernel maps it.
#[derive(Clone, Copy, Debug)]
pub struct Kept {
    pub obj: u32,
    pub phys: usize,
    pub map: SharedMap<'static>,
}

/// The whole pages that hold `bytes`, zeroed ([`memobj_create_kernel`]).
pub fn create(bytes: usize, spec: &MemSpec) -> Option<Kept> {
    let pages = bytes.div_ceil(azos_arch::PAGE_SIZE);
    let (obj, phys) = memobj_create_kernel(pages, spec)?;
    // SAFETY: one run of frames made here, which nothing gives back, and its first use. Whoever is granted the object maps it
    // for the layout the creator makes of this.
    let map = unsafe { SharedMap::from_mapping(azos_mm::addr::phys_to_virt(phys), pages * azos_arch::PAGE_SIZE) }?;
    Some(Kept { obj, phys, map })
}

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
static ACPI_TABLES: AtomicU32 = AtomicU32::new(NONE);
static ACPI_ANSWERS: AtomicU32 = AtomicU32::new(NONE);

pub const RW: CapPerms = CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP);

pub const VIEW: CapPerms = CapPerms::READ.union(CapPerms::MAP);

pub const TARGET_INPUT_EVENTS: &str = "input.events";
pub const TARGET_INPUT_FOCUS: &str = "input.focus";
pub const TARGET_CONSOLE_SCREEN: &str = "console.screen";
pub const TARGET_KLOG_RING: &str = "klog.ring";
pub const TARGET_FS_SHARE: &str = "fs.share";
pub const TARGET_KLOG_ACK: &str = "klog.ack";
pub const TARGET_KLOG_SEC: &str = "klog.sec";
/// No producer and no [`Region`], so a row asking for it is refused until one exists.
pub const TARGET_KLOG_TEL: &str = "klog.tel";
pub const TARGET_USB_HID: &str = "usb.hid";
pub const TARGET_ACPI_TABLES: &str = "acpi.tables";
pub const TARGET_ACPI_ANSWERS: &str = "acpi.answers";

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
    AcpiTables,
    AcpiAnswers,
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
            Region::AcpiTables => &ACPI_TABLES,
            Region::AcpiAnswers => &ACPI_ANSWERS,
        }
    }

    pub const fn perms(self) -> CapPerms {
        match self {
            Region::InputEvents | Region::InputFocus | Region::ConsoleScreen | Region::FsShare | Region::KlogAck | Region::UsbHid | Region::AcpiAnswers => RW,
            Region::KlogRing | Region::KlogSec | Region::AcpiTables => VIEW,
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
            TARGET_ACPI_TABLES => Some(Region::AcpiTables),
            TARGET_ACPI_ANSWERS => Some(Region::AcpiAnswers),
            _ => None,
        }
    }
}

/// Boot, before any task is seeded.
pub fn publish(region: Region, packed: u32) {
    region.slot().store(packed, Ordering::Release);
}

fn published(region: Region) -> Option<u32> {
    let r = region.slot().load(Ordering::Acquire);
    (r != NONE).then_some(r)
}

pub fn is_target(target: &str) -> bool {
    Region::of_target(target).is_some()
}

/// `None` for another target, an unpublished region, rights other than [`Region::perms`], or a full table.
pub fn seed_mint(tid: u32, target: &str, perms: CapPerms) -> Option<CapHandle> {
    let which = Region::of_target(target)?;
    if perms != which.perms() {
        return None;
    }
    let region = published(which)?;
    crate::cap::objref::grant_packed::<crate::cap::targets::Shm>(tid, perms, region).map(|c| c.raw())
}

/// This module's regions, otherwise the introspection regions.
pub fn seed_mint_any(tid: u32, target: &str, perms: CapPerms) -> Option<CapHandle> {
    if is_target(target) {
        seed_mint(tid, target, perms)
    } else {
        crate::inspect_region::seed_mint(tid, target, perms)
    }
}

/// An `SHM_*` key becomes the published region's index. Anything else, including an unpublished key, is returned unchanged.
pub fn lookup_resource(resource: u32) -> u32 {
    use azos_abi::cap::{SHM_ACPI_ANSWERS, SHM_ACPI_TABLES, SHM_CONSOLE_SCREEN, SHM_FS_SHARE, SHM_INPUT_EVENTS, SHM_INPUT_FOCUS, SHM_KLOG_ACK, SHM_KLOG_RING, SHM_KLOG_SEC, SHM_USB_CLASS};
    let region = match resource {
        SHM_INPUT_EVENTS => Region::InputEvents,
        SHM_INPUT_FOCUS => Region::InputFocus,
        SHM_CONSOLE_SCREEN => Region::ConsoleScreen,
        SHM_KLOG_RING => Region::KlogRing,
        SHM_FS_SHARE => Region::FsShare,
        SHM_KLOG_ACK => Region::KlogAck,
        SHM_KLOG_SEC => Region::KlogSec,
        SHM_USB_CLASS => Region::UsbHid,
        SHM_ACPI_TABLES => Region::AcpiTables,
        SHM_ACPI_ANSWERS => Region::AcpiAnswers,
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
        publish(Region::AcpiTables, NONE);
        publish(Region::AcpiAnswers, NONE);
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

    #[test]
    fn telemetry_target_is_reserved() {
        let _g = serial();
        assert_eq!(TARGET_KLOG_TEL, "klog.tel");
        assert!(!is_target(TARGET_KLOG_TEL));
        assert!(seed_mint(41, TARGET_KLOG_TEL, VIEW).is_none());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_KLOG_TEL), azos_abi::cap::SHM_KLOG_TEL);
    }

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

    #[test]
    fn acpi_tables_are_read_only() {
        let _g = serial();
        clear();
        let tid = bound(45);
        assert!(seed_mint(tid, TARGET_ACPI_TABLES, VIEW).is_none(), "not published");
        publish(Region::AcpiTables, 5);
        for perms in [RW, CapPerms::RW, VIEW.union(CapPerms::DUP), VIEW.union(CapPerms::TRANSFER)] {
            assert!(seed_mint(tid, TARGET_ACPI_TABLES, perms).is_none(), "{perms:?}");
        }
        assert!(seed_mint(tid, TARGET_ACPI_TABLES, VIEW).is_some());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_ACPI_TABLES), crate::cap::objref::resource_index(ty::SHM, 5));
        clear();
    }

    #[test]
    fn acpi_answers_are_shared_whole() {
        let _g = serial();
        clear();
        publish(Region::AcpiAnswers, 6);
        let tid = bound(46);
        for perms in [VIEW, RW.union(CapPerms::DUP), RW.union(CapPerms::TRANSFER)] {
            assert!(seed_mint(tid, TARGET_ACPI_ANSWERS, perms).is_none(), "{perms:?}");
        }
        assert!(seed_mint(tid, TARGET_ACPI_ANSWERS, RW).is_some());
        assert_eq!(lookup_resource(azos_abi::cap::SHM_ACPI_ANSWERS), crate::cap::objref::resource_index(ty::SHM, 6));
        clear();
    }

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
