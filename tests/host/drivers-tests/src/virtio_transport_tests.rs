// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The bring-up every virtio transport shares, against a carrier that logs its status writes.

use azos_virtio_proto::feature::{ACCESS_PLATFORM, EVENT_IDX, VERSION_1};
use azos_virtio_proto::transport::{Features, Refused, Transport};
use std::cell::{Cell, RefCell};

const ACK: u32 = 1;
const DRIVER: u32 = 2;
const DRIVER_OK: u32 = 4;
const FEATURES_OK: u32 = 8;
const FAILED: u32 = 0x80;

struct Carrier {
    legacy: bool,
    offered: u64,
    /// The device clears FEATURES_OK.
    refuses: bool,
    /// Configuration changes still to come, one per read.
    churn: Cell<u32>,
    status: Cell<u32>,
    writes: RefCell<Vec<u32>>,
    driver: Cell<u64>,
    generation: Cell<u32>,
}

fn carrier(offered: u64) -> Carrier {
    Carrier {
        legacy: false,
        offered,
        refuses: false,
        churn: Cell::new(0),
        status: Cell::new(0),
        writes: RefCell::new(vec![]),
        driver: Cell::new(0),
        generation: Cell::new(0),
    }
}

impl Transport for Carrier {
    fn read_status(&self) -> u32 {
        self.status.get()
    }
    fn write_status(&self, v: u32) {
        self.writes.borrow_mut().push(v);
        self.status.set(if self.refuses { v & !FEATURES_OK } else { v });
    }
    fn device_features(&self, word: u32) -> u32 {
        assert!(word == 0 || !self.legacy, "a legacy device has one feature word");
        (self.offered >> (32 * word)) as u32
    }
    fn set_driver_features(&self, word: u32, bits: u32) {
        self.driver.set(self.driver.get() | u64::from(bits) << (32 * word));
    }
    fn legacy(&self) -> bool {
        self.legacy
    }
    fn generation(&self) -> u32 {
        self.generation.get()
    }
    fn config32(&self, off: u32) -> u32 {
        if self.churn.get() > 0 {
            self.churn.set(self.churn.get() - 1);
            self.generation.set(self.generation.get() + 1);
        }
        self.generation.get() << 8 | off
    }
    fn queue_max(&self, _queue: u32) -> u32 {
        0
    }
    fn start_queue(&self, _queue: u32, _num: u16, _bus: [u64; 3]) -> bool {
        false
    }
    fn notify(&self, _queue: u32) {}
}

#[test]
fn bring_up_follows_the_spec() {
    let c = carrier(VERSION_1 | EVENT_IDX | 0x20);
    assert_eq!(c.handshake(true, EVENT_IDX | 0x200, false), Ok(Features { offered: c.offered, accepted: VERSION_1 | EVENT_IDX }));
    c.driver_ok();
    let steps = [ACK, ACK | DRIVER, ACK | DRIVER | FEATURES_OK, ACK | DRIVER | FEATURES_OK | DRIVER_OK];
    assert_eq!(*c.writes.borrow(), steps);
    assert_eq!(c.driver.get(), VERSION_1 | EVENT_IDX, "what is wanted and offered, and VERSION_1");
}

#[test]
fn refused_features_are_noticed() {
    let c = Carrier { refuses: true, ..carrier(VERSION_1) };
    assert_eq!(c.handshake(true, 0, false), Err(Refused::FeaturesRejected));
    assert_eq!(c.status.get(), FAILED);
}

#[test]
fn iommu_needs_platform_access() {
    let c = carrier(VERSION_1);
    assert_eq!(c.handshake(true, 0, true), Err(Refused::NoPlatformAccess));
    assert_eq!((c.status.get(), c.driver.get()), (FAILED, 0));
    assert!(carrier(VERSION_1).handshake(true, 0, false).is_ok());
    let c = carrier(VERSION_1 | ACCESS_PLATFORM);
    assert_eq!(c.handshake(true, 0, true).map(|f| f.accepted), Ok(VERSION_1 | ACCESS_PLATFORM));
}

#[test]
fn only_modern_or_legacy_pass() {
    assert_eq!(carrier(EVENT_IDX).handshake(true, 0, false), Err(Refused::NotModern));
    let old = Carrier { legacy: true, ..carrier(0x220) };
    assert_eq!(old.handshake(true, 0x200, false).map(|f| f.accepted), Ok(0x200));
    let c = carrier(VERSION_1);
    assert_eq!(c.handshake(false, 0, false), Err(Refused::ResetTimeout));
    assert!(c.writes.borrow().is_empty(), "a device that never stopped is left alone");
}

#[test]
fn config_reads_are_whole() {
    let c = carrier(VERSION_1);
    c.churn.set(3);
    // The reads settle on one generation: both halves are of it.
    let v = c.config64(4).unwrap();
    assert_eq!((v as u32 >> 8, (v >> 40) as u32), (3, 3));
    c.churn.set(u32::MAX);
    assert_eq!(c.config64(0), None, "a device that never holds still does not hang the boot");
}

#[test]
fn stop_waits_for_zero() {
    let c = carrier(VERSION_1);
    c.status.set(ACK);
    let budget = Cell::new(0);
    assert!(c.stop(|us, done| { budget.set(us); done() }));
    assert_eq!((c.status.get(), budget.get()), (0, azos_virtio_proto::RESET_WAIT_US));
    assert!(!c.stop(|_, _| false));
}
