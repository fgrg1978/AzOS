// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The disk of a USB stick (crates/drivers/usb-msc/src/usb_msc.rs), driven as the `usb` task drives it, over the xHCI mock of tests/host/usb-tests: another
//! medium with the name and the size of the one before it.
//!
//! Mutants: `usb-msc-detach-same-medium`, `usb-msc-any-medium-claimed`, `usb-msc-any-medium-still`, `usb-msc-any-medium-started`, `usb-msc-accepts-unreported`,
//! `usb-msc-unused-flushed`, `usb-msc-unused-unanswered`.

use azos_devif::block::OWNER_KERNEL;
use azos_drv_api::block::{Claim, HwCmd, HwDone, HwOp, HwQueue, HwStatus, HW_TAGS_MAX};
use azos_scsi::bbb::{Cbw, Csw, CSW_STATUS_FAIL, CSW_STATUS_OK, REQ_BULK_ONLY_RESET, REQ_GET_MAX_LUN};
use azos_scsi::target::{SCSI_OP_INQUIRY, SCSI_OP_READ_CAPACITY_10, SCSI_OP_REQUEST_SENSE, SCSI_OP_SYNCHRONIZE_CACHE_10, SCSI_OP_TEST_UNIT_READY, SCSI_OP_WRITE_10};
use azos_usb::class::msc::Msc;
use azos_usb::class::{Registry, UsbClassDirect};
use azos_usb::hw::Clock;
use azos_usb_tests::devices::{config_desc, device_desc, ep, iface, string_desc, DevRef, MockDev};
use azos_usb_tests::harness::Rig;
use azos_usb_tests::mock::{Hw, SendClock, SendMem};

use crate::usb_msc::{Event, UsbDisk};

type Disk = UsbDisk<'static, SendMem, SendClock>;

const SECTOR: usize = 512;
const SECTORS: usize = 64;
const TURNS: u32 = 5_000;

/// Every one of them says the same serial number.
fn plug() -> DevRef {
    let mut desc = device_desc(0x0210, 0, 0, 0, 64, 0x0951, 0x1666, 1, 2);
    // iSerialNumber.
    desc[16] = 3;
    let config = config_desc(1, &[iface(0, 8, 6, 0x50, vec![ep(0x81, 2, 512, 0), ep(0x02, 2, 512, 0)])]);
    let mut d = MockDev::new(3, desc, config);
    d.strings = vec![string_desc("Maker"), string_desc("Reader"), string_desc("0123456789ABCDEF")];
    d.canned = vec![(0x21, REQ_BULK_ONLY_RESET, vec![]), (0xA1, REQ_GET_MAX_LUN, vec![0])];
    d.into_ref()
}

/// What answers behind the bulk pipes.
struct Stick {
    medium: Vec<u8>,
    /// The next command is told that the medium may have changed.
    changed: bool,
    sense: (u8, u8),
    /// The write whose data comes next: its tag, and where it goes unless it is refused.
    writing: Option<(u32, Option<usize>)>,
    seen: usize,
    /// It answers no command.
    mute: bool,
    flushes: usize,
}

impl Stick {
    fn new() -> Stick {
        Stick { medium: vec![0; SECTORS * SECTOR], changed: false, sense: (0, 0), writing: None, seen: 0, mute: false, flushes: 0 }
    }

    fn swap_card(&mut self) {
        (self.medium, self.changed) = (vec![0; SECTORS * SECTOR], true);
    }

    fn step(&mut self, hw: &Hw, dev: &DevRef) {
        let new: Vec<Vec<u8>> = dev.borrow().out_log[self.seen..].iter().map(|(_, data)| data.clone()).collect();
        self.seen += new.len();
        if self.mute {
            return;
        }
        for data in new {
            match self.writing.take() {
                Some((tag, Some(at))) => {
                    self.medium[at..at + data.len()].copy_from_slice(&data);
                    end(hw, dev, tag, 0, CSW_STATUS_OK);
                }
                Some((tag, None)) => end(hw, dev, tag, 0, CSW_STATUS_FAIL),
                None => self.command(hw, dev, &Cbw::parse(&data).expect("a CBW")),
            }
        }
    }

    fn command(&mut self, hw: &Hw, dev: &DevRef, cbw: &Cbw) {
        let op = cbw.cdb[0];
        self.flushes += (op == SCSI_OP_SYNCHRONIZE_CACHE_10) as usize;
        let refused = !matches!(op, SCSI_OP_INQUIRY | SCSI_OP_REQUEST_SENSE) && std::mem::take(&mut self.changed);
        if refused {
            self.sense = (6, 0x28);
        }
        let status = if refused { CSW_STATUS_FAIL } else { CSW_STATUS_OK };
        match op {
            SCSI_OP_WRITE_10 => {
                let lba = u32::from_be_bytes(cbw.cdb[2..6].try_into().unwrap()) as usize;
                self.writing = Some((cbw.tag, (!refused).then_some(lba * SECTOR)));
            }
            SCSI_OP_TEST_UNIT_READY | SCSI_OP_SYNCHRONIZE_CACHE_10 => end(hw, dev, cbw.tag, 0, status),
            SCSI_OP_INQUIRY => {
                let mut d = [b' '; 36];
                d[..8].copy_from_slice(&[0, 0x80, 0, 0, 31, 0, 0, 0]);
                answer(hw, dev, cbw, &d);
            }
            SCSI_OP_READ_CAPACITY_10 => {
                let last = (self.medium.len() / SECTOR - 1) as u32;
                answer(hw, dev, cbw, &[last.to_be_bytes(), (SECTOR as u32).to_be_bytes()].concat());
            }
            SCSI_OP_REQUEST_SENSE => {
                let mut d = [0; 18];
                (d[0], d[2], d[7], d[12]) = (0x70, self.sense.0, 10, self.sense.1);
                self.sense = (0, 0);
                answer(hw, dev, cbw, &d);
            }
            op => panic!("command {op:#x}"),
        }
    }
}

fn answer(hw: &Hw, dev: &DevRef, cbw: &Cbw, data: &[u8]) {
    let n = data.len().min(cbw.data_transfer_len as usize);
    hw.inject_in(dev, 1, &data[..n]);
    end(hw, dev, cbw.tag, cbw.data_transfer_len - n as u32, CSW_STATUS_OK);
}

fn end(hw: &Hw, dev: &DevRef, tag: u32, residue: u32, status: u8) {
    hw.inject_in(dev, 1, &Csw::new(tag, residue, status).encode());
}

struct Bench {
    rig: Rig,
    disk: &'static Disk,
    dev: DevRef,
    stick: Stick,
    /// Off: the disk is served and the `usb` task has not looked at it.
    looks: bool,
}

impl Bench {
    fn new() -> Bench {
        let rig = Rig::new();
        let mut msc = Msc::new(SendMem(rig.hw.mem()), SendClock(rig.hw.clock()), &rig.rings[..]);
        msc.set_medium_change(true);
        let disk: &'static Disk = UsbDisk::init(Box::leak(Box::new_uninit()), msc);
        let mut b = Bench { rig, disk, dev: plug(), stick: Stick::new(), looks: true };
        b.rig.hw.attach_root(1, b.dev.clone());
        b.until_ready();
        b
    }

    /// One millisecond of everything.
    fn turn(&mut self) -> Event {
        let mut class = UsbClassDirect(self.disk.class());
        let mut reg = Registry::new();
        reg.register(0, Disk::rule(), &mut class).unwrap();
        self.rig.usb.service(&mut reg);
        drop(reg);
        let event = if self.looks { self.disk.drive(&mut self.rig.usb) } else { Event::None };
        self.stick.step(&self.rig.hw, &self.dev);
        self.rig.hw.clock().delay_us(1_000);
        event
    }

    fn until_ready(&mut self) {
        assert!((0..TURNS).any(|_| matches!(self.turn(), Event::Ready | Event::Swapped)), "no disk came");
    }

    fn reap(&self) -> Option<HwStatus> {
        let mut done = [HwDone { tag: 0, status: HwStatus::Io, again: false }; HW_TAGS_MAX];
        (self.disk.reap(&mut done) > 0).then_some(done[0].status)
    }

    fn start(&self, tag: u8, byte: u8) -> Result<(), ()> {
        self.disk.start(tag, &HwCmd { op: HwOp::Write, lba: 0, sectors: 1, fua: false, segs: &[&[byte; SECTOR]] })
    }

    /// Fill sector 0. `None`: the disk takes no command.
    fn write(&mut self, byte: u8) -> Option<HwStatus> {
        let Claim::Tag(tag) = self.disk.claim() else { return None };
        self.start(tag, byte).unwrap();
        for _ in 0..TURNS {
            if let Some(s) = self.reap() {
                self.disk.release(tag);
                return Some(s);
            }
            self.turn();
        }
        panic!("the write never ended");
    }

    fn holds(&self, byte: u8) -> bool {
        self.stick.medium[..SECTOR].iter().all(|b| *b == byte)
    }
}

/// The card is changed and the reader stays: nobody hears of it until a command is refused, and then the disk is ready again under the same name.
#[test]
fn swapped_card_is_another_disk() {
    let mut b = Bench::new();
    let name = b.disk.name().expect("a serial number");
    assert_eq!(b.disk.claim(), Claim::Dead, "a command before the disk is in use");
    assert!(!b.disk.still(&name));
    assert!(b.disk.accept());
    assert!(b.disk.still(&name));
    assert_eq!(b.write(1), Some(HwStatus::Ok));
    assert!(b.holds(1));

    b.stick.swap_card();
    b.looks = false;
    assert_eq!(b.write(2), Some(HwStatus::Io), "the command that finds the new card");
    assert!((0..TURNS).any(|_| {
        b.reap();
        b.turn();
        b.disk.ready()
    }));
    assert!(!b.disk.accept(), "a card nobody was told of");
    b.looks = true;
    assert_eq!(b.turn(), Event::Swapped);

    assert_eq!((b.disk.name(), b.disk.caps().sectors), (Some(name), SECTORS as u64), "the premise: nothing else tells them apart");
    assert!(!b.disk.still(&name), "the new card is taken for the old one");
    assert_eq!(b.write(2), None);
    assert!(b.holds(0), "the new card was written");
    assert!(b.disk.accept());
    assert!(b.disk.still(&name));
    assert_eq!(b.write(3), Some(HwStatus::Ok));
    assert!(b.holds(3));
}

/// The stick is pulled out and one of the same serial number and size is put in the same port.
#[test]
fn like_stick_is_another_disk() {
    let mut b = Bench::new();
    let name = b.disk.name().expect("a serial number");
    assert!(b.disk.accept());
    let Claim::Tag(early) = b.disk.claim() else { panic!("no command slot") };

    b.rig.hw.detach_root(1);
    for _ in 0..200 {
        b.turn();
    }
    (b.dev, b.stick) = (plug(), Stick::new());
    b.rig.hw.attach_root(1, b.dev.clone());
    b.until_ready();

    assert_eq!((b.disk.name(), b.disk.caps().sectors), (Some(name), SECTORS as u64), "the premise: nothing else tells them apart");
    assert!(!b.disk.still(&name), "the new stick is taken for the old one");
    assert!(b.start(early, 2).is_err(), "a command claimed for the old stick");
    b.disk.release(early);
    assert_eq!(b.write(2), None);
    assert!(b.holds(0), "the new stick was written");
    assert!(b.disk.accept());
    assert!(b.disk.still(&name));
    assert_eq!(b.write(3), Some(HwStatus::Ok));
    assert!(b.holds(3));
}

/// The power goes off with a stick that nobody took into use: it is not flushed. One in use is.
#[test]
fn unused_disk_is_not_flushed() {
    let mut b = Bench::new();
    assert!(b.disk.ready());
    assert!(b.disk.start_flush(OWNER_KERNEL).is_none(), "a flush that can only fail");
    assert!(b.disk.accept());
    assert!(matches!(b.disk.start_flush(OWNER_KERNEL), Some(Ok(_))));
    assert!((0..TURNS).any(|_| {
        b.turn();
        b.stick.flushes == 1
    }));
}

/// Of two disks that stop answering, only the one in use may have lost writes.
#[test]
fn unused_disk_lost_no_writes() {
    const LONG: u32 = 4 * azos_limits::USB_MSC_TIMEOUT_MS as u32;
    let mut b = Bench::new();
    assert!(b.disk.accept());
    b.stick.swap_card();
    assert_eq!(b.write(1), Some(HwStatus::Io), "the command that finds the new card");
    b.stick.mute = true;
    // Told of it, the driver does not have the device reset.
    b.disk.last_call();
    assert!((0..LONG).any(|_| {
        b.turn();
        b.disk.rests_until_us() == Some(u64::MAX)
    }));
    assert!(!b.disk.ready(), "the premise: the new card was given up");
    assert!(b.disk.unanswered().is_none(), "writes lost on a card nobody used");

    let mut b = Bench::new();
    assert!(b.disk.accept());
    b.stick.mute = true;
    let Claim::Tag(tag) = b.disk.claim() else { panic!("no command slot") };
    b.start(tag, 1).unwrap();
    b.disk.last_call();
    assert!((0..LONG).any(|_| {
        b.turn();
        b.disk.unanswered().is_some()
    }));
}
