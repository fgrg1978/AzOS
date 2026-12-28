// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB Attached SCSI (`azos_usb::class::msc::uas`) against a fake drive with a Bulk-Only setting and an attached one.

use azos_scsi::initiator::INQUIRY_LEN;
use azos_scsi::target::{
    Sense, SCSI_OP_INQUIRY, SCSI_OP_READ_10, SCSI_OP_READ_CAPACITY_10, SCSI_OP_REQUEST_SENSE, SCSI_OP_SYNCHRONIZE_CACHE_10,
    SCSI_OP_TEST_UNIT_READY, SCSI_OP_WRITE_10,
};
use azos_usb::admit::{Admission, On, Row};
use azos_usb::class::msc::{Fail, IoStatus, Msc, State, Take};
use azos_usb::class::{Registry, UsbClassDirect};
use azos_usb::hw::Clock;

use crate::devices::*;
use crate::harness::Rig;
use crate::mock::{Config, MockClock, MockMem};
use crate::msc::Stick;

type Driver = Msc<'static, MockMem, MockClock>;

const TAGS: u8 = if azos_limits::USB_STORAGE_UAS_TAGS as usize <= azos_usb::PIPE_DEPTH { azos_limits::USB_STORAGE_UAS_TAGS as u8 } else { azos_usb::PIPE_DEPTH as u8 };
const SECTOR: usize = 512;
const COMMAND_EP: u8 = 4;
const REPORT_LUNS: u8 = 0xA0;
const TIMEOUT_MS: u32 = azos_limits::USB_MSC_TIMEOUT_MS as u32;

struct Drive {
    /// The medium, and what answers once the host is on the Bulk-Only setting.
    stick: Stick,
    /// Its further units: number, INQUIRY device type, medium. Unit 0 is `stick`, of type `first_type`.
    more: Vec<(u8, u8, Vec<u8>)>,
    first_type: u8,
    /// INQUIRY says that the medium of every unit can be changed.
    removable: bool,
    /// Commands not answered yet: stream, unit, CDB. They are answered newest first.
    held: Vec<(u16, u8, [u8; 16])>,
    /// Nothing is answered while fewer are held.
    gather: usize,
    ops: Vec<u8>,
    /// The next command with this opcode ends with this status and sense, and moves no data.
    refuse: Vec<(u8, u8, Option<Sense>)>,
    mute: bool,
    /// The next answer names this tag, whatever command it is for.
    names: Option<u16>,
}

impl Drive {
    fn new() -> Drive {
        Drive { stick: Stick::new(), more: Vec::new(), first_type: 0, removable: false, held: Vec::new(), gather: 1, ops: Vec::new(), refuse: Vec::new(), mute: false, names: None }
    }

    fn step(&mut self, hw: &crate::mock::Hw, dev: &DevRef) {
        let sent: Vec<(u8, Vec<u8>)> = {
            let mut d = dev.borrow_mut();
            let (commands, rest) = std::mem::take(&mut d.out_log).into_iter().partition(|(ep, _)| *ep == COMMAND_EP);
            d.out_log = rest;
            commands
        };
        for (_, iu) in sent {
            let lun = iu[9];
            assert_eq!((iu.len(), iu[0], &iu[4..9], &iu[10..16]), (32, 1, &[0u8; 5][..], &[0u8; 6][..]), "a COMMAND IU");
            assert!(lun == 0 || self.more.iter().any(|u| u.0 == lun), "there is no unit {lun}");
            self.held.push((u16::from_be_bytes([iu[2], iu[3]]), lun, iu[16..32].try_into().unwrap()));
        }
        if !self.mute && self.held.len() >= self.gather {
            while let Some((tag, lun, cdb)) = self.held.pop() {
                self.run(hw, dev, tag, lun, &cdb);
            }
        }
        self.stick.step(hw, dev);
    }

    fn answer(&mut self, hw: &crate::mock::Hw, dev: &DevRef, tag: u16, status: u8, sense: Option<Sense>) {
        let mut iu = vec![3, 0];
        iu.extend(self.names.take().unwrap_or(tag).to_be_bytes());
        iu.extend([0, 0, status, 0, 0, 0, 0, 0, 0, 0]);
        let data = sense.map_or(Vec::new(), |s| {
            let mut d = vec![0u8; 18];
            (d[0], d[2], d[7], d[12], d[13]) = (0x70, s.key, 10, s.asc, s.ascq);
            d
        });
        iu.extend((data.len() as u16).to_be_bytes());
        iu.extend(data);
        hw.inject_stream(dev, 3, tag, &iu);
    }

    fn run(&mut self, hw: &crate::mock::Hw, dev: &DevRef, tag: u16, lun: u8, cdb: &[u8; 16]) {
        let op = cdb[0];
        self.ops.push(op);
        if let Some(i) = self.refuse.iter().position(|r| r.0 == op) {
            let (_, status, sense) = self.refuse.remove(i);
            return self.answer(hw, dev, tag, status, sense);
        }
        let at = u32::from_be_bytes(cdb[2..6].try_into().unwrap()) as usize * SECTOR;
        let len = u16::from_be_bytes([cdb[7], cdb[8]]) as usize * SECTOR;
        let luns: Vec<u8> = self.more.iter().map(|u| u.0).collect();
        let (kind, store) = match self.more.iter_mut().find(|u| u.0 == lun) {
            Some((_, kind, store)) => (*kind, store),
            None => (self.first_type, &mut self.stick.store),
        };
        let data = match op {
            REPORT_LUNS => {
                let mut d = (8 * (luns.len() as u32 + 1)).to_be_bytes().to_vec();
                d.extend([0; 12]);
                luns.iter().for_each(|&l| d.extend([0, l, 0, 0, 0, 0, 0, 0]));
                d
            }
            SCSI_OP_INQUIRY => {
                let mut d = vec![0u8; INQUIRY_LEN];
                (d[0], d[1]) = (kind, if self.removable { 0x80 } else { 0 });
                d[8..32].copy_from_slice(b"ATTACHEDDisk            ");
                d
            }
            SCSI_OP_READ_CAPACITY_10 => {
                let mut d = (store.len() as u32 / 512 - 1).to_be_bytes().to_vec();
                d.extend(512u32.to_be_bytes());
                d
            }
            SCSI_OP_READ_10 => store[at..at + len].to_vec(),
            SCSI_OP_WRITE_10 => {
                let mut d = dev.borrow_mut();
                let i = d.stream_out.iter().position(|(ep, s, _)| (*ep, *s) == (2, tag)).expect("the data went first, on the command's stream");
                store[at..at + len].copy_from_slice(&d.stream_out.remove(i).2);
                Vec::new()
            }
            SCSI_OP_TEST_UNIT_READY | SCSI_OP_SYNCHRONIZE_CACHE_10 => Vec::new(),
            op => panic!("opcode {op:#x}"),
        };
        if !data.is_empty() {
            hw.inject_stream(dev, 1, tag, &data);
        }
        self.answer(hw, dev, tag, 0, None);
    }
}

struct Bench {
    rig: Rig,
    msc: UsbClassDirect<Driver>,
    dev: DevRef,
    drive: Drive,
}

impl Bench {
    fn new(dev: DevRef) -> Bench {
        Bench::with(Config::default(), dev, true)
    }

    fn with(cfg: Config, dev: DevRef, attached: bool) -> Bench {
        Bench::over(Rig::with(cfg), dev, attached)
    }

    fn over(rig: Rig, dev: DevRef, attached: bool) -> Bench {
        Bench::of(rig, dev, attached, Drive::new())
    }

    fn of(mut rig: Rig, dev: DevRef, attached: bool, drive: Drive) -> Bench {
        rig.usb.set_fault_ban(true);
        let mut msc = UsbClassDirect(Msc::new(rig.hw.mem(), rig.hw.clock(), &rig.rings[..]));
        msc.0.allow_attached(attached);
        rig.hw.attach_root(1, dev.clone());
        let mut b = Bench { rig, msc, dev, drive };
        b.until(|b| matches!(b.msc.0.state(), State::Ready | State::Failed(_)), 3000);
        b
    }

    fn turn(&mut self) {
        let mut reg = Registry::new();
        reg.register(0, Driver::rule(), &mut self.msc).unwrap();
        self.rig.usb.service(&mut reg);
        drop(reg);
        if let Some(c) = self.msc.0.session_wanted() {
            let mut s = self.rig.usb.session(c);
            self.msc.0.open(&mut s);
        }
        self.msc.0.service();
        if let Some(c) = self.msc.0.strike_owed() {
            let _ = self.rig.usb.start_over(c);
        }
        self.drive.step(&self.rig.hw, &self.dev);
        self.rig.hw.clock().delay_us(1_000);
    }

    fn until(&mut self, mut done: impl FnMut(&mut Bench) -> bool, max_turns: u32) -> bool {
        for _ in 0..max_turns {
            if done(self) {
                return true;
            }
            self.turn();
        }
        done(self)
    }

    /// Start a read of one sector at each of `lbas`, each on the next slot.
    fn start(&mut self, lbas: &[u64]) {
        for (i, &lba) in lbas.iter().enumerate() {
            assert_eq!(self.msc.0.take(), Take::Granted(i as u8));
            self.msc.0.start_read(i as u8, lba, 1).expect("started");
        }
    }

    /// The outcome of the first `n` slots, in the order they came.
    fn finish(&mut self, n: usize, max_turns: u32) -> Vec<(u8, IoStatus)> {
        let mut got = Vec::new();
        self.until(
            |b| {
                got.extend(std::iter::from_fn(|| b.msc.0.reap()));
                got.len() == n
            },
            max_turns,
        );
        got
    }

    fn holds(&mut self, slot: u8, lba: usize) -> bool {
        let mut d = [0u8; SECTOR];
        self.msc.0.copy_out(slot, 0, &mut d);
        self.msc.0.release(slot);
        d == self.drive.stick.store[lba * SECTOR..(lba + 1) * SECTOR]
    }

    /// Settings of interface 0 the host selected.
    fn settings(&self) -> Vec<u8> {
        self.dev.borrow().requests.iter().filter(|(s, _)| s[..2] == [0x01, 11]).map(|(s, _)| s[2]).collect()
    }
}

#[test]
fn attached_drive_takes_several_commands() {
    let mut b = Bench::new(uas_drive(true, 4));
    assert_eq!((b.msc.0.state(), b.msc.0.queue(), b.settings()), (State::Ready, TAGS, vec![1]));
    let lbas: Vec<u64> = (0..TAGS as u64).map(|i| 3 * i + 1).collect();
    b.drive.gather = TAGS as usize;
    b.start(&lbas);
    assert_eq!(b.msc.0.take(), Take::Busy);
    let got = b.finish(TAGS as usize, 100);
    // The last one asked was answered first, all in one turn: told by slot, and each slot has its own sector.
    assert_eq!(got, (0..TAGS).map(|i| (i, IoStatus::Ok)).collect::<Vec<_>>());
    for (i, lba) in lbas.iter().enumerate() {
        assert!(b.holds(i as u8, *lba as usize), "slot {i}");
    }
    assert_eq!(b.rig.hw.fault(), None);
}

#[test]
fn attached_write_reaches_the_medium() {
    let mut b = Bench::with(Config { noncoherent: true, ..Config::default() }, uas_drive(true, 4), true);
    let data: Vec<u8> = (0..2 * SECTOR).map(|i| (i / 7) as u8).collect();
    assert_eq!(b.msc.0.take(), Take::Granted(0));
    b.msc.0.start_write(0, 9, 2, true, &[&data]).unwrap();
    assert_eq!(b.finish(1, 100), [(0, IoStatus::Ok)]);
    assert_eq!(b.drive.stick.store[9 * SECTOR..11 * SECTOR], data);
    assert_eq!(b.drive.ops[b.drive.ops.len() - 2..], [SCSI_OP_WRITE_10, SCSI_OP_SYNCHRONIZE_CACHE_10]);
    assert_eq!(b.rig.hw.fault(), None);
}

/// The drive sends no data for the command it fails, so the transfer queued for it would wait for ever.
#[test]
fn failed_command_ends_alone() {
    let mut b = Bench::new(uas_drive(true, 4));
    b.start(&[5, 6]);
    b.drive.refuse = vec![(SCSI_OP_READ_10, 2, Some(Sense { key: 3, asc: 0x11, ascq: 0 }))];
    b.drive.gather = 2;
    assert_eq!(b.finish(2, 100), [(0, IoStatus::Ok), (1, IoStatus::Medium)]);
    assert!(b.holds(0, 5));
    b.msc.0.release(1);
    b.drive.gather = 1;
    // Both lanes go on, on the same streams.
    b.start(&[7, 8]);
    assert_eq!(b.finish(2, 100).len(), 2);
    assert!(b.holds(0, 7) && b.holds(1, 8));
    assert!(!b.drive.ops.contains(&SCSI_OP_REQUEST_SENSE), "the answer had the sense data");
    assert_eq!((b.msc.0.left_uas(), b.rig.hw.fault()), (None, None));
}

#[test]
fn full_drive_is_asked_again() {
    let mut b = Bench::new(uas_drive(true, 4));
    b.drive.refuse = vec![(SCSI_OP_READ_10, 0x28, None), (SCSI_OP_READ_10, 0x08, None)];
    b.start(&[5]);
    assert_eq!(b.finish(1, 1000), [(0, IoStatus::Ok)]);
    assert!(b.holds(0, 5));
    assert_eq!(b.msc.0.left_uas(), None);
}

/// A bridge that stops answering. What it held runs again over Bulk-Only, and nobody loses a disk.
#[test]
fn falls_back_to_bulk_only() {
    let mut b = Bench::new(uas_drive(true, 4));
    b.drive.mute = true;
    b.start(&[5, 6, 7]);
    let mut got = b.finish(3, 2 * TIMEOUT_MS);
    got.sort_by_key(|g| g.0);
    assert_eq!(got, [(0, IoStatus::Ok), (1, IoStatus::Ok), (2, IoStatus::Ok)]);
    assert!(b.holds(0, 5) && b.holds(1, 6) && b.holds(2, 7));
    assert_eq!((b.msc.0.state(), b.msc.0.queue(), b.msc.0.left_uas()), (State::Ready, 1, Some(Fail::Timeout)));
    assert_eq!(b.settings(), [1, 0]);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
    assert_eq!(b.rig.hw.fault(), None);
}

#[test]
fn attached_only_drive_is_reset() {
    let mut b = Bench::new(uas_drive(false, 4));
    assert_eq!((b.msc.0.state(), b.msc.0.queue(), b.settings()), (State::Ready, TAGS, vec![]));
    b.drive.mute = true;
    b.start(&[5]);
    assert_eq!(b.finish(1, 2 * TIMEOUT_MS), [(0, IoStatus::Io)]);
    assert_eq!(b.msc.0.state(), State::Failed(Fail::Timeout));
    b.until(|b| b.rig.usb.stats().misbehaved == 1, 10);
    assert_eq!(b.rig.usb.stats().misbehaved, 1);
}

#[test]
fn answer_for_another_ends_none() {
    let mut b = Bench::new(uas_drive(true, 4));
    b.drive.gather = 3;
    b.start(&[5, 6]);
    b.until(|b| b.drive.held.len() == 2, 10);
    // The answer to the second command comes on its own stream and names the first.
    b.drive.names = Some(1);
    let (tag, lun, cdb) = b.drive.held.pop().unwrap();
    b.drive.run(&b.rig.hw, &b.dev, tag, lun, &cdb);
    assert!(b.finish(2, 100).is_empty());
    assert_eq!(b.msc.0.stray_answers(), 1);
    assert_eq!(b.finish(2, 2 * TIMEOUT_MS).len(), 2, "both ran again");
    assert!(b.holds(0, 5) && b.holds(1, 6));
}

// covers: CONFIG_USB_STORAGE_UAS test
#[test]
fn drive_gets_its_streams() {
    let mut b = Bench::new(uas_drive(true, 1));
    assert_eq!((b.msc.0.state(), b.msc.0.queue()), (State::Ready, 2.min(TAGS)));
    // Its streams do not fit a controller without any, nor a build with the option off.
    for (cfg, attached) in [(Config { max_psa: 0, ..Config::default() }, true), (Config::default(), false)] {
        b = Bench::with(cfg, uas_drive(true, 4), attached);
        assert_eq!((b.msc.0.state(), b.msc.0.queue(), b.msc.0.left_uas()), (State::Ready, 1, None));
        assert!(b.settings().is_empty());
        b.start(&[5]);
        assert_eq!(b.finish(1, 100), [(0, IoStatus::Ok)]);
        assert!(b.holds(0, 5));
    }
    let b = Bench::with(Config::default(), uas_drive(false, 4), false);
    assert_eq!((b.msc.0.state(), b.msc.0.uas_declined()), (State::Idle, 1));
}

/// The administrator knows the bridge. Another drive of the same maker is not held back.
#[test]
fn signed_row_keeps_a_bridge_off_it() {
    for (pid, queue, settings) in [(0x55aa, 1, vec![]), (0x55ab, TAGS, vec![1])] {
        let mut rows = Admission::with_default(false);
        let row = Row { port: None, vid: Some(0x174c), pid: Some(pid), class: None, allow: true, on: On::Any, bulk_only: true };
        rows.push(row);
        rows.push(Row { vid: None, pid: None, bulk_only: false, ..row });
        let mut rig = Rig::new();
        rig.usb.set_admission(rows);
        let mut b = Bench::over(rig, uas_drive(true, 4), true);
        assert_eq!((b.msc.0.state(), b.msc.0.queue(), b.settings()), (State::Ready, queue, settings));
        b.start(&[5]);
        assert_eq!(b.finish(1, 100), [(0, IoStatus::Ok)]);
        assert!(b.holds(0, 5));
    }
}

/// Unit 0 is a CD-ROM with the maker's programs, units 1 and 3 are disks of another size each.
fn two_disks() -> Bench {
    two_disks_of(Drive::new())
}

fn two_disks_of(drive: Drive) -> Bench {
    let disk = |sectors: usize, fill: u8| (0..sectors * SECTOR).map(|i| fill ^ (i / SECTOR) as u8).collect::<Vec<u8>>();
    let drive = Drive { more: vec![(1, 0, disk(32, 0x40)), (3, 0, disk(48, 0x80))], first_type: 5, ..drive };
    Bench::of(Rig::new(), uas_drive(true, 4), true, drive)
}

#[test]
fn each_unit_is_a_disk() {
    let mut b = two_disks();
    let m = &b.msc.0;
    assert_eq!([0, 1].map(|u| (m.unit_state(u), m.unit_caps(u).map(|c| c.sectors), m.unit_identity(u).map(|i| i.lun))), [(State::Ready, Some(32), Some(1)), (State::Ready, Some(48), Some(3))]);
    assert_eq!((m.state(), m.queue(), m.left_uas()), (State::Ready, TAGS, None));
    // One command for each, held together, and each disk collects its own.
    b.drive.gather = 2;
    let slots: Vec<u8> = [0, 1].map(|u| match b.msc.0.take_on(u) { Take::Granted(s) => s, t => panic!("{t:?}") }).into();
    assert!(b.msc.0.start_read(slots[0], 32, 1).is_err(), "past the end of the smaller one");
    b.msc.0.start_read(slots[0], 5, 1).unwrap();
    b.msc.0.start_read(slots[1], 40, 1).unwrap();
    for u in [1, 0] {
        let mut got = None;
        b.until(|b| { got = b.msc.0.reap_on(u); got.is_some() }, 100);
        assert_eq!(got, Some((slots[u as usize], IoStatus::Ok)));
        let mut d = [0u8; SECTOR];
        b.msc.0.copy_out(slots[u as usize], 0, &mut d);
        assert_eq!(d, [[0x40 ^ 5, 0x80 ^ 40][u as usize]; SECTOR]);
        assert!(!b.msc.0.unit_is_quiet(u));
        b.msc.0.release(slots[u as usize]);
        assert!(b.msc.0.unit_is_quiet(u));
    }
}

/// The card in one slot of a reader is changed. The disk beside it goes on.
#[test]
fn changed_unit_leaves_the_others() {
    let mut b = two_disks();
    b.msc.0.set_medium_change(true);
    b.drive.refuse = vec![(SCSI_OP_READ_10, 2, Some(Sense { key: 6, asc: 0x28, ascq: 0 }))];
    b.drive.gather = 2;
    assert_eq!((b.msc.0.take_on(0), b.msc.0.take_on(1)), (Take::Granted(0), Take::Granted(1)));
    b.msc.0.start_read(0, 5, 1).unwrap();
    b.msc.0.start_read(1, 5, 1).unwrap();
    b.drive.more[1].2.truncate(16 * SECTOR);
    let mut got = [None; 2];
    b.until(|b| { for u in 0..2 { got[u] = got[u].or(b.msc.0.reap_on(u as u8)); } got.iter().all(|g| g.is_some()) }, 200);
    assert_eq!(got, [Some((0, IoStatus::Ok)), Some((1, IoStatus::Io))], "the newest was refused");
    b.drive.gather = 1;
    assert_eq!((b.msc.0.unit_state(0), b.msc.0.unit_state(1)), (State::Ready, State::Idle));
    assert_eq!(b.msc.0.take_on(0), Take::Busy, "the units are looked at again first");
    b.msc.0.release(0);
    b.msc.0.release(1);
    b.until(|b| b.msc.0.unit_state(1) == State::Ready, 500);
    let m = &b.msc.0;
    assert_eq!([0, 1].map(|u| (m.unit_caps(u).unwrap().sectors, m.unit_medium_gen(u))), [(32, 0), (16, 1)]);
    assert_eq!((b.msc.0.left_uas(), b.rig.hw.fault()), (None, None));
}

/// A reader tells the first command that the card was changed, and runs whatever else it holds on the new one.
#[test]
fn changed_card_gets_no_queued_write() {
    let mut b = Bench::of(Rig::new(), uas_drive(true, 4), true, Drive { removable: true, ..Drive::new() });
    b.msc.0.set_medium_change(true);
    assert_eq!((b.msc.0.left_uas(), b.msc.0.queue(), b.msc.0.unit_queue(0)), (None, TAGS, 1));
    b.drive.refuse = vec![(SCSI_OP_WRITE_10, 2, Some(Sense { key: 6, asc: 0x28, ascq: 0 }))];
    let card = b.drive.stick.store.clone();
    let mut held = Vec::new();
    while let Take::Granted(slot) = b.msc.0.take() {
        b.msc.0.start_write(slot, 5 + slot as u64, 1, false, &[&[0xEE; SECTOR]]).unwrap();
        held.push(slot);
    }
    let got = b.finish(held.len(), 200);
    assert!(b.drive.stick.store == card, "the new card was written");
    assert_eq!(got, [(0, IoStatus::Io)]);
    assert_eq!(b.msc.0.medium_gen(), 1);
    b.msc.0.release(0);
    b.until(|b| b.msc.0.unit_state(0) == State::Ready, 500);
    // The next one goes when the one before it is collected.
    for lba in [7, 8] {
        b.start(&[lba]);
        assert_eq!(b.msc.0.take(), Take::Busy);
        assert_eq!(b.finish(1, 100), [(0, IoStatus::Ok)]);
        assert!(b.holds(0, lba as usize));
    }
    assert_eq!((b.msc.0.left_uas(), b.rig.hw.fault()), (None, None));
}

#[test]
fn cards_do_not_wait_for_each_other() {
    let mut b = two_disks_of(Drive { removable: true, ..Drive::new() });
    assert_eq!([0, 0, 1, 1].map(|u| b.msc.0.take_on(u)), [Take::Granted(0), Take::Busy, Take::Granted(1), Take::Busy]);
}

#[test]
fn drive_without_a_unit_list_works() {
    let drive = Drive { refuse: vec![(REPORT_LUNS, 2, Some(Sense::INVALID_OPCODE))], ..Drive::new() };
    let mut b = Bench::of(Rig::new(), uas_drive(true, 4), true, drive);
    assert_eq!((b.msc.0.state(), b.msc.0.queue()), (State::Ready, TAGS));
    b.start(&[5]);
    assert_eq!(b.finish(1, 100), [(0, IoStatus::Ok)]);
    assert!(b.holds(0, 5));
}

/// A disk that stands for another device's unit takes no device of its own.
#[test]
fn driver_can_be_reserved() {
    let mut b = Bench::with(Config::default(), uas_drive(true, 4), true);
    assert!(!b.msc.0.reserve(true), "it has a device");
    b.rig.hw.detach_root(1);
    b.until(|b| b.msc.0.state() == State::Idle, 100);
    assert!(b.msc.0.reserve(true));
    b.rig.hw.attach_root(1, b.dev.clone());
    b.until(|_| false, 1000);
    assert_eq!((b.msc.0.state(), b.msc.0.busy_declined()), (State::Idle, 1));
}
