// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The mass-storage class driver (`azos_usb::class::msc`) against a fake Bulk-Only stick behind the register-level xHCI mock.

use azos_devif::outcome::{BUSY, FAULT, OK, UNSUPPORTED};
use azos_devif::Out;
use azos_scsi::bbb::{Cbw, Csw, CBW_TOTAL_LEN, CSW_STATUS_FAIL, CSW_STATUS_OK, CSW_STATUS_PHASE_ERROR, REQ_BULK_ONLY_RESET, REQ_GET_MAX_LUN};
use azos_scsi::initiator::INQUIRY_LEN;
use azos_scsi::target::{
    execute_scsi, parse_scsi_command, ScsiCommand, ScsiResponse, Sense, BLOCK_SIZE, SCSI_OP_INQUIRY,
    SCSI_OP_READ_10, SCSI_OP_READ_16, SCSI_OP_READ_CAPACITY_10, SCSI_OP_REQUEST_SENSE, SCSI_OP_SERVICE_ACTION_IN_16,
    SCSI_OP_START_STOP_UNIT, SCSI_OP_SYNCHRONIZE_CACHE_10, SCSI_OP_TEST_UNIT_READY, SCSI_OP_WRITE_10, SCSI_OP_WRITE_16,
};
use azos_usb::class::msc::{Fail, IoStatus, Msc, State, Take};
use azos_usb::class::{Registry, UsbClass, UsbClassDirect, UsbDevice};
use azos_usb::hw::Clock;
use azos_usb::usbcore::pipe::PipeRings;
use azos_usb::MAX_PIPES;
use azos_usb::usbcore::desc::Setup;

use crate::devices::*;
use crate::harness::Rig;
use crate::mock::{MockClock, MockMem};

mod faults;
mod sense;

type Driver = Msc<'static, MockMem, MockClock>;

const SECTORS: u32 = 64;
const SPINNING_UP: Sense = Sense { key: 2, asc: 0x04, ascq: 1 };
const STOPPED: Sense = Sense { key: 2, asc: 0x04, ascq: 2 };
const ABORTED: Sense = Sense { key: 0xB, asc: 0, ascq: 0 };
/// Bulk IN 1 is DCI 3; bulk OUT 2 is DCI 4.
const DCI_IN: usize = 3;
const DCI_OUT: usize = 4;

pub(crate) struct Stick {
    pub(crate) store: Vec<u8>,
    sense: Sense,
    ops: Vec<u8>,
    seen: usize,
    /// A WRITE(10) waiting for its data: tag, lba, blocks, and the failure to report once the data is in.
    awaiting: Option<(u32, u64, u32, Option<Sense>)>,
    device_type: u8,
    block_len: u32,
    last_lba: Option<u64>,
    /// LBA the store begins at. The rest of the medium cannot be reached.
    store_from: u64,
    /// The unit the disk is. The device's other units are empty slots, or no disks (`other_type`).
    lun: u8,
    other_type: u8,
    no_medium: bool,
    /// READ CAPACITY(16) is an invalid opcode, or its answer ends after the block length.
    no_rc16: bool,
    short_rc16: bool,
    not_ready: u32,
    unit_attention: bool,
    /// The additional sense code of that attention (29h: a reset).
    attention_code: u8,
    fail_io: u32,
    /// The next command with this opcode fails with this sense. In order, each once.
    fail_ops: Vec<(u8, Sense)>,
    /// Spun down: nothing works until START STOP UNIT, and then only after `not_ready`.
    stopped: bool,
    /// The next CSW says more is left over than was asked for.
    bad_residue: bool,
    /// A cache-less device: SYNCHRONIZE CACHE is an invalid opcode.
    no_cache: bool,
    /// The next READ(10) stalls its data stage (no data is queued).
    stall_read: bool,
    mute: u32,
    bad_tag: bool,
    phase_error: u32,
    resets: usize,
    /// The next READ(10) finds another medium here. It becomes the store and the capacity, and the READ reports UNIT ATTENTION 28h.
    swap_on_next_io: Option<Vec<u8>>,
    /// Bytes of each REQUEST SENSE reply (fixed format is 18), and descriptor format (8 bytes) instead.
    sense_len: usize,
    descriptor_sense: bool,
    /// This residue in the CSW of each REQUEST SENSE, whose reply is then full length with that many bytes of this padding at its end.
    sense_residue: Option<(u32, u8)>,
    inquiry_len: usize,
    capacity_len: usize,
    /// The next WRITE(10) stalls bulk-OUT instead of taking its data.
    stall_write: bool,
    /// The next CSW: stalled this many times first, sent this late, sent twice, cut to this length, with a broken signature, with this status.
    stall_csw: u32,
    late_us: u64,
    dup_csw: bool,
    csw_len: Option<usize>,
    bad_sig: bool,
    csw_status: Option<u8>,
    /// The next READ(10): only this many bytes of data, and this residue in its CSW.
    short_read: Option<usize>,
    residue: Option<u32>,
    /// CSWs held back: due time, stalls before them, bytes.
    held: Vec<(u64, u32, Vec<u8>)>,
    read_lbas: Vec<u64>,
}

impl Stick {
    pub(crate) fn new() -> Stick {
        let mut store = vec![0u8; SECTORS as usize * BLOCK_SIZE];
        for (i, b) in store.iter_mut().enumerate() {
            *b = (i % 251) as u8 ^ (i / 512) as u8;
        }
        Stick {
            store,
            sense: Sense::NONE,
            ops: Vec::new(),
            seen: 0,
            awaiting: None,
            device_type: 0,
            block_len: 512,
            last_lba: None,
            store_from: 0,
            lun: 0,
            other_type: 0,
            no_medium: false,
            no_rc16: false,
            short_rc16: false,
            not_ready: 0,
            unit_attention: false,
            attention_code: 0x29,
            fail_io: 0,
            fail_ops: Vec::new(),
            stopped: false,
            bad_residue: false,
            no_cache: false,
            stall_read: false,
            mute: 0,
            bad_tag: false,
            phase_error: 0,
            resets: 0,
            swap_on_next_io: None,
            sense_len: 18,
            descriptor_sense: false,
            sense_residue: None,
            inquiry_len: INQUIRY_LEN,
            capacity_len: 8,
            stall_write: false,
            stall_csw: 0,
            late_us: 0,
            dup_csw: false,
            csw_len: None,
            bad_sig: false,
            csw_status: None,
            short_read: None,
            residue: None,
            held: Vec::new(),
            read_lbas: Vec::new(),
        }
    }

    /// Bytes of the store that `blocks` at `lba` are.
    fn range(&self, lba: u64, blocks: u32) -> std::ops::Range<usize> {
        let at = (lba - self.store_from) as usize * self.block_len as usize;
        at..at + blocks as usize * self.block_len as usize
    }

    fn last_lba(&self) -> u64 {
        self.last_lba.unwrap_or_else(|| self.store.len() as u64 / self.block_len as u64 - 1)
    }

    fn count(&self, op: u8) -> usize {
        self.ops.iter().filter(|o| **o == op).count()
    }

    pub(crate) fn step(&mut self, hw: &crate::mock::Hw, dev: &DevRef) {
        // Bulk-Only Mass Storage Reset (BBB §3.1): the command in the middle of its stages is forgotten.
        let resets = reset_requests(dev).len();
        if resets > self.resets {
            self.resets = resets;
            self.awaiting = None;
            self.held.clear();
            dev.borrow_mut().in_queue[1].clear();
        }
        let now = hw.now.get();
        let (due, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.held).into_iter().partition(|h| h.0 <= now);
        self.held = wait;
        for (_, stalls, raw) in due {
            let slot = hw.slot_of(dev).unwrap();
            for _ in 0..stalls {
                hw.inject_error(slot, DCI_IN, 6);
            }
            hw.inject_in(dev, 1, &raw);
        }
        let new: Vec<(u8, Vec<u8>)> = dev.borrow().out_log[self.seen..].to_vec();
        self.seen += new.len();
        for (_, data) in new {
            if let Some((tag, lba, blocks, failure)) = self.awaiting.take() {
                let at = self.range(lba, blocks);
                assert_eq!(data.len(), at.len(), "the data stage is the whole write");
                match failure {
                    Some(sense) => self.fail(hw, dev, tag, sense),
                    None => {
                        self.store[at].copy_from_slice(&data);
                        self.csw(hw, dev, tag, 0, CSW_STATUS_OK);
                    }
                }
                continue;
            }
            assert_eq!(data.len(), CBW_TOTAL_LEN, "a CBW");
            let cbw = Cbw::parse(&data).expect("valid CBW");
            self.command(hw, dev, &cbw);
        }
    }

    fn csw(&mut self, hw: &crate::mock::Hw, dev: &DevRef, tag: u32, residue: u32, status: u8) {
        let tag = if std::mem::take(&mut self.bad_tag) { tag ^ 0x100 } else { tag };
        let residue = if std::mem::take(&mut self.bad_residue) { u32::MAX } else { residue };
        let status = if self.phase_error > 0 {
            self.phase_error -= 1;
            CSW_STATUS_PHASE_ERROR
        } else {
            self.csw_status.take().unwrap_or(status)
        };
        let mut raw = Csw::new(tag, residue, status).encode().to_vec();
        if std::mem::take(&mut self.bad_sig) {
            raw[0] ^= 0xff;
        }
        if let Some(n) = self.csw_len.take() {
            raw.truncate(n);
        }
        if std::mem::take(&mut self.dup_csw) {
            hw.inject_in(dev, 1, &raw);
        }
        let (stalls, late) = (std::mem::take(&mut self.stall_csw), std::mem::take(&mut self.late_us));
        if stalls > 0 || late > 0 {
            // Past the data stage, so the stall lands on the CSW's own transfer.
            self.held.push((hw.now.get() + late.max(3_000), stalls, raw));
        } else {
            hw.inject_in(dev, 1, &raw);
        }
    }

    fn fail(&mut self, hw: &crate::mock::Hw, dev: &DevRef, tag: u32, sense: Sense) {
        self.sense = sense;
        self.csw(hw, dev, tag, 0, CSW_STATUS_FAIL);
    }

    fn command(&mut self, hw: &crate::mock::Hw, dev: &DevRef, cbw: &Cbw) {
        let op = cbw.cdb[0];
        self.ops.push(op);
        let other = cbw.lun != self.lun;
        if self.mute > 0 {
            self.mute -= 1;
            return;
        }
        let tag = cbw.tag;
        // Unit attention on the first command after power-up that is not INQUIRY or REQUEST SENSE, or an injected medium error on a data command.
        let mut failure = None;
        if op == SCSI_OP_TEST_UNIT_READY && (other || self.no_medium) {
            failure = Some(Sense { key: 2, asc: 0x3A, ascq: 0 });
        } else if op == SCSI_OP_READ_10 && self.swap_on_next_io.is_some() {
            let new = self.swap_on_next_io.take().unwrap();
            self.store = new;
            failure = Some(Sense { key: 6, asc: 0x28, ascq: 0 });
        } else if self.unit_attention && op != SCSI_OP_REQUEST_SENSE && op != SCSI_OP_INQUIRY {
            self.unit_attention = false;
            failure = Some(Sense { key: 6, asc: self.attention_code, ascq: 0 });
        } else if matches!(op, SCSI_OP_READ_10 | SCSI_OP_WRITE_10) && self.fail_io > 0 {
            self.fail_io -= 1;
            failure = Some(Sense::READ_ERROR);
        } else if let Some(i) = self.fail_ops.iter().position(|f| f.0 == op) {
            failure = Some(self.fail_ops.remove(i).1);
        } else if matches!(op, SCSI_OP_TEST_UNIT_READY | SCSI_OP_READ_10 | SCSI_OP_WRITE_10) {
            if self.stopped {
                failure = Some(STOPPED);
            } else if self.not_ready > 0 {
                self.not_ready -= 1;
                failure = Some(SPINNING_UP);
            }
        }
        if let (Some(sense), false) = (failure, op == SCSI_OP_WRITE_10) {
            // A command that moves data to the host stalls bulk-IN when it fails (BBB §6.7.2). The others just report it.
            if op == SCSI_OP_READ_10 {
                let slot = hw.slot_of(dev).unwrap();
                hw.inject_error(slot, DCI_IN, 6);
            }
            return self.fail(hw, dev, tag, sense);
        }
        match op {
            SCSI_OP_START_STOP_UNIT => {
                assert_eq!((cbw.cdb[1], cbw.cdb[4]), (1, 1), "start, and do not wait for it");
                self.stopped = false;
                self.csw(hw, dev, tag, 0, CSW_STATUS_OK)
            }
            SCSI_OP_TEST_UNIT_READY => self.csw(hw, dev, tag, 0, CSW_STATUS_OK),
            SCSI_OP_REQUEST_SENSE => {
                let mut d = [0u8; 18];
                if self.descriptor_sense {
                    d[..4].copy_from_slice(&[0x72, self.sense.key, self.sense.asc, self.sense.ascq]);
                } else {
                    d[0] = 0x70;
                    d[2] = self.sense.key;
                    d[7] = 10;
                    d[12] = self.sense.asc;
                    d[13] = self.sense.ascq;
                }
                let n = self.sense_len.min(if self.descriptor_sense { 8 } else { 18 });
                self.sense = Sense::NONE;
                let mut residue = cbw.data_transfer_len - n as u32;
                if let Some((unsent, pad)) = self.sense_residue {
                    residue = unsent;
                    d[18usize.saturating_sub(unsent as usize)..].fill(pad);
                }
                hw.inject_in(dev, 1, &d[..n]);
                self.csw(hw, dev, tag, residue, CSW_STATUS_OK);
            }
            SCSI_OP_INQUIRY => {
                let mut d = [0u8; INQUIRY_LEN];
                d[0] = if other { self.other_type } else { self.device_type };
                d[1] = 0x80;
                d[4] = 31;
                d[8..16].copy_from_slice(b"TESTSTK ");
                d[16..32].copy_from_slice(b"Bulk Only Disk  ");
                d[32..36].copy_from_slice(b"1.00");
                hw.inject_in(dev, 1, &d[..self.inquiry_len]);
                self.csw(hw, dev, tag, (INQUIRY_LEN - self.inquiry_len) as u32, CSW_STATUS_OK);
            }
            SCSI_OP_READ_CAPACITY_10 => {
                let mut d = [0u8; 8];
                d[0..4].copy_from_slice(&(self.last_lba().min(u32::MAX as u64) as u32).to_be_bytes());
                d[4..8].copy_from_slice(&self.block_len.to_be_bytes());
                hw.inject_in(dev, 1, &d[..self.capacity_len]);
                self.csw(hw, dev, tag, (8 - self.capacity_len) as u32, CSW_STATUS_OK);
            }
            SCSI_OP_SERVICE_ACTION_IN_16 if !self.no_rc16 => {
                assert_eq!((cbw.cdb[1], cbw.cdb_len), (0x10, 16), "READ CAPACITY(16)");
                let mut d = [0u8; 32];
                d[0..8].copy_from_slice(&self.last_lba().to_be_bytes());
                d[8..12].copy_from_slice(&self.block_len.to_be_bytes());
                assert_eq!(cbw.data_transfer_len, 32);
                let n = if self.short_rc16 { 12 } else { 32 };
                hw.inject_in(dev, 1, &d[..n]);
                self.csw(hw, dev, tag, 32 - n as u32, CSW_STATUS_OK);
            }
            SCSI_OP_SERVICE_ACTION_IN_16 => {
                let slot = hw.slot_of(dev).unwrap();
                hw.inject_error(slot, DCI_IN, 6);
                self.fail(hw, dev, tag, Sense::INVALID_OPCODE)
            }
            SCSI_OP_READ_10 | SCSI_OP_READ_16 => {
                assert!(!other, "a READ from another unit");
                let (lba, blocks) = run_of(cbw);
                assert_eq!(cbw.data_transfer_len, blocks * self.block_len);
                assert!(cbw.direction_is_in());
                self.read_lbas.push(lba);
                if std::mem::take(&mut self.stall_read) {
                    let slot = hw.slot_of(dev).unwrap();
                    hw.inject_error(slot, DCI_IN, 6);
                } else {
                    let at = self.range(lba, blocks);
                    // Past the store (a medium larger than the fake holds) reads as zeros.
                    let mut data = self.store.get(at.clone()).map_or_else(|| vec![0u8; at.len()], <[u8]>::to_vec);
                    if let Some(n) = self.short_read.take() {
                        data.truncate(n);
                    }
                    hw.inject_in(dev, 1, &data);
                }
                let residue = self.residue.take().unwrap_or(0);
                self.csw(hw, dev, tag, residue, CSW_STATUS_OK);
            }
            SCSI_OP_WRITE_10 | SCSI_OP_WRITE_16 => {
                let (lba, blocks) = run_of(cbw);
                assert_eq!(cbw.data_transfer_len, blocks * self.block_len);
                assert!(!cbw.direction_is_in());
                if std::mem::take(&mut self.stall_write) {
                    let slot = hw.slot_of(dev).unwrap();
                    hw.inject_error(slot, DCI_OUT, 6);
                    return self.csw(hw, dev, tag, cbw.data_transfer_len, CSW_STATUS_OK);
                }
                self.awaiting = Some((tag, lba, blocks, failure));
            }
            SCSI_OP_SYNCHRONIZE_CACHE_10 if self.no_cache => self.fail(hw, dev, tag, Sense::INVALID_OPCODE),
            SCSI_OP_SYNCHRONIZE_CACHE_10 => self.csw(hw, dev, tag, 0, CSW_STATUS_OK),
            _ => self.fail(hw, dev, tag, Sense::INVALID_OPCODE),
        }
    }
}

/// First block and block count of a READ or WRITE, (10) or (16).
fn run_of(cbw: &Cbw) -> (u64, u32) {
    match parse_scsi_command(&cbw.cdb[..10]) {
        Some(ScsiCommand::Read10 { lba, blocks } | ScsiCommand::Write10 { lba, blocks }) => (lba.into(), blocks.into()),
        _ => {
            assert_eq!(cbw.cdb_len, 16);
            (u64::from_be_bytes(cbw.cdb[2..10].try_into().unwrap()), u32::from_be_bytes(cbw.cdb[10..14].try_into().unwrap()))
        }
    }
}

/// A block device over nothing, so `execute_scsi` can be asked what the gadget would answer to INQUIRY (kept honest by the scsi-tests).
struct NoDisk;
impl azos_drv_api::block::BlockDev for NoDisk {
    fn geometry(&self) -> azos_drv_api::block::Geometry {
        azos_drv_api::block::Geometry { sectors: 0, fua: false }
    }
    fn submit(&mut self, req: azos_drv_api::block::BlockReq<'_>) -> Result<(), azos_drv_api::block::BlockError> {
        use azos_drv_api::block::{BlockError, BlockOp};
        match req.op {
            BlockOp::Flush => Ok(()),
            _ => Err(BlockError::Io),
        }
    }
}

struct Bench {
    rig: Rig,
    msc: UsbClassDirect<Driver>,
    dev: DevRef,
    stick: Stick,
}

fn bot_device(proto: u8) -> DevRef {
    let dd = device_desc(0x0210, 0, 0, 0, 64, 0x0951, 0x1666, 1, 2);
    let cfg = config_desc(1, &[iface(0, 8, 6, proto, vec![ep(0x81, 2, 512, 0), ep(0x02, 2, 512, 0)])]);
    let mut d = MockDev::new(3, dd, cfg);
    d.strings = vec![string_desc("Kingston"), string_desc("DataTraveler")];
    d.canned = vec![(0x21, REQ_BULK_ONLY_RESET, vec![]), (0xA1, REQ_GET_MAX_LUN, vec![0])];
    d.into_ref()
}

/// A device that answers Get Max LUN with `last`.
fn reader(last: u8) -> DevRef {
    let d = bot_device(0x50);
    d.borrow_mut().canned.insert(0, (0xA1, REQ_GET_MAX_LUN, vec![last]));
    d
}

fn reset_requests(dev: &DevRef) -> Vec<[u8; 8]> {
    dev.borrow().requests.iter().map(|(s, _)| *s).filter(|s| s[0] == 0x21 && s[1] == REQ_BULK_ONLY_RESET).collect()
}

/// Reset Recovery requests in order: the reset, then the two CLEAR_FEATURE(ENDPOINT_HALT)s.
fn recovery_requests(dev: &DevRef) -> Vec<[u8; 8]> {
    dev.borrow()
        .requests
        .iter()
        .map(|(s, _)| *s)
        .filter(|s| (s[0] == 0x21 && s[1] == REQ_BULK_ONLY_RESET) || (s[0] == 0x02 && s[1] == 1))
        .collect()
}

/// Bulk-Only Mass Storage Reset to interface 0, then the halts of bulk-IN (0x81) and bulk-OUT (0x02) cleared: BBB §5.3.4, once.
fn one_recovery() -> Vec<[u8; 8]> {
    vec![
        Setup { request_type: 0x21, request: REQ_BULK_ONLY_RESET, value: 0, index: 0, length: 0 }.to_bytes(),
        Setup::clear_halt(0x81).to_bytes(),
        Setup::clear_halt(0x02).to_bytes(),
    ]
}

impl Bench {
    fn new() -> Bench {
        Bench::with(Stick::new())
    }

    fn with(stick: Stick) -> Bench {
        Bench::on(bot_device(0x50), stick)
    }

    fn on(dev: DevRef, stick: Stick) -> Bench {
        let mut rig = Rig::new();
        rig.usb.set_fault_ban(true);
        let msc = UsbClassDirect(Msc::new(rig.hw.mem(), rig.hw.clock(), &rig.rings[..]));
        rig.hw.attach_root(1, dev.clone());
        let mut b = Bench { rig, msc, dev, stick };
        b.until(|b| b.msc.0.state() != State::Idle && b.msc.0.state() != State::Claimed && b.msc.0.state() != State::Probing, 3000);
        b
    }

    fn drv(&mut self) -> &mut Driver {
        &mut self.msc.0
    }

    /// One millisecond of everything.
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
        self.stick.step(&self.rig.hw, &self.dev);
        self.rig.hw.clock().delay_us(1_000);
    }

    fn run_turns(&mut self, n: u32) {
        for _ in 0..n {
            self.turn();
        }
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

    /// Take the slot, start `f`, and run until the command is reported.
    fn io(&mut self, f: impl FnOnce(&mut Driver) -> Result<(), ()>) -> Result<IoStatus, ()> {
        assert_eq!(self.drv().take(), Take::Granted(0));
        if f(self.drv()).is_err() {
            self.drv().release(0);
            return Err(());
        }
        let mut got = None;
        self.until(
            |b| {
                got = b.msc.0.reap().map(|(_, s)| s);
                got.is_some()
            },
            20_000,
        );
        Ok(got.expect("the command finished"))
    }

    fn read(&mut self, lba: u64, n: u32) -> (IoStatus, Vec<u8>) {
        let st = self.io(|d| d.start_read(0, lba, n)).expect("started");
        let mut out = vec![0u8; n as usize * BLOCK_SIZE];
        self.drv().copy_out(0, 0, &mut out);
        self.drv().release(0);
        (st, out)
    }

    fn write(&mut self, lba: u64, data: &[u8], fua: bool) -> IoStatus {
        let st = self.io(|d| d.start_write(0, lba, (data.len() / BLOCK_SIZE) as u32, fua, &[data])).expect("started");
        self.drv().release(0);
        st
    }

    fn flush(&mut self) -> IoStatus {
        let st = self.io(|d| d.start_flush(0)).expect("started");
        self.drv().release(0);
        st
    }
}

#[test]
fn a_stick_is_identified_and_sized() {
    let mut b = Bench::new();
    assert_eq!(b.drv().state(), State::Ready);
    let caps = b.drv().caps().unwrap();
    assert_eq!(caps.sectors, SECTORS as u64);
    assert_eq!(caps.max_sectors as usize * BLOCK_SIZE, azos_limits::USB_MSC_XFER_KB as usize * 1024);
    let id = b.drv().identity().unwrap();
    assert_eq!(&id.inquiry.vendor, b"TESTSTK ");
    assert_eq!(&id.inquiry.product, b"Bulk Only Disk  ");
    assert_eq!(id.vid_pid, 0x0951_1666);
    assert_eq!(b.stick.ops, vec![SCSI_OP_INQUIRY, SCSI_OP_TEST_UNIT_READY, SCSI_OP_READ_CAPACITY_10]);
}

#[test]
fn the_driver_answers_inquiry_as_the_gadget_does() {
    // The fake stick's INQUIRY is built by hand. The gadget's is the target half of azos_scsi. Both must parse the same, or the fake proves nothing.
    let cmd = parse_scsi_command(&azos_scsi::initiator::Cdb::inquiry(36).bytes[..6]).unwrap();
    let mut buf = [0u8; 64];
    let ScsiResponse::Done { data_in_len } = execute_scsi(cmd, &mut NoDisk, &mut buf, &mut Sense::default()) else { panic!() };
    assert!(azos_scsi::initiator::parse_inquiry(&buf[..data_in_len]).unwrap().is_block_device());
}

#[test]
fn a_unit_that_is_becoming_ready_is_waited_for() {
    let mut s = Stick::new();
    s.not_ready = 3;
    s.unit_attention = true;
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Ready);
    assert!(b.stick.count(SCSI_OP_TEST_UNIT_READY) >= 4);
    assert_eq!(b.stick.count(SCSI_OP_REQUEST_SENSE), b.stick.count(SCSI_OP_TEST_UNIT_READY) - 1);
}

#[test]
fn a_unit_that_never_becomes_ready_is_given_up_on() {
    let mut s = Stick::new();
    s.not_ready = u32::MAX;
    let mut b = Bench::with(s);
    b.until(|b| matches!(b.msc.0.state(), State::Failed(_)), 20_000);
    assert_eq!(b.drv().state(), State::Failed(Fail::NotReady));
    assert_eq!(b.drv().take(), Take::Dead);
}

/// **Canary** (`canary-give-up-uncharged`): the driver does not note the strike.
#[test]
fn a_disk_given_up_on_is_charged_to_its_port() {
    let mut b = Bench::new();
    b.stick.phase_error = 2;
    assert_eq!(b.read(0, 1).0, IoStatus::Io);
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
    b.run_turns(50);
    assert_eq!(b.rig.usb.stats().misbehaved, 1);
}

/// **Canary** (`canary-charge-not-ready`): the give-up is charged.
#[test]
fn a_reader_without_a_medium_is_not_charged() {
    let mut s = Stick::new();
    s.not_ready = u32::MAX;
    let mut b = Bench::with(s);
    b.until(|b| matches!(b.msc.0.state(), State::Failed(_)), 20_000);
    assert_eq!(b.drv().state(), State::Failed(Fail::NotReady));
    b.run_turns(50);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
}

#[test]
fn a_command_that_goes_unanswered_charges_the_port() {
    let mut b = Bench::new();
    b.stick.mute = 2;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    b.until(|b| b.msc.0.reap().is_some(), 3 * azos_limits::USB_MSC_TIMEOUT_MS as u32);
    assert_eq!(b.drv().state(), State::Failed(Fail::Timeout));
    // The block layer reaps between the `usb` task's turns; the next turn pays.
    b.run_turns(2);
    assert_eq!(b.rig.usb.stats().misbehaved, 1);
}

#[test]
fn a_device_the_driver_cannot_use_is_not_charged() {
    let mut s = Stick::new();
    s.device_type = 5;
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Failed(Fail::NotBlockDevice));
    b.run_turns(50);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
}

#[test]
fn a_device_that_is_not_a_disk_is_refused() {
    let mut s = Stick::new();
    s.device_type = 5; // CD-ROM
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Failed(Fail::NotBlockDevice));
    assert_eq!(b.drv().take(), Take::Dead);
    assert_eq!(b.stick.ops, vec![SCSI_OP_INQUIRY]);
}

#[test]
fn a_medium_the_block_layer_cannot_use_is_refused() {
    use azos_scsi::initiator::CapacityError;
    let mut s = Stick::new();
    s.block_len = 520;
    assert_eq!(Bench::with(s).drv().state(), State::Failed(Fail::Capacity(CapacityError::BlockLen(520))));
    let mut s = Stick::new();
    s.last_lba = Some(u32::MAX as u64);
    s.no_rc16 = true;
    assert_eq!(Bench::with(s).drv().state(), State::Failed(Fail::Capacity(CapacityError::TooLarge)));
}

/// READ CAPACITY(10) cannot say how large it is, and its end is past what READ(10) names.
#[test]
fn four_tib_disk_reached_whole() {
    for short_rc16 in [false, true] {
        let mut s = Stick::new();
        let blocks = 1u64 << 33;
        s.last_lba = Some(blocks - 1);
        s.store_from = blocks - SECTORS as u64;
        s.short_rc16 = short_rc16;
        let at = s.store_from + 5;
        let mut b = Bench::with(s);
        assert_eq!(b.drv().state(), State::Ready);
        assert_eq!(b.drv().caps().unwrap().sectors, blocks);
        let data = [0xC3u8; 2 * BLOCK_SIZE];
        assert_eq!(b.write(at, &data, false), IoStatus::Ok);
        assert_eq!(b.stick.store[5 * BLOCK_SIZE..7 * BLOCK_SIZE], data);
        let (st, got) = b.read(at, 2);
        assert_eq!((st, &got[..]), (IoStatus::Ok, &data[..]));
        assert_eq!((b.stick.count(SCSI_OP_READ_16), b.stick.count(SCSI_OP_WRITE_16)), (1, 1));
    }
}

#[test]
fn native_4k_disk_works() {
    let mut s = Stick::new();
    s.block_len = 4096;
    let mut b = Bench::with(s);
    let caps = b.drv().caps().unwrap();
    assert_eq!((caps.sectors, caps.block_shift), (SECTORS as u64, 12));
    let data = [0x3Cu8; 4096];
    assert_eq!(b.write(16, &data, true), IoStatus::Ok);
    assert_eq!(b.stick.store[2 * 4096..3 * 4096], data);
    let (st, got) = b.read(16, 8);
    assert_eq!((st, &got[..]), (IoStatus::Ok, &data[..]));
    for (lba, n) in [(1, 8), (0, 1), (8, 9)] {
        assert_eq!(b.drv().take(), Take::Granted(0));
        assert!(b.drv().start_read(0, lba, n).is_err(), "{n} sectors at {lba}");
        b.drv().release(0);
    }
}

/// A card reader with its card in the third slot, or a stick whose first unit is a CD-ROM with its drivers.
#[test]
fn disk_behind_other_units() {
    for other_type in [0, 5] {
        let mut s = Stick::new();
        s.lun = 2;
        s.other_type = other_type;
        let mut b = Bench::on(reader(3), s);
        assert_eq!(b.drv().state(), State::Ready, "other units of type {other_type}");
        assert_eq!(b.drv().identity().unwrap().lun, 2);
        let (st, data) = b.read(4, 1);
        assert_eq!((st, &data[..]), (IoStatus::Ok, &b.stick.store[4 * BLOCK_SIZE..5 * BLOCK_SIZE]));
    }
}

#[test]
fn card_is_waited_for() {
    let mut s = Stick::new();
    s.no_medium = true;
    let mut b = Bench::with(s);
    b.run(2 * azos_limits::USB_MSC_TIMEOUT_MS as u32);
    assert_eq!(b.drv().state(), State::Probing);
    assert_eq!(b.drv().take(), Take::Dead, "a request waits for no card");
    assert!(b.stick.count(SCSI_OP_TEST_UNIT_READY) < 20, "an empty slot is looked at every other second");
    b.stick.no_medium = false;
    assert!(b.until(|b| b.drv().state() == State::Ready, 3000));
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!((b.drv().recoveries(), b.rig.usb.stats().misbehaved), (0, 0));
}

#[test]
fn disk_rests_between_commands() {
    let mut b = Bench::new();
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.drv().rests_until_us(), Some(u64::MAX));
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    assert_eq!(b.drv().rests_until_us(), None, "it may time out");
    assert!(b.until(|b| b.drv().reap().is_some(), 100));
    b.drv().release(0);
    assert_eq!(b.drv().rests_until_us(), Some(u64::MAX));
}

#[test]
fn empty_slot_rests_until_next_look() {
    let mut s = Stick::new();
    s.no_medium = true;
    let mut b = Bench::with(s);
    let asked = |b: &Bench| b.stick.count(SCSI_OP_TEST_UNIT_READY);
    assert!(b.until(|b| b.drv().rests_until_us().is_some_and(|t| t != u64::MAX && t > b.rig.hw.clock().now_us() + 100_000), 5_000));
    let next = b.drv().rests_until_us().unwrap();
    let seen = asked(&b);
    while b.rig.hw.clock().now_us() < next {
        assert_eq!(asked(&b), seen, "nothing to do before");
        b.turn();
    }
    b.run_turns(20);
    assert!(asked(&b) > seen);
}

#[test]
fn last_unit_is_bounded() {
    let mut s = Stick::new();
    s.lun = 16;
    s.other_type = 5;
    let mut b = Bench::on(reader(0xFF), s);
    assert_eq!(b.drv().state(), State::Failed(Fail::NotBlockDevice));
    assert_eq!(b.stick.count(SCSI_OP_INQUIRY), 16);
}

/// The driver was built before either controller had a device. The stick is on the second, whose DMA reaches nothing of the first.
#[test]
fn buffers_follow_the_controller() {
    use crate::controllers::Both;
    let rings: &'static [PipeRings] = Box::leak((0..2 * MAX_PIPES).map(|_| PipeRings::new()).collect());
    // The core takes its ends of the same rings.
    let (first, mut second) = (Rig::new(), Rig::over((&rings[MAX_PIPES..]).try_into().unwrap()));
    second.usb.place(1, 1);
    let mem = Both { mems: [first.hw.mem(), second.hw.mem()], at: None };
    let mut msc = UsbClassDirect(Msc::new(mem, second.hw.clock(), rings));
    let (before, dev, mut stick) = (first.hw.live_regions(), bot_device(0x50), Stick::new());
    second.hw.attach_root(1, dev.clone());
    for _ in 0..1_000 {
        let mut reg = Registry::new();
        reg.register(0, Driver::rule(), &mut msc).unwrap();
        second.usb.service(&mut reg);
        drop(reg);
        if let Some(c) = msc.0.session_wanted() {
            let mut s = second.usb.session(c);
            msc.0.open(&mut s);
        }
        msc.0.service();
        stick.step(&second.hw, &dev);
        second.hw.clock().delay_us(1_000);
    }
    assert_eq!(msc.0.state(), State::Ready);
    assert_eq!(first.hw.live_regions(), before, "a buffer is mapped for the other controller");
    assert!(second.hw.fault().is_none(), "{:?}", second.hw.fault());
}

/// A program that writes to the mount point must not find another disk there because the first one went.
#[test]
fn second_disk_takes_nothing_over() {
    let mut h = azos_usb::class::msc::Holder::new();
    let mut tried = Vec::new();
    // Disk 0 has no volume, 1 and 2 do.
    h.turn(0, 0b001, || panic!("nothing is mounted"), |i| { tried.push(i); i != 0 });
    assert_eq!(h.disk(), None);
    h.turn(0, 0b110, || panic!("nothing is mounted"), |i| { tried.push(i); i != 0 });
    assert_eq!((h.disk(), &tried[..]), (Some(1), &[0, 1][..]));
    h.turn(0b100, 0, || panic!("disk 2 held nothing"), |_| panic!("nobody came"));
    let mut retired = false;
    h.turn(0b010, 0, || retired = true, |_| panic!("nobody came"));
    assert_eq!((h.disk(), retired), (None, true));
    // Pulled and back between two looks.
    h.turn(0, 0b100, || panic!("nothing is mounted"), |_| true);
    assert!(h.is_gone(0b110) && !h.is_gone(0b011));
    let order = std::cell::RefCell::new(Vec::new());
    h.turn(0b100, 0b100, || order.borrow_mut().push("retire"), |_| { order.borrow_mut().push("mount"); true });
    assert_eq!(order.into_inner(), ["retire", "mount"]);
}

/// Disk 2 is ready, and goes and comes back while that note is looked at: it is taken as gone and back. Notes left alone stay whole.
///
/// **Mutant** `usb-note-split-from-its-pull`.
#[test]
fn swap_between_looks_stays_whole() {
    use std::sync::atomic::{AtomicU32, Ordering};
    const READY: u32 = 1 << 2;
    const GONE: u32 = READY << 16;
    let pending = AtomicU32::new(READY);
    let looks = std::cell::Cell::new(0);
    let took = azos_usb::class::msc::take_notes(&pending, |_| {
        if looks.replace(looks.get() + 1) == 0 { pending.fetch_or(GONE | READY, Ordering::SeqCst); }
        false
    });
    assert_eq!((took, pending.load(Ordering::SeqCst), looks.get()), (Some(GONE | READY), 0, 2));
    pending.store(GONE | READY, Ordering::SeqCst);
    assert_eq!(azos_usb::class::msc::take_notes(&pending, |what| what & GONE != 0), None);
    assert_eq!(pending.load(Ordering::SeqCst), GONE | READY);
}

/// The end of a long serial number is what differs. A keyboard is not asked for its own.
#[test]
fn disk_serial_keeps_its_end() {
    use azos_usb::usbcore::desc::{DT_STRING, REQ_GET_DESCRIPTOR};
    let asked = |d: &DevRef| d.borrow().requests.iter().any(|(s, _)| s[1] == REQ_GET_DESCRIPTOR && s[3] == DT_STRING && s[2] == 3);
    let mut rig = Rig::new();
    let (disk, kb) = (bot_device(0x50), keyboard());
    for d in [&disk, &kb] {
        let mut d = d.borrow_mut();
        d.dev_desc[16] = 3;
        d.strings.truncate(2);
        d.strings.push(string_desc("KINGSTON-E0D55EA573DCF450E97C0A8D"));
    }
    rig.hw.attach_root(1, disk.clone());
    rig.hw.attach_root(2, kb.clone());
    rig.settle();
    let serial = |d: &DevRef| rig.usb.device(rig.slot_of(d)).unwrap().serial;
    assert_eq!(serial(&disk).as_str(), "5EA573DCF450E97C0A8D");
    assert!(asked(&disk) && !asked(&kb));
    assert_eq!(serial(&kb).as_str(), "");
}

/// Two sticks, two drivers in the registry. Each has a disk.
#[test]
fn two_sticks_are_two_disks() {
    let mut b = Bench::new();
    let mut second = UsbClassDirect(Msc::new(b.rig.hw.mem(), b.rig.hw.clock(), &b.rig.rings[..]));
    let dev = bot_device(0x50);
    let mut stick = Stick::new();
    b.rig.hw.attach_root(2, dev.clone());
    for _ in 0..3000 {
        let mut reg = Registry::new();
        reg.register(0, Driver::rule(), &mut b.msc).unwrap();
        reg.register(1, Driver::rule(), &mut second).unwrap();
        b.rig.usb.service(&mut reg);
        drop(reg);
        if let Some(c) = second.0.session_wanted() {
            let mut s = b.rig.usb.session(c);
            second.0.open(&mut s);
        }
        second.0.service();
        stick.step(&b.rig.hw, &dev);
        b.rig.hw.clock().delay_us(1_000);
    }
    assert_eq!((b.drv().state(), second.0.state()), (State::Ready, State::Ready));
    assert_eq!((b.drv().busy_declined(), second.0.busy_declined()), (1, 0));
}

#[test]
fn a_uas_interface_is_seen_and_declined() {
    let mut rig = Rig::new();
    let mut msc: UsbClassDirect<Driver> = UsbClassDirect(Msc::new(rig.hw.mem(), rig.hw.clock(), &rig.rings[..]));
    rig.hw.attach_root(1, bot_device(0x62));
    for _ in 0..3000 {
        let mut reg = Registry::new();
        reg.register(0, Driver::rule(), &mut msc).unwrap();
        rig.usb.service(&mut reg);
        rig.hw.clock().delay_us(1_000);
    }
    assert_eq!(msc.0.uas_declined(), 1);
    assert_eq!(msc.0.state(), State::Idle);
    assert_eq!(msc.0.session_wanted(), None);
    assert_eq!(msc.0.take(), Take::Dead);
    assert_eq!(rig.usb.devices().count(), 1);
}

#[test]
fn a_second_stick_is_declined_while_one_is_driven() {
    let mut b = Bench::new();
    let other = bot_device(0x50);
    b.rig.hw.attach_root(2, other.clone());
    b.until(|b| b.rig.usb.devices().count() == 2, 3000);
    b.run(200);
    assert_eq!(b.drv().busy_declined(), 1);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    let c = azos_usb::Claim::new(b.rig.slot_of(&other), 0, b.rig.usb.device(b.rig.slot_of(&other)).unwrap().generation);
    assert_eq!(UsbClass::attach(&mut b.msc.0, c.0, 0x1111_2222, 8 << 16 | 6 << 8 | 0x50, 0).code, BUSY);
}

impl Bench {
    fn run(&mut self, turns: u32) {
        for _ in 0..turns {
            self.turn();
        }
    }
}

#[test]
fn a_class_other_than_bot_is_not_taken() {
    let rig = Rig::new();
    let mut msc: Driver = Msc::new(rig.hw.mem(), rig.hw.clock(), &rig.rings[..]);
    // A CBI-style interface (protocol 0) is neither BOT nor UAS.
    assert_eq!(msc.attach(azos_usb::Claim::new(1, 0, 1).0, 0, 8 << 16 | 6 << 8, 0).code, UNSUPPORTED);
    assert_eq!(msc.uas_declined(), 0);
    assert_eq!(msc.state(), State::Idle);
    // A device-scope claim is not an interface.
    assert_ne!(msc.attach(azos_usb::Claim::new(1, azos_usb::class::WHOLE_DEVICE, 1).0, 0, 8 << 16 | 6 << 8 | 0x50, 0).code, OK);
    assert_eq!(msc.state(), State::Idle);
}

#[test]
fn a_read_returns_what_the_stick_holds() {
    let mut b = Bench::new();
    let (st, data) = b.read(5, 3);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(data, b.stick.store[5 * BLOCK_SIZE..8 * BLOCK_SIZE]);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 1);
}

#[test]
fn a_write_reaches_the_stick_and_reads_back() {
    let mut b = Bench::new();
    let data: Vec<u8> = (0..2 * BLOCK_SIZE).map(|i| (i * 7 + 3) as u8).collect();
    assert_eq!(b.write(10, &data, false), IoStatus::Ok);
    assert_eq!(b.stick.store[10 * BLOCK_SIZE..12 * BLOCK_SIZE], data[..]);
    // A write without FUA does not flush the stick's cache.
    assert_eq!(b.stick.count(SCSI_OP_SYNCHRONIZE_CACHE_10), 0);
    let (st, back) = b.read(10, 2);
    assert_eq!((st, back), (IoStatus::Ok, data));
}

#[test]
fn a_write_is_gathered_from_its_segments() {
    let mut b = Bench::new();
    let (a, c): (Vec<u8>, Vec<u8>) = ((0..BLOCK_SIZE).map(|i| i as u8).collect(), vec![0xee; BLOCK_SIZE]);
    let st = b.io(|d| d.start_write(0, 20, 2, false, &[&a, &c])).unwrap();
    b.drv().release(0);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(b.stick.store[20 * BLOCK_SIZE..21 * BLOCK_SIZE], a[..]);
    assert_eq!(b.stick.store[21 * BLOCK_SIZE..22 * BLOCK_SIZE], c[..]);
}

#[test]
fn a_fua_write_flushes_the_cache_before_it_completes() {
    let mut b = Bench::new();
    assert_eq!(b.write(0, &[1u8; BLOCK_SIZE], true), IoStatus::Ok);
    let n = b.stick.ops.len();
    assert_eq!(&b.stick.ops[n - 2..], &[SCSI_OP_WRITE_10, SCSI_OP_SYNCHRONIZE_CACHE_10]);
}

#[test]
fn a_fua_write_to_a_stick_without_a_cache_is_durable_already() {
    let mut s = Stick::new();
    s.no_cache = true;
    let mut b = Bench::with(s);
    assert_eq!(b.write(0, &[1u8; BLOCK_SIZE], true), IoStatus::Ok);
    assert_eq!(b.stick.count(SCSI_OP_SYNCHRONIZE_CACHE_10), 1);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
}

#[test]
fn a_flush_is_a_synchronize_cache() {
    let mut b = Bench::new();
    assert_eq!(b.flush(), IoStatus::Ok);
    assert_eq!(*b.stick.ops.last().unwrap(), SCSI_OP_SYNCHRONIZE_CACHE_10);
}

#[test]
fn a_flush_of_a_stick_without_a_cache_is_unsupported_not_an_error() {
    let mut s = Stick::new();
    s.no_cache = true;
    let mut b = Bench::with(s);
    assert_eq!(b.flush(), IoStatus::Unsupported);
    assert_eq!(b.drv().state(), State::Ready, "the disk is not failed by it");
}

#[test]
fn arguments_outside_the_disk_are_refused_before_the_wire() {
    let mut b = Bench::new();
    let max = b.drv().caps().unwrap().max_sectors;
    let before = b.stick.ops.len();
    for (lba, n) in [(0u64, 0u32), (SECTORS as u64, 1), (SECTORS as u64 - 1, 2), (u64::MAX, 1), (0, max + 1)] {
        assert_eq!(b.drv().take(), Take::Granted(0));
        assert!(b.drv().start_read(0, lba, n).is_err(), "{lba}+{n}");
        b.drv().release(0);
    }
    // A write whose segments are not the sectors it names.
    assert_eq!(b.drv().take(), Take::Granted(0));
    assert!(b.drv().start_write(0, 0, 2, false, &[&[0u8; BLOCK_SIZE]]).is_err());
    b.drv().release(0);
    assert_eq!(b.stick.ops.len(), before);
}

#[test]
fn only_one_command_is_held_at_a_time() {
    let mut b = Bench::new();
    assert_eq!(b.drv().take(), Take::Granted(0));
    assert_eq!(b.drv().take(), Take::Busy);
    b.drv().release(0);
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().release(0);
}

#[test]
fn a_failed_command_is_an_io_error_and_the_disk_goes_on() {
    let mut s = Stick::new();
    s.fail_io = 1;
    let mut b = Bench::with(s);
    let (st, _) = b.read(0, 1);
    assert_eq!(st, IoStatus::Medium);
    // The REQUEST SENSE ran (CHECK CONDITION is cleared by it).
    assert_eq!(*b.stick.ops.last().unwrap(), SCSI_OP_REQUEST_SENSE);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
}

#[test]
fn a_failed_write_is_an_io_error_after_its_data_went_out() {
    let mut s = Stick::new();
    s.fail_io = 1;
    let mut b = Bench::with(s);
    let before = b.stick.store.clone();
    assert_eq!(b.write(3, &[9u8; BLOCK_SIZE], false), IoStatus::Medium);
    assert_eq!(b.stick.store, before, "nothing was written");
    assert_eq!(*b.stick.ops.last().unwrap(), SCSI_OP_REQUEST_SENSE);
    assert_eq!(b.write(3, &[9u8; BLOCK_SIZE], false), IoStatus::Ok);
}

#[test]
fn a_unit_attention_is_retried_once() {
    let mut b = Bench::new();
    b.stick.unit_attention = true;
    let (st, data) = b.read(2, 1);
    assert_eq!(st, IoStatus::Ok, "the retry succeeded");
    assert_eq!(data, b.stick.store[2 * BLOCK_SIZE..3 * BLOCK_SIZE]);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2);
}

fn other_medium() -> Vec<u8> {
    (0..(SECTORS as usize / 2) * BLOCK_SIZE).map(|i| 0xA5 ^ (i as u8)).collect()
}

/// **Canary.** `canary-msc-medium-retried`: the attention is retried like a
/// reset: the READ succeeds under the old capacity and nothing is re-probed.
#[test]
fn a_medium_change_under_an_io_re_identifies_the_unit() {
    let mut b = Bench::new();
    b.drv().set_medium_change(true);
    let new = other_medium();
    b.stick.swap_on_next_io = Some(new.clone());
    let (st, _) = b.read(2, 1);
    assert_eq!(st, IoStatus::Io, "the command that found the new medium fails");
    assert_eq!(b.drv().medium_gen(), 1);
    assert_eq!(b.drv().caps(), None, "no capacity until the new medium is read");
    assert_eq!(b.drv().take(), Take::Busy);
    assert!(b.until(|b| b.drv().state() == State::Ready, 5000));
    assert_eq!(b.drv().caps().unwrap().sectors, SECTORS as u64 / 2);
    assert_eq!(b.stick.count(SCSI_OP_READ_CAPACITY_10), 2);
    let (st, data) = b.read(2, 1);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(data, new[2 * BLOCK_SIZE..3 * BLOCK_SIZE]);
    assert_eq!(b.drv().take(), Take::Granted(0));
    assert!(b.drv().start_read(0, SECTORS as u64 / 2, 1).is_err(), "past the new card's end");
    b.drv().release(0);
}

#[test]
fn without_the_option_a_medium_change_is_retried_through() {
    let mut b = Bench::new();
    b.drv().set_medium_change(false);
    b.stick.swap_on_next_io = Some(other_medium());
    assert_eq!(b.read(2, 1).0, IoStatus::Ok);
    assert_eq!(b.drv().medium_gen(), 0);
    assert_eq!(b.drv().caps().unwrap().sectors, SECTORS as u64);
    assert_eq!(b.stick.count(SCSI_OP_READ_CAPACITY_10), 1);
}

/// **Canary.** `canary-msc-look-ignores-failure` (the old behaviour: only an
/// unplug retires): the first two assertions fail.
#[test]
fn a_disk_that_stops_being_ready_retires_its_volume() {
    use azos_usb::class::msc::{look, state_code, Look};
    let ready = state_code(State::Ready);
    assert_eq!(look(ready, State::Probing, true), Look::Gone);
    assert_eq!(look(ready, State::Failed(azos_usb::class::msc::Fail::Timeout), false), Look::Gone);
    assert_eq!(look(ready, State::Failed(azos_usb::class::msc::Fail::Gone), false), Look::Gone);
    assert_eq!(look(ready, State::Idle, false), Look::Gone);
    assert_eq!(look(ready, State::Ready, true), Look::Swapped);
    assert_eq!(look(ready, State::Ready, false), Look::Nothing);
    assert_eq!(look(state_code(State::Probing), State::Ready, true), Look::Ready);
    assert_eq!(look(state_code(State::Probing), State::Failed(azos_usb::class::msc::Fail::NotReady), false), Look::Nothing);
    assert_eq!(look(state_code(State::Idle), State::Idle, false), Look::Nothing);
}

#[test]
fn a_stalled_data_stage_is_cleared_and_fails_the_command() {
    let mut s = Stick::new();
    s.stall_read = true;
    let mut b = Bench::with(s);
    let (st, _) = b.read(0, 1);
    assert_eq!(st, IoStatus::Io);
    let clears: Vec<[u8; 8]> =
        b.dev.borrow().requests.iter().map(|(s, _)| *s).filter(|s| s[1] == 1 && s[0] == 0x02).collect();
    assert_eq!(clears, vec![Setup::clear_halt(0x81).to_bytes()]);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
}

/// **Canary.** Make `transport_error` call `self.fail(f)` always (no
/// recovery, the old behaviour): the read is `Io` and the disk
/// `Failed(Transport)`.
#[test]
fn a_phase_error_is_recovered_and_the_command_runs_again() {
    let mut b = Bench::new();
    b.stick.phase_error = 1;
    let (st, data) = b.read(4, 2);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(data, b.stick.store[4 * BLOCK_SIZE..6 * BLOCK_SIZE]);
    assert_eq!(recovery_requests(&b.dev), one_recovery());
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2, "the READ ran again after the reset");
    assert_eq!(b.drv().recoveries(), 1);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
}

#[test]
fn a_csw_for_another_command_is_recovered() {
    let mut b = Bench::new();
    b.stick.bad_tag = true;
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!(recovery_requests(&b.dev), one_recovery());
    assert_eq!(b.drv().state(), State::Ready);
}

/// **Canary.** Skip the reopen (`open` sends the control requests on the old
/// pipes): the CSW of the new READ is read by the transfer the timed-out one
/// left queued, under the old tag, and the disk fails.
#[test]
fn a_command_the_stick_never_answers_is_recalled_and_run_again() {
    let mut b = Bench::new();
    b.stick.mute = 1;
    let (st, data) = b.read(1, 1);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(data, b.stick.store[BLOCK_SIZE..2 * BLOCK_SIZE]);
    assert!(b.rig.hw.clock().now_us() >= azos_limits::USB_MSC_TIMEOUT_MS as u64 * 1000);
    assert_eq!(recovery_requests(&b.dev), one_recovery());
    assert_eq!(b.drv().state(), State::Ready);
}

#[test]
fn a_write_cut_short_is_written_after_the_recovery() {
    let mut b = Bench::new();
    b.stick.phase_error = 1;
    let data = vec![0x5a; 2 * BLOCK_SIZE];
    assert_eq!(b.write(8, &data, false), IoStatus::Ok);
    assert_eq!(b.stick.store[8 * BLOCK_SIZE..10 * BLOCK_SIZE], data[..]);
    assert_eq!(b.stick.count(SCSI_OP_WRITE_10), 2);
}

/// **Canary.** Do not mark the command recovered (`Io::recovered`): the
/// driver resets the stick forever and the read never finishes.
#[test]
fn a_command_that_fails_again_after_a_recovery_fails_the_disk() {
    let mut b = Bench::new();
    b.stick.phase_error = 2;
    let (st, _) = b.read(0, 1);
    assert_eq!(st, IoStatus::Io);
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
    assert_eq!(b.drv().take(), Take::Dead);
    assert_eq!(reset_requests(&b.dev).len(), 1);
}

#[test]
fn a_stick_that_stays_mute_after_a_recovery_fails_the_disk() {
    let mut b = Bench::new();
    b.stick.mute = 2;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    // Two timeouts: longer than `Bench::io` waits.
    let mut got = None;
    b.until(
        |b| {
            got = b.msc.0.reap().map(|(_, s)| s);
            got.is_some()
        },
        3 * azos_limits::USB_MSC_TIMEOUT_MS as u32,
    );
    assert_eq!(got, Some(IoStatus::Io));
    assert_eq!(b.drv().state(), State::Failed(Fail::Timeout));
    b.drv().release(0);
    assert_eq!(b.drv().take(), Take::Dead);
}

#[test]
fn a_reset_the_stick_refuses_fails_the_disk() {
    let mut b = Bench::new();
    b.dev.borrow_mut().stall_requests.push(REQ_BULK_ONLY_RESET);
    b.stick.phase_error = 1;
    assert_eq!(b.read(0, 1).0, IoStatus::Io);
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
    assert_eq!(recovery_requests(&b.dev), one_recovery()[..1].to_vec(), "no halt is cleared after a refused reset");
}

/// **Canary.** In `reopen_bulk`, drop the ends before `pipe_close` (the
/// order of the open path's give-back): the timed-out transfer's completion
/// lands in a ring nobody holds, and the opens run out of pipes.
#[test]
fn recoveries_do_not_use_up_the_pipes() {
    let mut b = Bench::new();
    for i in 0..2 * azos_usb::MAX_PIPES {
        b.stick.mute = 1;
        assert_eq!(b.read(0, 1).0, IoStatus::Ok, "recovery {i}");
    }
    assert_eq!(b.drv().recoveries() as usize, 2 * azos_usb::MAX_PIPES);
}

/// The first answers after power-on are the ones that go wrong.
#[test]
fn identification_recovers_once() {
    let mut s = Stick::new();
    s.phase_error = 1;
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(recovery_requests(&b.dev), one_recovery());
    assert_eq!(b.stick.count(SCSI_OP_INQUIRY), 2);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    let mut s = Stick::new();
    s.phase_error = 2;
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
}

/// What Reset Recovery does not repair, a reset of the device often does.
#[test]
fn failed_disk_comes_back() {
    let mut b = Bench::new();
    b.stick.phase_error = 2;
    assert_eq!(b.read(0, 1).0, IoStatus::Io);
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
    assert!(b.until(|b| b.drv().state() == State::Ready, 3000));
    assert_eq!(b.rig.usb.stats().detached, 1, "whoever mounted it sees it go");
    let (st, data) = b.read(4, 1);
    assert_eq!((st, &data[..]), (IoStatus::Ok, &b.stick.store[4 * BLOCK_SIZE..5 * BLOCK_SIZE]));
}

#[test]
fn stopped_disk_is_started_once() {
    let mut s = Stick::new();
    s.stopped = true;
    s.not_ready = 3;
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.stick.count(SCSI_OP_START_STOP_UNIT), 1);
    // It spins down between two commands.
    b.stick.stopped = true;
    b.stick.not_ready = 3;
    let (st, data) = b.read(4, 1);
    assert_eq!((st, &data[..]), (IoStatus::Ok, &b.stick.store[4 * BLOCK_SIZE..5 * BLOCK_SIZE]));
    assert_eq!(b.stick.count(SCSI_OP_START_STOP_UNIT), 2);
    assert_eq!(b.drv().recoveries(), 0);
}

#[test]
fn disk_never_ready_fails_io() {
    let mut b = Bench::new();
    b.stick.not_ready = u32::MAX;
    assert_eq!(b.read(4, 1).0, IoStatus::Io);
    b.stick.not_ready = 0;
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(4, 1).0, IoStatus::Ok);
}

#[test]
fn aborted_command_runs_again_once() {
    let mut b = Bench::new();
    b.stick.fail_ops = vec![(SCSI_OP_READ_10, ABORTED)];
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2);
    b.stick.fail_ops = vec![(SCSI_OP_READ_10, ABORTED); 2];
    assert_eq!(b.read(0, 1).0, IoStatus::Io);
}

/// The attention found the flush of a FUA write. The write runs again, and now fails.
#[test]
fn rewritten_fua_write_can_fail() {
    let mut b = Bench::new();
    let reset = Sense { key: 6, asc: 0x29, ascq: 0 };
    b.stick.fail_ops = vec![(SCSI_OP_SYNCHRONIZE_CACHE_10, reset)];
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_write(0, 0, 1, true, &[&[7u8; BLOCK_SIZE]]).unwrap();
    assert!(b.until(|b| b.stick.fail_ops.is_empty(), 100));
    b.stick.fail_ops = vec![(SCSI_OP_WRITE_10, Sense::INVALID_OPCODE)];
    let mut got = None;
    b.until(
        |b| {
            got = b.msc.0.reap().map(|(_, s)| s);
            got.is_some()
        },
        100,
    );
    assert_eq!(got, Some(IoStatus::Io));
}

#[test]
fn impossible_residue_is_recovered() {
    let mut b = Bench::new();
    b.stick.bad_residue = true;
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!(b.drv().recoveries(), 1);
}

#[test]
fn changed_capacity_is_read_again() {
    let mut b = Bench::new();
    b.drv().set_medium_change(false);
    b.stick.last_lba = Some(SECTORS as u64 / 2 - 1);
    b.stick.fail_ops = vec![(SCSI_OP_READ_10, Sense { key: 6, asc: 0x2A, ascq: 9 })];
    assert_eq!(b.read(0, 1).0, IoStatus::Io);
    assert!(b.until(|b| b.drv().state() == State::Ready, 3000));
    assert_eq!(b.drv().caps().unwrap().sectors, SECTORS as u64 / 2);
    assert_eq!(b.drv().medium_gen(), 1, "the volume on it is retired");
}

#[test]
fn flush_has_own_limit() {
    const COMMAND_MS: u32 = azos_limits::USB_MSC_TIMEOUT_MS as u32;
    const FLUSH_MS: u32 = azos_limits::USB_MSC_FLUSH_TIMEOUT_MS as u32;
    let mut b = Bench::new();
    b.stick.mute = 1;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_flush(0).unwrap();
    b.run(COMMAND_MS + 1_000);
    assert_eq!(reset_requests(&b.dev).len(), 0, "a slow flush is not a dead disk");
    b.run(FLUSH_MS - COMMAND_MS);
    assert_eq!(reset_requests(&b.dev).len(), 1);
    assert_eq!(b.drv().reap(), Some((0, IoStatus::Ok)), "and it ran again");
}

/// Neither the flush's own limit nor a recovery holds the machine up.
#[test]
fn power_off_has_one_limit() {
    const LIMIT_MS: u32 = 3_000;
    for reopening in [false, true] {
        let mut b = Bench::new();
        b.stick.mute = u32::MAX;
        assert_eq!(b.drv().take(), Take::Granted(0));
        if reopening {
            // Its recovery is under way, and asks a stick that says nothing.
            b.stick.phase_error = 1;
            b.stick.mute = 0;
            b.dev.borrow_mut().nak_requests.push((0x21, REQ_BULK_ONLY_RESET));
        }
        b.drv().start_flush(0).unwrap();
        b.run(10);
        let until = b.rig.hw.clock().now_us() + LIMIT_MS as u64 * 1000;
        b.drv().last_call(until);
        b.run(LIMIT_MS / 2);
        assert_eq!(b.drv().reap(), None, "it has the whole limit");
        b.run(LIMIT_MS);
        assert_eq!(b.drv().reap(), Some((0, IoStatus::Io)));
        b.drv().release(0);
        assert_eq!((b.drv().state(), b.drv().take()), (State::Failed(Fail::Timeout), Take::Dead));
        assert!(b.drv().identity().is_some(), "the console names it");
        b.run(1_000);
        assert_eq!(b.rig.usb.stats().detached, 0, "nobody resets it now");
    }
}

#[test]
fn last_call_leaves_answers_alone() {
    let mut b = Bench::new();
    let until = b.rig.hw.clock().now_us() + 3_000_000;
    b.drv().last_call(until);
    assert_eq!(b.write(0, &[1u8; BLOCK_SIZE], false), IoStatus::Ok);
    assert_eq!(b.flush(), IoStatus::Ok);
}

#[test]
fn unplugging_returns_the_driver_to_idle_and_a_new_stick_works() {
    let mut b = Bench::new();
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    b.rig.hw.detach_root(1);
    b.until(|b| b.msc.0.state() == State::Idle, 3000);
    assert_eq!(b.drv().state(), State::Idle);
    assert_eq!(b.drv().caps(), None);
    assert_eq!(b.drv().take(), Take::Dead);
    assert_eq!(b.drv().medium_gen(), 1, "the next stick is another medium");
    b.dev = bot_device(0x50);
    b.stick = Stick::new();
    b.rig.hw.attach_root(1, b.dev.clone());
    b.until(|b| b.msc.0.state() == State::Ready, 3000);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.read(1, 1).0, IoStatus::Ok);
}

#[test]
fn unplugging_with_a_command_in_the_stick_finishes_it_failed() {
    let mut b = Bench::new();
    b.stick.mute = u32::MAX;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    b.run(5);
    b.rig.hw.detach_root(1);
    let mut got = None;
    b.until(
        |b| {
            got = b.msc.0.reap().map(|(_, s)| s);
            got.is_some()
        },
        3000,
    );
    assert_eq!(got, Some(IoStatus::Io));
    b.drv().release(0);
    b.until(|b| b.msc.0.state() == State::Idle, 3000);
    assert_eq!(b.drv().state(), State::Idle);
}

#[test]
fn a_stick_removed_before_it_was_opened_leaves_nothing_behind() {
    let mut rig = Rig::new();
    let mut msc: UsbClassDirect<Driver> = UsbClassDirect(Msc::new(rig.hw.mem(), rig.hw.clock(), &rig.rings[..]));
    let dev = bot_device(0x50);
    rig.hw.attach_root(1, dev);
    // Enumerate, but never open a session.
    for _ in 0..3000 {
        let mut reg = Registry::new();
        reg.register(0, Driver::rule(), &mut msc).unwrap();
        rig.usb.service(&mut reg);
        rig.hw.clock().delay_us(1_000);
        if msc.0.state() == State::Claimed {
            break;
        }
    }
    assert_eq!(msc.0.state(), State::Claimed);
    rig.hw.detach_root(1);
    for _ in 0..500 {
        let mut reg = Registry::new();
        reg.register(0, Driver::rule(), &mut msc).unwrap();
        rig.usb.service(&mut reg);
        msc.0.service();
        rig.hw.clock().delay_us(1_000);
    }
    assert_eq!(msc.0.state(), State::Idle);
    assert_eq!(msc.0.session_wanted(), None);
}

/// A session that closes pipes and reports that the controller did not confirm the stop.
struct NotStopped<'a> {
    dev: &'a mut dyn UsbDevice,
    opens: u32,
}

impl UsbDevice for NotStopped<'_> {
    fn info(&self, what: u32) -> Out<u64> {
        self.dev.info(what)
    }
    fn endpoint(&self, index: u32) -> Out<u64> {
        self.dev.endpoint(index)
    }
    fn pipe_open(&mut self, ep: u32) -> Out<u32> {
        self.opens += 1;
        self.dev.pipe_open(ep)
    }
    fn pipe_close(&mut self, pipe: u32) -> Out<u32> {
        let _ = self.dev.pipe_close(pipe);
        Out::new(FAULT, 0)
    }
    fn misbehaved(&mut self) -> Out<u32> {
        self.dev.misbehaved()
    }
    fn stream_cancel(&mut self, pipe: u32, stream: u32) -> Out<u32> {
        self.dev.stream_cancel(pipe, stream)
    }
    fn idle(&mut self, on: u32) -> Out<u32> {
        self.dev.idle(on)
    }
}

#[test]
fn unstopped_buffer_not_reused() {
    let mut b = Bench::new();
    b.stick.phase_error = 1;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    assert!(b.until(|b| b.msc.0.session_wanted().is_some(), 1000), "no recovery was asked for");
    let claim = b.msc.0.session_wanted().unwrap();
    let mut session = b.rig.usb.session(claim);
    let mut dev = NotStopped { dev: &mut session, opens: 0 };
    b.msc.0.open(&mut dev);
    assert_eq!(dev.opens, 0, "the staging buffer goes back on the wire");
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
    assert_eq!(b.drv().reap(), Some((0, IoStatus::Io)));
}

#[test]
fn unstopped_msc_buffer_kept() {
    let mut b = Bench::new();
    let held = b.rig.hw.live_regions();
    b.stick.mute = u32::MAX;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    b.run_turns(5);
    b.rig.hw.stop_answering();
    b.rig.hw.detach_root(1);
    b.until(|b| b.msc.0.state() == State::Idle, 3000);
    assert_eq!(b.drv().state(), State::Idle);
    assert_eq!((b.rig.hw.leaked(), b.rig.hw.live_regions()), (1, held));
}
