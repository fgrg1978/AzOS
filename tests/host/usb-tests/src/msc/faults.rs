// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stick answers wrongly: short, padded, stalled, late, broken or repeated replies, and sizes at the ends of their range.

use super::*;

fn clears(dev: &DevRef) -> Vec<[u8; 8]> {
    dev.borrow().requests.iter().map(|(s, _)| *s).filter(|s| s[0] == 0x02 && s[1] == 1).collect()
}

#[test]
fn short_or_descriptor_sense_waits() {
    for descriptor in [false, true] {
        let mut s = Stick::new();
        s.not_ready = 3;
        s.sense_len = 14;
        s.descriptor_sense = descriptor;
        let mut b = Bench::with(s);
        assert_eq!(b.drv().state(), State::Ready, "descriptor {descriptor}");
        assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    }
}

#[test]
fn short_identification_gives_no_disk() {
    let mut s = Stick::new();
    s.inquiry_len = 5;
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Failed(Fail::Transport));
    assert_eq!(b.drv().take(), Take::Dead);
    let mut s = Stick::new();
    s.capacity_len = 4;
    let mut b = Bench::with(s);
    assert!(matches!(b.drv().state(), State::Failed(_)), "{:?}", b.drv().state());
    assert_eq!(b.drv().caps(), None);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 0);
}

#[test]
fn zero_block_length_refused_uncharged() {
    use azos_scsi::initiator::CapacityError;
    let mut s = Stick::new();
    s.block_len = 0;
    s.last_lba = Some(SECTORS as u64 - 1);
    let mut b = Bench::with(s);
    assert_eq!(b.drv().state(), State::Failed(Fail::Capacity(CapacityError::BlockLen(0))));
    b.run_turns(50);
    assert_eq!(b.rig.usb.stats().misbehaved, 0);
}

#[test]
fn one_sector_medium() {
    let mut s = Stick::new();
    s.last_lba = Some(0);
    let mut b = Bench::with(s);
    assert_eq!(b.drv().caps().unwrap().sectors, 1);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!(b.drv().take(), Take::Granted(0));
    assert!(b.drv().start_read(0, 1, 1).is_err());
    assert!(b.drv().start_read(0, 0, 2).is_err());
    b.drv().release(0);
}

#[test]
fn last_32bit_sector_reads() {
    let mut s = Stick::new();
    s.last_lba = Some(u32::MAX as u64 - 1);
    let mut b = Bench::with(s);
    assert_eq!(b.drv().caps().unwrap().sectors, u32::MAX as u64);
    assert_eq!(b.read(u32::MAX as u64 - 1, 1).0, IoStatus::Ok);
    assert_eq!(b.stick.read_lbas, vec![u32::MAX as u64 - 1]);
    for (lba, n) in [(u32::MAX as u64, 1), (u32::MAX as u64 - 1, 2), (1u64 << 32, 1)] {
        assert_eq!(b.drv().take(), Take::Granted(0));
        assert!(b.drv().start_read(0, lba, n).is_err(), "{lba}+{n}");
        b.drv().release(0);
    }
    assert_eq!(b.stick.read_lbas.len(), 1);
}

/// **Mutant** `msc-residue-ignored`.
#[test]
fn residue_fails_command_not_disk() {
    let mut b = Bench::new();
    b.stick.residue = Some(BLOCK_SIZE as u32);
    assert_eq!(b.read(0, 2).0, IoStatus::Io);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.drv().recoveries(), 0);
    assert_eq!(b.read(0, 2).0, IoStatus::Ok);
}

/// **Mutant** `msc-short-data-trusted`: with a residue of 0 the short stage passes.
#[test]
fn short_data_fails_command() {
    for residue in [BLOCK_SIZE as u32, 0] {
        let mut b = Bench::new();
        b.stick.short_read = Some(BLOCK_SIZE);
        b.stick.residue = Some(residue);
        assert_eq!(b.read(4, 2).0, IoStatus::Io, "residue {residue}");
        assert_eq!(b.drv().state(), State::Ready);
        assert_eq!(b.read(4, 2).0, IoStatus::Ok);
    }
}

#[test]
fn stalled_cbw_recovered() {
    let mut b = Bench::new();
    let slot = b.rig.hw.slot_of(&b.dev).unwrap();
    b.rig.hw.inject_error(slot, DCI_OUT, 6);
    let (st, data) = b.read(3, 1);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(data, b.stick.store[3 * BLOCK_SIZE..4 * BLOCK_SIZE]);
    assert_eq!(recovery_requests(&b.dev), one_recovery());
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 1, "the stalled CBW never reached the stick");
}

/// **Mutant** `msc-clear-out-as-in`: the halt cleared is bulk-IN's.
#[test]
fn stalled_write_clears_bulk_out() {
    let mut b = Bench::new();
    let before = b.stick.store.clone();
    b.stick.stall_write = true;
    assert_eq!(b.write(6, &[7u8; BLOCK_SIZE], false), IoStatus::Io);
    assert_eq!(clears(&b.dev), vec![Setup::clear_halt(0x02).to_bytes()]);
    assert_eq!(b.stick.store, before);
    assert_eq!(b.drv().state(), State::Ready);
    assert_eq!(b.write(6, &[7u8; BLOCK_SIZE], false), IoStatus::Ok);
}

/// **Mutant** `msc-csw-stall-not-retried`: the first CSW stall goes straight to Reset Recovery.
#[test]
fn stalled_csw_read_again() {
    let mut b = Bench::new();
    b.stick.stall_csw = 1;
    let (st, data) = b.read(1, 2);
    assert_eq!(st, IoStatus::Ok);
    assert_eq!(data, b.stick.store[BLOCK_SIZE..3 * BLOCK_SIZE]);
    assert_eq!(clears(&b.dev), vec![Setup::clear_halt(0x81).to_bytes()]);
    assert_eq!(b.drv().recoveries(), 0);
}

#[test]
fn csw_stalled_twice_recovered() {
    let mut b = Bench::new();
    b.stick.stall_csw = 2;
    assert_eq!(b.read(1, 1).0, IoStatus::Ok);
    assert_eq!(b.drv().recoveries(), 1);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2);
    assert_eq!(b.drv().state(), State::Ready);
}

#[test]
fn broken_csw_recovered() {
    for (what, knob) in [("signature", 0), ("length", 1), ("status", 2)] {
        let mut b = Bench::new();
        match knob {
            0 => b.stick.bad_sig = true,
            1 => b.stick.csw_len = Some(12),
            _ => b.stick.csw_status = Some(4),
        }
        assert_eq!(b.read(0, 1).0, IoStatus::Ok, "{what}");
        assert_eq!(recovery_requests(&b.dev), one_recovery(), "{what}");
        assert_eq!(b.stick.count(SCSI_OP_READ_10), 2, "{what}");
    }
}

#[test]
fn late_csw_taken() {
    let mut b = Bench::new();
    b.stick.late_us = azos_limits::USB_MSC_TIMEOUT_MS as u64 * 1000 / 2;
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!(b.drv().recoveries(), 0);
}

#[test]
fn csw_past_timeout_recovered() {
    let mut b = Bench::new();
    b.stick.late_us = 2 * azos_limits::USB_MSC_TIMEOUT_MS as u64 * 1000;
    assert_eq!(b.drv().take(), Take::Granted(0));
    b.drv().start_read(0, 0, 1).unwrap();
    let mut got = None;
    b.until(
        |b| {
            got = b.msc.0.reap().map(|(_, s)| s);
            got.is_some()
        },
        3 * azos_limits::USB_MSC_TIMEOUT_MS as u32,
    );
    assert_eq!(got, Some(IoStatus::Ok));
    b.drv().release(0);
    assert_eq!(b.drv().recoveries(), 1);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2);
    b.run_turns(3 * azos_limits::USB_MSC_TIMEOUT_MS as u32);
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    assert_eq!(b.drv().recoveries(), 1);
}

/// A CSW sent twice: the copy is read by the next command, under the old tag.
/// **Mutant** `msc-csw-tag-unchecked`: the second flush completes on the stale copy.
#[test]
fn repeated_csw_not_taken() {
    let mut b = Bench::new();
    b.stick.dup_csw = true;
    assert_eq!(b.flush(), IoStatus::Ok);
    assert_eq!(b.drv().recoveries(), 0);
    assert_eq!(b.flush(), IoStatus::Ok);
    assert_eq!(b.drv().recoveries(), 1, "the stale CSW was refused");
    assert_eq!(b.stick.count(SCSI_OP_SYNCHRONIZE_CACHE_10), 3);
    b.stick.dup_csw = true;
    assert_eq!(b.flush(), IoStatus::Ok);
    let (st, data) = b.read(5, 1);
    assert_eq!(st, IoStatus::Ok, "a repeated CSW is not data either");
    assert_eq!(data, b.stick.store[5 * BLOCK_SIZE..6 * BLOCK_SIZE]);
    assert_eq!(b.drv().recoveries(), 2);
    assert_eq!(b.drv().state(), State::Ready);
}
