// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stick's sense data is short, padded, or names no cause.

use super::*;

/// **Mutant** `msc-short-sense-dropped`: a sense reply shorter than asked is thrown away and the attention is not retried.
#[test]
fn short_sense_names_attention() {
    let mut b = Bench::new();
    b.stick.sense_len = 14;
    b.stick.unit_attention = true;
    let (st, data) = b.read(2, 1);
    assert_eq!(st, IoStatus::Ok, "the attention was seen and the READ retried");
    assert_eq!(data, b.stick.store[2 * BLOCK_SIZE..3 * BLOCK_SIZE]);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2);
}

/// **Mutant** `msc-sense-reads-stale`: the sense is parsed from all 18 bytes of the area, whatever arrived.
#[test]
fn unsent_sense_bytes_not_read() {
    let mut b = Bench::new();
    b.drv().set_medium_change(false);
    b.stick.unit_attention = true;
    assert_eq!(b.read(0, 1).0, IoStatus::Ok);
    // The area still holds that attention; this reply is two bytes of nothing.
    b.stick.sense_len = 2;
    b.stick.fail_io = 1;
    assert_eq!(b.read(0, 1).0, IoStatus::Io);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 3, "no retry on a sense nobody sent");
    assert_eq!(b.drv().state(), State::Ready);
}

/// **Mutant** `msc-sense-residue-ignored`: the padding is read as the code of a reset, so the attention of an unknown cause is
/// retried and the write lands on whatever medium is there.
#[test]
fn residue_padding_is_no_sense() {
    for residue in [10, 18] {
        let mut b = Bench::new();
        b.drv().set_medium_change(true);
        b.stick.unit_attention = true;
        b.stick.sense_residue = Some((residue, 0x29));
        let before = b.stick.store.clone();
        assert_eq!(b.write(0, &[1u8; BLOCK_SIZE], false), IoStatus::Io, "residue {residue}");
        assert_eq!(b.stick.count(SCSI_OP_WRITE_10), 1, "no retry on a cause nobody named");
        assert_eq!(b.stick.store, before);
        assert_eq!((b.drv().state(), b.drv().medium_gen()), (State::Probing, 1), "residue {residue}");
    }
}

/// 20h of padding under ILLEGAL REQUEST would read as "no such command", and the FUA write as durable.
#[test]
fn padding_makes_no_write_durable() {
    let mut s = Stick::new();
    s.no_cache = true;
    s.sense_residue = Some((10, 0x20));
    let mut b = Bench::with(s);
    assert_eq!(b.write(0, &[1u8; BLOCK_SIZE], true), IoStatus::Io);
}

#[test]
fn padded_sense_names_attention() {
    let mut b = Bench::new();
    b.stick.unit_attention = true;
    b.stick.sense_residue = Some((4, 0xFF));
    assert_eq!(b.read(2, 1).0, IoStatus::Ok);
    assert_eq!(b.stick.count(SCSI_OP_READ_10), 2);
}

/// The card was swapped and the attention does not say so: with no code, with the reply cut before its code, or with no reply worth reading.
/// The next write waits for the new card's capacity, and the disk's owner sees another medium.
/// **Mutants** `msc-unnamed-attention-retried`, `msc-unreadable-sense-keeps-medium`.
#[test]
fn unnamed_attention_reidentifies_medium() {
    for (what, code, len) in [("no code", 0, 18), ("cut", 0x28, 8), ("unreadable", 0x28, 2)] {
        let mut b = Bench::new();
        b.drv().set_medium_change(true);
        let new = other_medium();
        b.stick.store = new.clone();
        (b.stick.unit_attention, b.stick.attention_code, b.stick.sense_len) = (true, code, len);
        assert_eq!(b.write(2, &[7u8; BLOCK_SIZE], false), IoStatus::Io, "{what}");
        assert_eq!(b.stick.store, new, "{what}: nothing on the new card");
        assert_eq!((b.drv().caps(), b.drv().take()), (None, Take::Busy), "{what}");
        assert!(b.until(|b| b.drv().state() == State::Ready, 5000), "{what}");
        assert_eq!(b.drv().medium_gen(), 1, "{what}");
        assert_eq!(b.drv().caps().unwrap().sectors, SECTORS as u64 / 2, "{what}");
        assert_eq!(b.stick.count(SCSI_OP_WRITE_10), 1, "{what}");
    }
}

/// **Mutant** `msc-flush-refusal-retires`: a stick with no cache is identified again at every flush.
#[test]
fn unreadable_flush_sense_keeps_medium() {
    let mut s = Stick::new();
    (s.no_cache, s.sense_len) = (true, 2);
    let mut b = Bench::with(s);
    b.drv().set_medium_change(true);
    assert_eq!(b.flush(), IoStatus::Io);
    assert_eq!(b.write(0, &[1u8; BLOCK_SIZE], true), IoStatus::Io);
    assert_eq!((b.drv().state(), b.drv().medium_gen()), (State::Ready, 0));
}
