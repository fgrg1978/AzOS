// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! What reaches the medium: FUA writes, and TRIM.

use super::*;

/// Write `count` sectors at `lba` through the request layer with `flags`.
fn layer_write(hw: &'static Ahci<Mock>, lba: u64, count: u32, flags: u32) -> (Result<(), Failure>, Vec<u8>) {
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let w: Vec<u8> = (0..count as usize * SECTOR).map(|i| (i * 13 % 241) as u8 ^ lba as u8).collect();
    let r = q.write(hw, 10, lba, count, flags, &w);
    (r, w)
}

/// With NCQ and FUA advertised, a forced write is WRITE FPDMA QUEUED with the FUA bit,
/// durable when it completes, and no flush is sent.
/// Canary: `fpdma_fis(.., cmd.fua)` -> `fpdma_fis(.., false)` in `start` (the data stays in the cache).
#[test]
fn a_fua_write_with_ncq_is_on_the_medium_when_it_completes() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 1024, 32);
    m.with(|m| m.fua = true);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert!(hw.caps().fua);
    let count = XFER_SECTORS as u32 + 3;
    let (r, w) = layer_write(hw, 40, count, FLAG_FUA);
    r.expect("FUA write");
    assert_eq!(m.durable(40, count as usize), w, "a power cut loses a FUA write");
    let log = m.log();
    assert!(log[1..].iter().all(|l| l.cmd == 0x61 && l.device == 0xC0), "{:?}", cmds(&m));
    assert_eq!(m.with(|m| (m.flushes, m.fua_writes)), (0, 2));
    assert_eq!(hw.queue_counts().2, 2, "the driver's count of FUA writes");
    // Without the flag: queued, not forced, and a power cut loses it.
    let (r, w) = layer_write(hw, 400, 4, 0);
    r.expect("write");
    assert_eq!(m.disk(400, 4), w);
    assert_ne!(m.durable(400, 4), w);
    assert_eq!(m.log().last().unwrap().device, 0x40);
    expect(&m, 0);
}

/// Without NCQ a forced write is WRITE DMA FUA EXT (0x3D), and it is on the medium when it completes.
/// Canary: `(true, true) => ATA_WRITE_DMA_FUA_EXT` -> `ATA_WRITE_DMA_EXT` in `start`.
#[test]
fn a_fua_write_without_ncq_is_write_dma_fua_ext() {
    let m = Mock::new(1, 0, 256);
    m.with(|m| m.fua = true);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.queue_counts().0, 1);
    assert!(hw.caps().fua);
    let (r, w) = layer_write(hw, 9, 5, FLAG_FUA);
    r.expect("FUA write");
    assert_eq!(m.durable(9, 5), w);
    assert_eq!(m.log()[1].cmd, 0x3D);
    assert_eq!(m.with(|m| m.flushes), 0);
    expect(&m, 0);
}

/// A disk that does not advertise FUA is not offered it. The layer refuses a forced write
/// (`UNSUPPORTED`, so callers fall back to write then flush), and so does the driver.
/// A plain write followed by a flush is on the medium.
/// Canary: returning `fua: true` in `caps` fails the capability assertion.
#[test]
fn a_disk_without_fua_is_not_asked_for_it() {
    let m = Mock::ncq(1, 0, 256, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert!(!hw.caps().fua);
    let (r, _) = layer_write(hw, 9, 5, FLAG_FUA);
    assert_eq!(r, Err(Failure::Refused(azos_devif::outcome::UNSUPPORTED)));
    let Claim::Tag(t) = hw.claim() else { panic!() };
    let seg = [0u8; SECTOR];
    assert!(hw.start(t, &HwCmd { op: HwOp::Write, lba: 0, sectors: 1, fua: true, segs: &[&seg] }).is_err());
    hw.release(t);
    let (r, w) = layer_write(hw, 9, 5, 0);
    r.expect("write");
    assert_eq!(flush(&hw), HwStatus::Ok);
    assert_eq!(m.durable(9, 5), w);
    assert_eq!(m.with(|m| m.fua_writes), 0);
    expect(&m, 0);
}

/// DATA SET MANAGEMENT is 06h with the TRIM bit in Features and one block in Count.
/// A 70000-sector range is two little-endian entries (65535, then 4465):
/// the 48-bit LBA, with the count in the top 16 bits, and the rest of the block zero.
/// Canaries: `<< 48` -> `<< 32` in `trim_ranges`; drop `f[3] = DSM_TRIM`.
#[test]
fn the_trim_command_and_its_range_block_are_laid_out_as_the_spec_has_them() {
    let f = dsm_trim_fis();
    assert_eq!(&f[..14], &[0x27, 0x80, 0x06, 0x01, 0, 0, 0, 0x40, 0, 0, 0, 0, 1, 0]);
    let mut b = [0xAAu8; 512];
    trim_ranges(0x12_3456_789A, 70000, &mut b);
    assert_eq!(&b[..8], &[0x9A, 0x78, 0x56, 0x34, 0x12, 0x00, 0xFF, 0xFF]);
    let second = 0x12_3456_789Au64 + 65535;
    let mut want = second.to_le_bytes();
    want[6..8].copy_from_slice(&((70_000u32 - 65535) as u16).to_le_bytes());
    assert_eq!(&b[8..16], &want);
    assert!(b[16..].iter().all(|&x| x == 0));
    assert_eq!(TRIM_MAX_SECTORS, 64 * 65535);
}

/// With TRIM advertised, a discard deallocates exactly those sectors and no neighbour.
/// It waits for queued reads to drain before DATA SET MANAGEMENT is issued.
/// Canaries: `max_discard_sectors: if self.trim {..} else {0}` -> `0` (the layer refuses);
/// `trim_ranges` called with `cmd.sectors / 2`.
#[test]
fn a_discard_trims_exactly_its_sectors() {
    let m = Mock::ncq(1, 0, 72_016, 32);
    m.with(|m| m.trim = true);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.caps().max_discard_sectors, TRIM_MAX_SECTORS);
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let neighbours = || [99usize, 108, 1999, 72_000].map(|s| m.disk(s, 1));
    let before = neighbours();
    q.discard(hw, 10, 0, &[(100, 8), (2000, 70_000)], true).expect("discard");
    let mut t = m.with(|m| m.trimmed.clone());
    t.sort();
    assert_eq!(t, vec![(100, 8), (2000, 65535), (2000 + 65535, 70_000 - 65535)]);
    assert_eq!(hw.queue_counts().3, 2, "the driver's count of TRIM commands");
    assert!(m.disk(100, 8).iter().all(|&b| b == 0));
    assert!(m.disk(2000, 70_000).iter().all(|&b| b == 0));
    assert!(neighbours() == before, "a sector next to a trimmed range changed");
    // Behind queued reads: issued once they are over.
    if MAX_SLOTS >= 3 {
        let tags = vec![start_read(hw, 10, 2), start_read(hw, 20, 2)];
        let Claim::Tag(d) = hw.claim() else { panic!() };
        hw.start(d, &HwCmd { op: HwOp::Discard, lba: 30, sectors: 4, fua: false, segs: &[] }).unwrap();
        let st = finish(hw, &[tags[0], tags[1], d]);
        assert_eq!(st, vec![HwStatus::Ok; 3]);
        for t in tags {
            hw.release(t);
        }
        hw.release(d);
        assert_eq!(*cmds(&m).last().unwrap(), 0x06);
    }
    expect(&m, 0);
}

/// Without TRIM, discard is refused and the disk is not touched. A disk that advertises TRIM and aborts it
/// ends `Unsupported`, not `Io`, and carries on.
/// Canaries: `HwOp::Discard if self.trim` -> `HwOp::Discard` (the model aborts and logs it);
/// `optional` false for TRIM (`Io`).
#[test]
fn a_disk_without_trim_is_not_asked_and_one_that_aborts_it_has_none() {
    let m = Mock::ncq(1, 0, 256, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.caps().max_discard_sectors, 0);
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    assert_eq!(q.discard(hw, 10, 0, &[(8, 8)], true), Err(Failure::Refused(azos_devif::outcome::UNSUPPORTED)));
    let Claim::Tag(d) = hw.claim() else { panic!() };
    assert!(hw.start(d, &HwCmd { op: HwOp::Discard, lba: 8, sectors: 8, fua: false, segs: &[] }).is_err());
    hw.release(d);
    assert!(!cmds(&m).contains(&0x06));

    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| {
        m.trim = true;
        m.trim_aborts = true;
    });
    let hw = new_ahci(&m, false);
    let (st, _) = run(&hw, &HwCmd { op: HwOp::Discard, lba: 8, sectors: 8, fua: false, segs: &[] });
    assert_eq!(st, HwStatus::Unsupported);
    assert_eq!(read(&hw, 8, 8), (HwStatus::Ok, m.disk(8, 8)));
    expect(&m, 0);
}
