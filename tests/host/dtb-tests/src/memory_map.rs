// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The RAM banks and the firmware's reservations of a tree (`dtb_mem_map`).

use crate::device_nodes::{be32, be64, cstr, B};
use azos_dtb::{dtb_mem_map, dtb_parse, BootMemMap, MemMapError, MAX_RAM_BANKS, MAX_RESERVED};

const PAGE: u64 = 4096;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

fn map(blob: &[u8]) -> Result<BootMemMap, MemMapError> {
    let mut m = BootMemMap::EMPTY;
    dtb_mem_map(azos_dtb::check(&blob).expect("a whole tree"), PAGE, &mut m).map(|()| m)
}

fn reg(ranges: &[(u64, u64)]) -> Vec<u8> {
    ranges.iter().flat_map(|&(b, s)| [be64(b), be64(s)].concat()).collect()
}

/// A root with two-cell addresses and sizes around `nodes`.
fn tree(nodes: impl FnOnce(&mut B)) -> Vec<u8> {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    nodes(&mut b);
    b.end().blob()
}

fn bank(b: &mut B, name: &str, ranges: &[(u64, u64)]) {
    b.begin(name).prop("device_type", &cstr("memory")).prop("reg", &reg(ranges)).end();
}

fn holes(m: &BootMemMap, start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut v = vec![];
    m.holes(start, end, |s, e| v.push((s, e)));
    v
}

#[test]
fn all_reg_entries_are_banks() {
    let blob = tree(|b| bank(b, "memory@0", &[(0, GIB), (4 * GIB, 2 * GIB)]));
    let m = map(&blob).unwrap();
    assert_eq!(m.ram(), [(0, GIB), (4 * GIB, 6 * GIB)]);
    assert_eq!(holes(&m, 0, 6 * GIB), [(GIB, 4 * GIB)]);
}

#[test]
fn all_memory_nodes_are_banks() {
    // The second one first: document order is not address order.
    let blob = tree(|b| {
        bank(b, "memory@200000000", &[(8 * GIB, GIB)]);
        bank(b, "memory@80000000", &[(2 * GIB, GIB)]);
    });
    assert_eq!(map(&blob).unwrap().ram(), [(2 * GIB, 3 * GIB), (8 * GIB, 9 * GIB)]);
    let info = dtb_parse(azos_dtb::check(&blob).expect("a whole tree")).unwrap();
    assert_eq!((info.mem_base as u64, info.mem_size as u64), (2 * GIB, 7 * GIB), "the span of both");
}

#[test]
fn touching_banks_merge() {
    // QEMU's `virt` with two NUMA nodes.
    let blob = tree(|b| {
        bank(b, "memory@40000000", &[(GIB, 2 * GIB)]);
        bank(b, "memory@c0000000", &[(3 * GIB, 2 * GIB)]);
    });
    assert_eq!(map(&blob).unwrap().ram(), [(GIB, 5 * GIB)]);
}

#[test]
fn disabled_bank_not_ram() {
    let blob = tree(|b| {
        bank(b, "memory@0", &[(0, GIB)]);
        b.begin("memory@100000000").prop("reg", &reg(&[(4 * GIB, GIB)])).prop("status", &cstr("disabled")).end();
        b.begin("memory@200000000").prop("status", &cstr("okay")).prop("reg", &reg(&[(8 * GIB, GIB)])).end();
    });
    assert_eq!(map(&blob).unwrap().ram(), [(0, GIB), (8 * GIB, 9 * GIB)]);
}

#[test]
fn banks_keep_whole_pages() {
    let blob = tree(|b| bank(b, "memory@0", &[(0x800, GIB), (2 * GIB, 0x7ff)]));
    assert_eq!(map(&blob).unwrap().ram(), [(PAGE, GIB)]);
}

#[test]
fn reservation_block_kept() {
    let mut b = B::new();
    b.reserve = vec![(0x10_0800, 0x1000), (0x20_0000, 0x10)];
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    bank(&mut b, "memory@0", &[(0, GIB)]);
    let m = map(&b.end().blob()).unwrap();
    assert_eq!(m.reserved(), [(0x10_0000, 0x10_2000), (0x20_0000, 0x20_1000)]);
    assert!(m.no_map().is_empty(), "the block says nothing about mapping");
}

#[test]
fn reserved_memory_children_kept() {
    let blob = tree(|b| {
        bank(b, "memory@0", &[(0, GIB)]);
        b.begin("reserved-memory").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2)).prop("ranges", &[]);
        b.begin("tee@100000").prop("reg", &reg(&[(MIB, MIB)])).prop("no-map", &[]).end();
        b.begin("cma@800000").prop("compatible", &cstr("shared-dma-pool")).prop("reusable", &[])
            .prop("reg", &reg(&[(8 * MIB, MIB)])).end();
        b.begin("off@a00000").prop("reg", &reg(&[(10 * MIB, MIB)])).prop("status", &cstr("disabled")).end();
        // Placed by the OS, which places none.
        b.begin("dynamic").prop("size", &be64(MIB)).end();
        b.end();
    });
    let m = map(&blob).unwrap();
    assert_eq!(m.reserved(), [(MIB, 2 * MIB), (8 * MIB, 9 * MIB)]);
    assert_eq!(m.no_map(), [(MIB, 2 * MIB)]);
    assert!(m.keeps(MIB, MIB + PAGE) && !m.keeps(MIB, 3 * MIB));
}

#[test]
fn mixed_cell_widths() {
    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(1)).prop("#size-cells", &be32(2));
    b.begin("memory@80000000").prop("reg", &[be32(0x8000_0000), be64(6 * GIB)].concat()).end();
    assert_eq!(map(&b.end().blob()).unwrap().ram(), [(2 * GIB, 8 * GIB)]);
}

/// Two banks 4 MiB apart and the secure monitor's no-map range (fixtures/rpi5-bcm2712.dts).
#[test]
fn rpi5_banks_and_firmware_range() {
    let m = map(include_bytes!("../fixtures/rpi5-bcm2712.dtb")).unwrap();
    assert_eq!(m.ram(), [(0, 0x3fc0_0000), (GIB, 8 * GIB)]);
    assert_eq!(m.no_map(), [(0, 0x8_0000)]);
    assert_eq!(holes(&m, 0, 8 * GIB), [(0x3fc0_0000, GIB)]);
}

#[test]
fn unreadable_reservation_refused() {
    let with = |value: &[u8]| {
        map(&tree(|b| {
            bank(b, "memory@0", &[(0, GIB)]);
            b.begin("reserved-memory").begin("x@0").prop("reg", value).end().end();
        })).err()
    };
    assert_eq!(with(&reg(&[(MIB, MIB)])), None);
    assert_eq!(with(&reg(&[(u64::MAX - 1, 2)])), Some(MemMapError::BadReservation), "past the end of the address space");
    assert_eq!(with(&reg(&[(MIB, MIB)])[..12]), Some(MemMapError::BadReservation), "half an entry");

    let mut b = B::new();
    b.begin("").prop("#address-cells", &be32(3)).prop("#size-cells", &be32(2));
    b.begin("reserved-memory").begin("x@0").prop("reg", &[0; 20]).end().end();
    assert_eq!(map(&b.end().blob()).err(), Some(MemMapError::BadReservation), "three address cells");
}

#[test]
fn reservation_never_dropped() {
    let kept = |n: u64| {
        let mut b = B::new();
        b.reserve = (0..n).map(|i| (2 * i * PAGE + PAGE, PAGE)).collect();
        map(&b.begin("").end().blob()).map(|m| m.reserved().len())
    };
    assert_eq!(kept(MAX_RESERVED as u64), Ok(MAX_RESERVED));
    assert_eq!(kept(MAX_RESERVED as u64 + 1), Err(MemMapError::TooManyReservations));
}

#[test]
fn damaged_tree_refused() {
    use azos_dtb::{check, Damage};
    let mut open = B::new();
    open.begin("").begin("reserved-memory").end();
    assert_eq!(check(&open.blob()).err(), Some(Damage::Nesting), "the root never closes");

    let mut blob = tree(|b| bank(b, "memory@0", &[(0, GIB)]));
    let past = (blob.len() as u32 - 8) & !7;
    blob[16..20].copy_from_slice(&past.to_be_bytes());
    assert!(matches!(check(&blob).err(), Some(Damage::Reservations | Damage::Layout)), "the reservation block runs off the blob");
}

#[test]
fn dropped_ram_counted() {
    let banks: Vec<_> = (0..MAX_RAM_BANKS as u64 + 1).map(|i| (2 * i * GIB, GIB)).collect();
    let m = map(&tree(|b| bank(b, "memory@0", &banks))).unwrap();
    assert_eq!((m.ram().len(), m.dropped_ram()), (MAX_RAM_BANKS, GIB));

    let m = map(&tree(|b| bank(b, "memory@0", &[(0, GIB), (u64::MAX - PAGE, 2 * PAGE)]))).unwrap();
    assert_eq!((m.ram(), m.dropped_ram()), (&[(0, GIB)][..], 2 * PAGE));
}

#[test]
fn full_table_joins_banks() {
    let mut m = BootMemMap::EMPTY;
    for i in 0..MAX_RAM_BANKS as u64 {
        m.add_ram(PAGE, 2 * i * GIB, GIB);
    }
    m.add_ram(PAGE, GIB, GIB);
    assert_eq!((m.ram().len(), m.ram()[0], m.ram()[1]), (MAX_RAM_BANKS - 1, (0, 3 * GIB), (4 * GIB, 5 * GIB)));
    m.add_ram(PAGE, 0, u64::MAX & !(PAGE - 1));
    assert_eq!((m.ram().len(), m.dropped_ram()), (1, 0));
}

const IMAGE: (u64, u64) = (2 * MIB, 34 * MIB);

/// 32 bytes a page.
fn need(span: u64) -> u64 {
    span / PAGE * 32
}

#[test]
fn descriptors_clear_of_reservations() {
    // 16 GiB of RAM: 128 MiB of descriptors, over where QEMU leaves the tree if they followed the image.
    let mut b = B::new();
    b.reserve = vec![(130 * MIB, 4 * MIB)];
    b.begin("").prop("#address-cells", &be32(2)).prop("#size-cells", &be32(2));
    bank(&mut b, "memory@0", &[(0, 16 * GIB)]);
    let m = map(&b.end().blob()).unwrap();
    let dtb = (128 * MIB, 129 * MIB);
    assert_eq!(m.fit(0, 16 * GIB, IMAGE, dtb, need), Some((16 * GIB, 134 * MIB)));
    assert_eq!(m.fit(0, GIB, IMAGE, dtb, need), Some((GIB, IMAGE.1)), "8 MiB fit below the tree");
}

#[test]
fn undescribable_banks_left_out() {
    // The image's bank holds 220 MiB after the image; the far bank needs over 1 GiB of descriptors.
    let m = map(&tree(|b| bank(b, "memory@0", &[(0, 254 * MIB), (GIB, GIB), (128 * GIB, GIB)]))).unwrap();
    assert_eq!(m.fit(0, 129 * GIB, IMAGE, (0, 0), need), Some((2 * GIB, IMAGE.1)));
    let m = map(&tree(|b| bank(b, "memory@0", &[(0, 34 * MIB), (GIB, GIB)]))).unwrap();
    assert_eq!(m.fit(0, 2 * GIB, IMAGE, (0, 0), need), None, "the image fills its bank");
}

#[test]
fn mappable_blocks() {
    let blob = tree(|b| {
        bank(b, "memory@0", &[(0, 961 * MIB), (4 * GIB, GIB)]);
        b.begin("reserved-memory").begin("tee@0").prop("reg", &reg(&[(4 * MIB, 3 * MIB)])).prop("no-map", &[]).end().end();
    });
    let m = map(&blob).unwrap();
    let block = |mib: u64| m.mappable(mib * MIB, (mib + 2) * MIB);
    assert!(block(0) && block(960), "the block that holds the end of a bank is RAM");
    assert!(!block(962) && !block(1024) && block(4096), "a hole between banks");
    assert!(!block(4) && block(6), "inside a no-map range, and one that only reaches into it");
}

#[test]
fn packed_ranges_leave_nothing_out() {
    let banks = [(0, 1), (4, 5), (8, 9)];
    let pack = |n: usize| {
        let mut out = vec![(0, 0); n];
        let k = azos_dtb::pack_ranges(banks.into_iter(), &mut out);
        out.truncate(k);
        out
    };
    assert_eq!(pack(4), banks);
    assert_eq!(pack(2), [(0, 1), (4, 9)]);
    assert_eq!(pack(1), [(0, 9)]);
    assert!(pack(0).is_empty());
}
