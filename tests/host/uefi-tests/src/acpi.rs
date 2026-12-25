// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_uefi::acpi` on synthetic tables, and the tree `describe` starts, read back by the kernel's parser.

use crate::{memory, reserved, GIB, MIB, RUNTIME, STRIDE};
use azos_dtb::{dtb_node_prop, dtb_parse};
use azos_fdt_write::{unit, Fdt};
use azos_uefi::acpi::{table, AcpiError, PhysMem, Root, MAX_TABLE_LEN};
use azos_uefi::describe::{Banks, Gaps};
use azos_uefi::{describe, fdt, map};

pub struct Mem(pub Vec<(u64, Vec<u8>)>);

impl PhysMem for Mem {
    fn read(&self, pa: u64, len: usize) -> Option<&[u8]> {
        self.0.iter().find_map(|(base, b)| {
            let off = pa.checked_sub(*base)? as usize;
            b.get(off..off.checked_add(len)?)
        })
    }
}

pub fn seal(b: &mut [u8], at: usize) {
    b[at] = 0;
    b[at] = 0u8.wrapping_sub(b.iter().fold(0, |a: u8, &x| a.wrapping_add(x)));
}

pub fn sdt(sig: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 36];
    t[..4].copy_from_slice(sig);
    t.extend_from_slice(body);
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    seal(&mut t, 9);
    t
}

pub const RSDP: u64 = 0x1000;
const ROOT: u64 = 0x2000;

/// A machine whose root is an XSDT or an RSDT with `pointers`.
pub fn machine(xsdt: bool, pointers: &[u64]) -> Mem {
    let mut r = vec![0u8; if xsdt { 36 } else { 20 }];
    r[..8].copy_from_slice(b"RSD PTR ");
    if xsdt {
        r[15] = 2;
        r[20..24].copy_from_slice(&36u32.to_le_bytes());
        r[24..32].copy_from_slice(&ROOT.to_le_bytes());
    } else {
        r[16..20].copy_from_slice(&(ROOT as u32).to_le_bytes());
    }
    seal(&mut r[..20], 8);
    if xsdt {
        seal(&mut r, 32);
    }
    let body: Vec<u8> = pointers.iter().flat_map(|p| p.to_le_bytes()[..if xsdt { 8 } else { 4 }].to_vec()).collect();
    Mem(vec![(RSDP, r), (ROOT, sdt(if xsdt { b"XSDT" } else { b"RSDT" }, &body))])
}

fn root(m: &Mem) -> Result<(bool, Vec<u64>), AcpiError> {
    Root::find(m, RSDP, |_| ()).map(|r| (r.xsdt, r.pointers().collect()))
}

#[test]
fn both_roots_list_tables() {
    let far = [0x3000, 0x12_3456_7000];
    assert_eq!(root(&machine(true, &far)), Ok((true, far.to_vec())));
    assert_eq!(root(&machine(false, &[0x3000, 0x4000])), Ok((false, vec![0x3000, 0x4000])));
    assert_eq!(root(&machine(true, &[])), Ok((true, vec![])));
}

#[test]
fn damaged_root_refused() {
    for (which, byte, why) in [(0, 0, AcpiError::NoRsdp), (0, 9, AcpiError::BadRsdp), (0, 25, AcpiError::BadRsdp), (1, 0, AcpiError::BadRoot), (1, 40, AcpiError::BadRoot)] {
        let mut m = machine(true, &[0x3000]);
        m.0[which].1[byte] ^= 1;
        assert_eq!(root(&m), Err(why), "block {which} byte {byte}");
    }
    // Sound, but not the table the RSDP promised.
    let mut m = machine(true, &[0x3000]);
    m.0[1].1 = sdt(b"RSDT", &[0; 8]);
    assert_eq!(root(&m), Err(AcpiError::BadRoot));
}

#[test]
fn table_length_and_checksum_checked() {
    let good = sdt(b"SPCR", &[7; 44]);
    let read = |t: Vec<u8>| table(&Mem(vec![(0x3000, t)]), 0x3000).map(<[u8]>::len);
    assert_eq!(read(good.clone()), Some(80));
    let mut bad = good.clone();
    bad[50] ^= 1;
    assert_eq!(read(bad), None, "checksum");
    for len in [0u32, 35, 81, MAX_TABLE_LEN as u32 + 1, u32::MAX] {
        let mut bad = good.clone();
        bad[4..8].copy_from_slice(&len.to_le_bytes());
        seal(&mut bad, 9);
        assert_eq!(read(bad), None, "length {len}");
    }
    assert!(table(&Mem(vec![]), 0).is_none());
}

fn tree(m: &[u8]) -> Result<Vec<u8>, map::Error> {
    let mut out = vec![0xAA; 4096];
    let mut f = Fdt::new(&mut out);
    describe::root(&mut f, &[b"azos,acpi-machine"]);
    Banks::read(m, STRIDE)?.nodes(&mut f);
    describe::chosen(&mut f, 0x1_2345_6000, None, &Gaps::default());
    let n = f.finish().expect("fits");
    out.truncate(n);
    Ok(out)
}

/// What the kernel sees of an ACPI-only machine: its RAM, less what the firmware keeps, and where the tree came from.
#[test]
fn kernel_reads_described_machine() {
    let m = memory(&[
        (7, 4 * GIB, GIB, 0), (0, GIB, MIB, 0), (7, GIB + MIB, 9 * MIB, 0), (4, GIB + 10 * MIB, MIB, 0),
        (9, GIB + 11 * MIB, MIB, 0), (6, GIB + 12 * MIB, MIB, RUNTIME), (2, GIB + 13 * MIB, MIB, 0), (11, 64 * MIB, MIB, 0),
    ]);
    let t = tree(&m).unwrap();
    let mut kept = [(0, 0); 8];
    let n = map::kept_ranges(&m, STRIDE, &mut kept).unwrap();
    let mut out = vec![0; t.len() + fdt::room(n)];
    let len = fdt::with_reservations(&t, &kept[..n], &mut out).unwrap();
    let k = reserved(&out[..len]);
    assert_eq!(k.ram(), [(GIB + MIB, GIB + 12 * MIB), (GIB + 13 * MIB, GIB + 14 * MIB), (4 * GIB, 5 * GIB)]);
    assert!(k.keeps(GIB + 11 * MIB, GIB + 12 * MIB), "the ACPI tables stay");
    assert!(!k.keeps(GIB + 10 * MIB, GIB + 11 * MIB), "boot services give theirs up");
    // SAFETY: the tree is whole.
    let info = unsafe { dtb_parse(out.as_ptr()) }.unwrap();
    assert_eq!(azos_dtb::dtb_compatible_str(&info), b"azos,acpi-machine");
}

#[test]
fn origin_and_gaps_named() {
    let t = tree(&memory(&[(7, GIB, GIB, 0)])).unwrap();
    let chosen = (0..t.len() as u32).step_by(4).find(|&n| {
        // SAFETY: the tree is whole; the reader bounds the node offset.
        unsafe { dtb_node_prop(t.as_ptr(), n, b"azos,described-by") }.is_some()
    }).expect("marked");
    // SAFETY: as above.
    let prop = |name: &[u8]| unsafe { dtb_node_prop(t.as_ptr(), chosen, name) }.map(<[u8]>::to_vec);
    assert_eq!(prop(b"azos,described-by").unwrap(), b"acpi\0");
    assert_eq!(prop(b"azos,acpi-rsdp").unwrap(), 0x1_2345_6000u64.to_be_bytes());
    let missing = prop(b"azos,missing").unwrap();
    assert!(missing.split(|&b| b == 0).filter(|s| !s.is_empty()).eq(describe::MISSING.iter().copied()));
}

#[test]
fn too_many_banks_refused() {
    let banks = |n: u64| memory(&(0..n).map(|i| (7, 2 * i * MIB, MIB, 0)).collect::<Vec<_>>());
    assert!(tree(&banks(describe::MAX_BANKS as u64)).is_ok());
    assert_eq!(tree(&banks(describe::MAX_BANKS as u64 + 1)), Err(map::Error::OutputFull { count: describe::MAX_BANKS + 1 }));
    assert_eq!(tree(&memory(&[(0, GIB, GIB, 0)])), Err(map::Error::NoRam));
}

#[test]
fn short_buffer_gives_no_tree() {
    for size in [0, 40, 56, 120] {
        let mut out = vec![0; size];
        let mut f = Fdt::new(&mut out);
        f.begin(b"");
        f.begin(unit("memory", GIB).bytes());
        f.reg(GIB, GIB);
        f.end();
        f.end();
        assert_eq!(f.finish(), None, "{size} bytes");
    }
}
