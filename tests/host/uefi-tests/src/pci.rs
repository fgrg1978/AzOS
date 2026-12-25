// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_uefi::pci`: the firmware's evaluated resources, and the `ranges` the kernel decodes from them.

use crate::acpi::Mem;
use crate::{GIB, MIB};
use azos_dtb::{dtb_pci_host, PciHost, PciWindow};
use azos_fdt_write::Fdt;
use azos_uefi::acpi::McfgEntry;
use azos_uefi::pci::{node, Bridge, Window, MAX_WINDOWS};

pub const AT: u64 = 0x9000;

/// An ACPI QWORD address-space descriptor: `(type, flags, address, offset, bytes)`.
pub fn descriptors(list: &[(u8, u8, u64, u64, u64)]) -> Vec<u8> {
    let mut out: Vec<u8> = list.iter().flat_map(|&(kind, flags, address, offset, len)| {
        let mut d = [0u8; 46];
        d[..6].copy_from_slice(&[0x8a, 0x2b, 0, kind, 0, flags]);
        for (at, v) in [(14, address), (22, address.wrapping_add(len).wrapping_sub(1)), (30, offset), (38, len)] {
            d[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        d
    }).collect();
    out.extend([0x79, 0]);
    out
}

pub fn bridge(segment: u32, list: &[(u8, u8, u64, u64, u64)]) -> Result<Bridge, &'static str> {
    Bridge::read(&Mem(vec![(AT, descriptors(list))]), AT, segment)
}

const ECAM: McfgEntry = McfgEntry { base: 0x40_1000_0000, segment: 0, bus_start: 0, bus_end: 255 };

fn host(e: McfgEntry, bridges: &[Bridge]) -> Result<Option<PciHost>, &'static str> {
    let mut out = vec![0; 8192];
    let mut f = Fdt::new(&mut out);
    f.begin(b"");
    f.u32("#address-cells", 2);
    f.u32("#size-cells", 2);
    let written = node(&mut f, &e, bridges, |_, _| Ok(()), |_| Ok(()))?;
    f.end();
    f.finish().expect("fits");
    // SAFETY: the tree is whole.
    let host = unsafe { dtb_pci_host(out.as_ptr()) };
    assert_eq!(host.is_some(), written);
    Ok(host)
}

/// Canary `pci-offset-ignored`: the bus address is what the CPU's plus the translation gives, both ways.
#[test]
fn windows_reach_kernel() {
    // I/O first, as firmware lists it; the memory window sits 256 GiB up for the CPU and at 256 MiB on the bus.
    let b = bridge(0, &[
        (1, 0, 0x3eff_0000, 0xffff_ffff_c101_0000, 0x1_0000),
        (0, 6, 0x5000_0000, 0, 16 * MIB),
        (0, 0, 0x40_0000_0000, 0u64.wrapping_sub(0x3f_f000_0000), 32 * MIB),
        (0, 6, 512 * GIB, 0, GIB),
        (2, 0, 0, 0, 256),
    ]).unwrap();
    let h = host(ECAM, &[b]).unwrap().unwrap();
    assert_eq!((h.ecam_base, h.ecam_size, h.io), (ECAM.base, 256 * MIB, None));
    assert_eq!(h.mem32, Some(PciWindow { cpu_base: 0x40_0000_0000, bus_base: 0x1000_0000, size: 32 * MIB, prefetchable: false }));
    assert_eq!(h.mem64, Some(PciWindow { cpu_base: 512 * GIB, bus_base: 512 * GIB, size: GIB, prefetchable: true }));
}

#[test]
fn first_bus_window_first() {
    let far = bridge(0, &[(2, 0, 0x80, 0, 0x80), (0, 0, 0x6000_0000, 0, MIB)]).unwrap();
    let near = bridge(0, &[(2, 0, 0, 0, 0x80), (0, 0, 0x5000_0000, 0, MIB)]).unwrap();
    let other = bridge(1, &[(2, 0, 0, 0, 0x80), (0, 0, 0x4000_0000, 0, MIB)]).unwrap();
    let mem32 = |e, b: &[Bridge]| host(e, b).unwrap().map(|h| h.mem32.unwrap().cpu_base);
    assert_eq!(mem32(ECAM, &[other, far, near]), Some(0x5000_0000));
    assert_eq!(mem32(McfgEntry { segment: 1, ..ECAM }, &[other, far, near]), Some(0x4000_0000));
    assert_eq!(host(ECAM, &[near, near]), Err("two PCI root bridges on one bus"));
    // The table's address is bus 0's.
    let h = host(McfgEntry { bus_start: 0x80, ..ECAM }, &[far]).unwrap().unwrap();
    assert_eq!((h.ecam_base, h.ecam_size), (ECAM.base + 128 * MIB, 128 * MIB));
}

/// Canary `pci-window-guessed`: the kernel would take its own machine's window for the missing one.
#[test]
fn no_window_no_bridge() {
    assert_eq!(host(ECAM, &[]), Ok(None));
    let high = bridge(0, &[(0, 0, 512 * GIB, 0, GIB)]).unwrap();
    assert_eq!(host(ECAM, &[high]), Ok(None));
    // A window on the second bridge does not serve the first.
    let far = bridge(0, &[(2, 0, 0x80, 0, 0x80), (0, 0, 0x6000_0000, 0, MIB)]).unwrap();
    assert_eq!(host(ECAM, &[high, far]), Ok(None));
}

#[test]
fn damaged_resources_refused() {
    let read = |b: Vec<u8>| Bridge::read(&Mem(vec![(AT, b)]), AT, 0);
    let good = descriptors(&[(0, 0, GIB, 0, MIB)]);
    assert_eq!(read(good.clone()).unwrap().windows(), [Window { prefetchable: false, address: GIB, offset: 0, len: MIB }]);
    assert!(read(good[..46].to_vec()).is_err(), "no end tag");
    assert!(read(good[..20].to_vec()).is_err(), "cut");
    for byte in [0, 1, 2] {
        let mut bad = good.clone();
        bad[byte] ^= 1;
        assert!(read(bad).is_err(), "byte {byte}");
    }
    assert!(bridge(0, &[(0, 0, u64::MAX - 4095, 0, 8192)]).is_err(), "wraps for the CPU");
    assert!(bridge(0, &[(0, 0, GIB, u64::MAX - GIB - 4095, 8192)]).is_err(), "wraps on the bus");
    let many = |n: usize| bridge(0, &vec![(0, 0, GIB, 0, MIB); n]).map(|b| b.windows().len());
    assert_eq!(many(MAX_WINDOWS), Ok(MAX_WINDOWS));
    assert!(many(MAX_WINDOWS + 1).is_err());
}
