// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Seeded UEFI memory maps and configuration tables through the converter to PVH boot information.

use super::bootinfo::{MemEntry, E820_ACPI, E820_RAM, E820_RESERVED};
use super::efi::{self, Error};

const STRIDE: usize = 48;

/// What a PC calls memory: RAM below and above the hole, the ACPI tables, and the RAM its firmware took, which touches the
/// RAM. The hole's fixed registers are not.
///
/// Canary: report every reserved entry, or none.
#[test]
fn firmware_memory_is_listed() {
    let e = |addr, size, kind| MemEntry { addr, size, kind, reserved: 0 };
    let map = [
        e(0, 0x9_fc00, E820_RAM), e(0x10_0000, 0x7fe0_0000, E820_RAM), e(0x7ff0_0000, 0x10_0000, E820_RESERVED),
        e(0x8010_0000, 0x1000, E820_ACPI), e(0xe000_0000, 0x1000_0000, E820_RESERVED), e(0xfed4_0000, 0x5000, E820_RESERVED),
        e(0x1_0000_0000, 0x4000_0000, E820_RAM), e(0x5000, 0, E820_RAM),
    ];
    let mut seen = Vec::new();
    super::bootinfo::for_each_memory(&map, |base, size| seen.push((base, size)));
    assert_eq!(seen, [(0, 0x9_fc00), (0x10_0000, 0x7fe0_0000), (0x7ff0_0000, 0x10_0000), (0x8010_0000, 0x1000), (0x1_0000_0000, 0x4000_0000)]);
    let mut fixed = Vec::new();
    super::bootinfo::for_each_fixed(&map, |base, size| fixed.push((base, size)));
    assert_eq!(fixed, [(0xe000_0000, 0x1000_0000), (0xfed4_0000, 0x5000)], "the rest of what is reserved");
}

fn map(descs: &[(u32, u64, u64)]) -> Vec<u8> {
    let mut v = vec![0u8; descs.len() * STRIDE];
    for (i, &(ty, base, pages)) in descs.iter().enumerate() {
        let d = &mut v[i * STRIDE..];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&base.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
    }
    v
}

fn convert(descs: &[(u32, u64, u64)]) -> Result<Vec<MemEntry>, Error> {
    let mut out = [MemEntry::default(); 8];
    efi::to_e820(&map(descs), STRIDE, &mut out).map(|n| out[..n].to_vec())
}

#[test]
fn sort_and_merge() {
    let got = convert(&[
        (7, 0x10_0000, 16),
        (2, 0x20_0000, 4),
        (7, 0, 1),
        (4, 0x11_0000, 16),
    ])
    .unwrap();
    assert_eq!(got.len(), 3);
    assert_eq!((got[0].addr, got[0].kind), (0, E820_RAM));
    assert_eq!(
        (got[1].addr, got[1].size, got[1].kind),
        (0x10_0000, 0x2_0000, E820_RAM)
    );
    assert_eq!((got[2].addr, got[2].kind), (0x20_0000, E820_RESERVED));
}

#[test]
fn reserved_and_acpi_types() {
    let got = convert(&[
        (7, 0, 256),
        (1, 0x10_0000, 1),
        (6, 0x10_1000, 1),
        (9, 0x10_2000, 1),
    ])
    .unwrap();
    assert_eq!(got[1].kind, E820_RESERVED);
    assert_eq!(got[1].size, 0x2000);
    assert_eq!(got[2].kind, E820_ACPI);
}

#[test]
fn overlapping_map_refused() {
    assert_eq!(convert(&[(7, 0, 16), (6, 0x8000, 16)]), Err(Error::Overlap));
}

#[test]
fn map_keeps_hole() {
    let got = convert(&[(7, 0, 16), (7, 0x20_0000, 16)]).unwrap();
    assert_eq!(got.len(), 2);
}

#[test]
fn malformed_descriptors_refused() {
    assert_eq!(convert(&[(7, 0x1800, 1)]), Err(Error::Misaligned));
    assert_eq!(convert(&[(7, 0, 0)]), Err(Error::Empty));
    assert_eq!(convert(&[(7, u64::MAX & !0xFFF, 2)]), Err(Error::Wraps));
    assert_eq!(convert(&[(7, 0, u64::MAX / 2)]), Err(Error::Wraps));
}

#[test]
fn ramless_map_refused() {
    assert_eq!(
        convert(&[(0, 0, 16), (10, 0x10_0000, 1)]),
        Err(Error::NoRam)
    );
}

#[test]
fn short_stride_refused() {
    let mut out = [MemEntry::default(); 4];
    assert_eq!(efi::to_e820(&[0; 80], 32, &mut out), Err(Error::BadStride));
    assert_eq!(efi::to_e820(&[0; 80], 44, &mut out), Err(Error::BadStride));
}

#[test]
fn full_output_refused() {
    let mut out = [MemEntry::default(); 1];
    let m = map(&[(7, 0, 1), (0, 0x10_0000, 1), (0, 0x10_1000, 1), (7, 0x20_0000, 1)]);
    assert_eq!(efi::to_e820(&m, STRIDE, &mut out), Err(Error::OutputFull { count: 3 }));

    let mut out = [MemEntry::default(); super::bootinfo::MAX_MEM_ENTRIES];
    let count = out.len() + 6;
    let descs: Vec<_> = (0..count).map(|i| (7, i as u64 * 8192, 1)).collect();
    assert_eq!(efi::to_e820(&map(&descs), STRIDE, &mut out), Err(Error::OutputFull { count }));
}

#[test]
fn partial_descriptor_refused() {
    let mut m = map(&[(7, 0, 16)]);
    m.extend_from_slice(&[0xff; 20]);
    let mut out = [MemEntry::default(); 2];
    assert_eq!(efi::to_e820(&m, STRIDE, &mut out), Err(Error::BadStride));
}

fn table(guid: &[u8; 16], ptr: u64) -> Vec<u8> {
    let mut v = guid.to_vec();
    v.extend_from_slice(&ptr.to_le_bytes());
    v
}

#[test]
fn acpi20_wins() {
    let mut t = table(&efi::GUID_ACPI10, 0x1000);
    t.extend(table(&efi::GUID_SMBIOS3, 0x3000));
    assert_eq!(efi::rsdp(&t), Some(0x1000));
    t.extend(table(&efi::GUID_ACPI20, 0x2000));
    assert_eq!(efi::rsdp(&t), Some(0x2000));
    assert_eq!(efi::config_table(&t, &efi::GUID_SMBIOS3), Some(0x3000));
}

#[test]
fn invalid_tables_refused() {
    assert_eq!(efi::rsdp(&table(&efi::GUID_ACPI20, 0)), None);
    assert_eq!(efi::rsdp(&[]), None);
    let mut t = table(&efi::GUID_ACPI20, 0x2000);
    t.push(0);
    assert_eq!(efi::rsdp(&t), None);
}

#[test]
fn runtime_attribute_reserves_ram() {
    let mut m = map(&[(7, 0, 1), (7, 0x1000, 1)]);
    m[32..40].copy_from_slice(&(1u64 << 63).to_le_bytes());
    let mut out = [MemEntry::default(); 2];
    assert_eq!(efi::to_e820(&m, STRIDE, &mut out), Ok(2));
    assert_eq!(out[0].kind, E820_RESERVED);
}

#[test]
fn gop_validates_extent_and_masks() {
    let rgb = efi::gop(0x1000, 4096, 32, 16, 64, 0, [0; 3]).unwrap();
    assert_eq!((rgb.pitch, rgb.red_shift, rgb.blue_shift), (256, 0, 16));
    assert_eq!(efi::gop(0x1000, 4095, 32, 16, 64, 1, [0; 3]), None);
    assert_eq!(
        efi::gop(0x1000, 4096, 32, 16, 64, 2, [0xff, 0xff, 0xff00]),
        None
    );
    assert_eq!(
        efi::gop(0x1000, 4096, 32, 16, 64, 2, [0, 0xff, 0xff00]),
        None
    );
    assert_eq!(efi::gop(0x1000, 4096, 32, 16, 64, 3, [0; 3]), None);
}

#[test]
fn rsdp_checks_both_checksums() {
    let mut r = [0u8; 36];
    r[..8].copy_from_slice(b"RSD PTR ");
    r[15] = 2;
    r[20] = 36;
    r[8] = 0u8.wrapping_sub(r[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b)));
    r[32] = 0u8.wrapping_sub(r.iter().fold(0u8, |a, &b| a.wrapping_add(b)));
    assert!(efi::valid_rsdp(&r));
    r[33] ^= 1;
    assert!(!efi::valid_rsdp(&r));
    assert!(!efi::valid_rsdp(&r[..20]));
}

#[test]
fn gop_refuses_ram_alias() {
    let fb = efi::gop(0x1000, 4096, 32, 16, 64, 0, [0; 3]).unwrap();
    assert!(efi::gop_range(&map(&[(11, 0x1000, 1)]), STRIDE, fb));
    assert!(efi::gop_range(&map(&[(7, 0x2000, 1)]), STRIDE, fb));
    assert!(!efi::gop_range(&map(&[(2, 0x1000, 1)]), STRIDE, fb));
}

#[test]
fn rsdp_requires_readable_extent() {
    let m = map(&[(9, 0x1000, 1), (11, 0x2000, 1)]);
    assert!(efi::firmware_range(&m, STRIDE, 0x1000, 36, 1 << 32));
    assert!(!efi::firmware_range(&m, STRIDE, 0x1ff0, 36, 1 << 32));
    assert!(!efi::firmware_range(&m, STRIDE, 0x2000, 36, 1 << 32));
}

#[test]
fn stale_exit_retries_fresh_attempt() {
    let mut keys = 0;
    let result = efi::exit_with_retry(|| {
        keys += 1;
        if keys == 1 {
            Err(efi::ExitError::StaleKey)
        } else {
            Ok(())
        }
    });
    assert_eq!(result, Ok(()));
    assert_eq!(keys, 2);
}

#[test]
fn exit_retry_is_bounded() {
    let mut n = 0;
    assert_eq!(
        efi::exit_with_retry(|| {
            n += 1;
            Err(efi::ExitError::StaleKey)
        }),
        Err(efi::ExitError::StaleKey)
    );
    assert_eq!(n, 4);
    assert_eq!(
        efi::exit_with_retry(|| Err(efi::ExitError::Firmware)),
        Err(efi::ExitError::Firmware)
    );
}

#[test]
fn descriptor_limit_enforced() {
    let m = vec![0; STRIDE * (efi::MAX_DESCRIPTORS + 1)];
    let mut out = [MemEntry::default(); 2];
    assert_eq!(
        efi::to_e820(&m, STRIDE, &mut out),
        Err(Error::TooManyDescriptors)
    );
}

#[test]
fn unknown_and_persistent_types_reserved() {
    for ty in [0, 1, 2, 5, 6, 11, 12, 13, 14, 15, u32::MAX] {
        assert_eq!(efi::e820_kind(ty), E820_RESERVED);
    }
}

#[test]
fn smbios64_can_be_above_4gib() {
    let base = 1u64 << 32;
    let m = map(&[(9, base, 1)]);
    assert!(!efi::firmware_range(&m, STRIDE, base, 24, 1 << 32));
    assert!(efi::firmware_range(&m, STRIDE, base, 24, u64::MAX));
}

#[test]
fn unreadable_secure_boot_is_unknown() {
    use efi::SecureBootState;
    for (secure, setup, expected) in [
        (Some(1), Some(0), "enabled"),
        (Some(0), Some(0), "disabled"),
        (Some(0), Some(1), "disabled"),
        (Some(1), Some(1), "unknown"),
        (Some(2), Some(0), "unknown"),
        (Some(0), Some(2), "unknown"),
        (None, Some(0), "unknown"),
        (Some(0), None, "unknown"),
    ] {
        let state = SecureBootState::read(|name| match name {
            "SecureBoot" => secure,
            "SetupMode" => setup,
            _ => panic!("unexpected EFI variable: {name}"),
        });
        assert_eq!(state.label(), expected);
    }
    assert_eq!(SecureBootState::default().label(), "unknown");
}
