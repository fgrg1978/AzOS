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
    let rgb = azos_uefi::screen::gop(0x1000, 4096, 32, 16, 64, 0, [0; 3]).unwrap();
    assert_eq!((rgb.pitch, rgb.red_shift, rgb.blue_shift), (256, 0, 16));
    assert_eq!(azos_uefi::screen::gop(0x1000, 4095, 32, 16, 64, 1, [0; 3]), None);
    assert_eq!(
        azos_uefi::screen::gop(0x1000, 4096, 32, 16, 64, 2, [0xff, 0xff, 0xff00]),
        None
    );
    assert_eq!(
        azos_uefi::screen::gop(0x1000, 4096, 32, 16, 64, 2, [0, 0xff, 0xff00]),
        None
    );
    assert_eq!(azos_uefi::screen::gop(0x1000, 4096, 32, 16, 64, 3, [0; 3]), None);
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
    let fb = azos_uefi::screen::gop(0x1000, 4096, 32, 16, 64, 0, [0; 3]).unwrap();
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

/// Mutations: drop the signature-type check (an MBR disk's signature is then taken for a GUID), or the root bridge's UID.
/// Mutants `efi-mbr-unnamed`, `efi-usb-unseen`, `efi-bare-disk-unnamed`, `efi-ram-disk-named`, `efi-blocks-unasked`, `efi-network-named`,
/// `efi-lost-path-unnamed`, `efi-no-path-unasked`.
#[test]
fn device_path_names_the_partition() {
    let node = |ty: u8, sub: u8, body: &[u8]| {
        let mut n = vec![ty, sub];
        n.extend(((body.len() + 4) as u16).to_le_bytes());
        n.extend_from_slice(body);
        n
    };
    let disk = |signature: [u8; 16], kind: u8| {
        let mut b = vec![0u8; 38];
        b[20..36].copy_from_slice(&signature);
        (b[36], b[37]) = (kind, kind);
        node(4, 1, &b)
    };
    let from = |root: u8, nodes: &[Vec<u8>]| {
        let mut p = node(2, 1, &[0xD0, 0x41, 0x03, 0x0A, root, 0, 0, 0]);
        p.extend(nodes.concat());
        p.extend(node(0x7f, 0xff, &[]));
        p
    };
    // One PCI step, function 1 of device 3, before the rest.
    let pci = |function: u8, device: u8| node(1, 1, &[function, device]);
    let path = |nodes: &[Vec<u8>]| from(0, &[vec![pci(1, 3)], nodes.to_vec()].concat());
    // A partition's path names it by itself.
    let named = |p: Vec<u8>| azos_uefi::disk::boot_disk(false, |i| p[i]);
    let guid = [7u8; 16];
    let at = |steps: &[[u8; 2]]| {
        let mut b = efi::BootPath { partition: guid, steps: steps.len() as u32, named: true, ..Default::default() };
        b.pci[..steps.len()].copy_from_slice(steps);
        Some(b)
    };
    assert_eq!(named(path(&[disk(guid, 2)])), at(&[[3, 1]]), "device, then function");
    assert_eq!(named(path(&[pci(0, 2), node(3, 23, &[0; 12]), disk(guid, 2)])), at(&[[3, 1], [2, 0]]), "behind a bridge");
    // A SATA disk: its HBA port, unless a port multiplier is in between.
    let sata = |port: u16, multiplier: u16| node(3, 0x12, &[port.to_le_bytes(), multiplier.to_le_bytes(), [0, 0]].concat());
    let port = |s: Vec<u8>| named(path(&[s, disk(guid, 2)])).map(|b| b.sata);
    assert_eq!(port(sata(4, 0xFFFF)), Some(5));
    assert_eq!(port(sata(4, 1)), Some(0));
    assert_eq!(port(sata(0xFFFF, 0xFFFF)), Some(0));
    // The partition is named even where the way to the disk cannot be followed.
    let steps = |p| named(p).map(|b| (b.partition, b.steps));
    assert_eq!(steps(from(1, &[pci(1, 3), disk(guid, 2)])), Some((guid, 0)), "another root bridge");
    assert_eq!(steps(from(0, &[disk(guid, 2)])), Some((guid, 0)), "no PCI step");
    assert_eq!(steps(path(&[pci(0, 0), pci(0, 0), pci(0, 0), pci(0, 0), disk(guid, 2)])), Some((guid, 0)), "a path cut short would lead elsewhere");
    assert_eq!(named(path(&[disk(guid, 2), node(4, 4, &[0; 6])])), at(&[[3, 1]]), "a file after it");
    // A partition with no GUID is named all the same: the disk it is on may be gone.
    let unnamed = |b: Option<efi::BootPath>| b.map(|b| (b.named, b.partition));
    for (signature, kind) in [(guid, 1), (guid, 0), ([0; 16], 2)] {
        assert_eq!(unnamed(named(path(&[disk(signature, kind)]))), Some((true, [0; 16])), "signature type {kind}");
    }
    assert!(!efi::BootPath::default().named);
    let on_usb = |nodes: &[Vec<u8>]| named(path(nodes)).map(|b| b.usb);
    for (sub, body) in [(5, vec![1, 0]), (0x0F, vec![0; 7]), (0x10, vec![0; 6])] {
        assert_eq!(on_usb(&[node(3, sub, &body), disk(guid, 2)]), Some(true), "messaging node {sub:#x}");
    }
    assert_eq!(on_usb(&[node(3, 5, &[1, 0]), disk(guid, 1)]), Some(true), "an MBR stick");
    assert_eq!(on_usb(&[sata(4, 0xFFFF), disk(guid, 2)]), Some(false));
    assert_eq!(named(path(&[node(3, 11, &[0; 33])])), None, "a network boot");
    assert_eq!(named(vec![4, 1, 0, 0]), None, "a node with no length does not loop");
    // The end is the end: nothing behind it is read.
    let mut p = path(&[]);
    p.extend(disk(guid, 2));
    assert_eq!(named(p), None);
    // A disk with no table has no partition in its path: what the firmware can do with the device tells it from a network card.
    let bare = |nodes: &[Vec<u8>]| {
        let p = path(nodes);
        azos_uefi::disk::boot_disk(true, |i| p[i]).map(|b| (b.named, b.usb, b.partition))
    };
    assert_eq!(bare(&[node(3, 5, &[1, 0])]), Some((true, true, [0; 16])), "a USB stick");
    assert_eq!(bare(&[sata(4, 0xFFFF)]), Some((true, false, [0; 16])));
    assert_eq!(bare(&[]), Some((true, false, [0; 16])), "a virtio disk is its PCI function");
    let ram = node(4, 9, &[0; 34]);
    assert_eq!(bare(&[node(3, 11, &[0; 33]), node(3, 24, b"http://a/b.img"), ram.clone()]), None, "the image of an HTTP boot");
    assert_eq!(named(path(&[ram, disk(guid, 2)])).map(|b| b.partition), Some(guid));
    // iPXE gives a network card a block interface. The last node tells: a disk over the network has one of its own.
    let (mac, ip) = (node(3, 11, &[0; 33]), node(3, 12, &[0; 23]));
    for last in [mac.clone(), ip.clone(), node(3, 13, &[0; 56]), node(3, 20, &[1, 0]), node(3, 24, b"http://a/b.efi")] {
        let sub = last[1];
        assert_eq!(bare(&[mac.clone(), last]), None, "messaging node {sub:#x} is no disk");
    }
    assert_eq!(bare(&[mac.clone(), ip.clone(), node(3, 0x13, &[0; 16])]), Some((true, false, [0; 16])), "iSCSI");
    assert_eq!(named(path(&[mac, ip, node(3, 0x13, &[0; 16]), disk(guid, 2)])).map(|b| b.partition), Some(guid));
    // A path that cannot be followed: the firmware's word on the device is what is left, and no way to its controller.
    let lost = Some(efi::BootPath { named: true, ..Default::default() });
    let long = path(&vec![pci(0, 0); 40]);
    assert_eq!(azos_uefi::disk::boot_disk(true, |i| [4, 1, 0, 0][i]), lost, "a node with no length");
    assert_eq!(azos_uefi::disk::boot_disk(true, |i| long[i]), lost, "too many nodes");
    assert_eq!(azos_uefi::disk::boot_disk(false, |i| long[i]), None);
    assert_eq!(azos_uefi::disk::boot_disk(true, |_| 0), lost, "no path at all");
    let app = include_str!("../../../../arch/x86_64/boot/efi_main.rs");
    assert!(app.contains("boot: boot.boot_disk(image).unwrap_or_default(),"), "the application does not ask");
    let hooks = include_str!("../../../../kernel/src/entry/x86_64/boot_hooks.rs");
    assert!(hooks.contains("    if boot.named { BootPartition::handed(&boot.handed()) } else { None }"), "the kernel is not told");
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
