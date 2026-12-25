// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! UEFI memory map and configuration tables to the PVH-shaped boot information. Pure functions over byte slices.

use super::bootinfo::{
    HvmStartInfo, MemEntry, E820_ACPI, E820_NVS, E820_RAM, E820_RESERVED, E820_UNUSABLE,
    MAX_MEM_ENTRIES,
};

pub use azos_uefi::acpi::GUID_ACPI20;
pub use azos_uefi::map::*;
pub use azos_uefi::screen::{gop, gop_range, GopInfo};

pub const GUID_ACPI10: [u8; 16] = [
    0x30, 0x2d, 0x9d, 0xeb, 0x88, 0x2d, 0xd3, 0x11, 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];
pub const GUID_SMBIOS: [u8; 16] = [
    0x31, 0x2d, 0x9d, 0xeb, 0x88, 0x2d, 0xd3, 0x11, 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];
pub const GUID_SMBIOS3: [u8; 16] = [
    0x44, 0x15, 0xfd, 0xf2, 0x94, 0x97, 0x2c, 0x4a, 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94,
];

/// `EFI_MEMORY_TYPE` after `ExitBootServices`. Boot-services memory is free by the spec; loader memory
/// holds the stub, the kernel and the start info, so it stays reserved. Persistent and unaccepted
/// memory are not plain RAM. A type this code does not know is reserved.
pub fn e820_kind(ty: u32) -> u32 {
    match ty {
        3 | 4 | 7 => E820_RAM,
        8 => E820_UNUSABLE,
        9 => E820_ACPI,
        10 => E820_NVS,
        _ => E820_RESERVED,
    }
}

/// The map as address-ordered, merged E820 entries. `Ok(n)` entries are stored in `out`.
/// Refuses a malformed, overlapping or RAM-less map: the caller does not boot on it.
pub fn to_e820(map: &[u8], stride: usize, out: &mut [MemEntry]) -> Result<usize, Error> {
    let (mut count, mut last_end, mut last_kind, mut ram) = (0usize, 0u64, None, false);
    ascending(map, stride, |ty, b, e| {
        let kind = e820_kind(ty);
        ram |= kind == E820_RAM;
        if last_kind == Some(kind) && b == last_end {
            if count <= out.len() {
                out[count - 1].size += e - b;
            }
        } else {
            if let Some(entry) = out.get_mut(count) {
                *entry = MemEntry {
                    addr: b,
                    size: e - b,
                    kind,
                    reserved: 0,
                };
            }
            count += 1;
        }
        last_end = e;
        last_kind = Some(kind);
    })?;
    if count > out.len() {
        Err(Error::OutputFull { count })
    } else if ram {
        Ok(count)
    } else {
        Err(Error::NoRam)
    }
}

/// The ACPI 2.0 RSDP, else the 1.0 one.
pub fn rsdp(tables: &[u8]) -> Option<u64> {
    config_table(tables, &GUID_ACPI20).or_else(|| config_table(tables, &GUID_ACPI10))
}

/// Firmware-reported state; the zeroed handoff represents an unknown state.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SecureBootState(u8);

impl SecureBootState {
    pub fn read(mut get_variable: impl FnMut(&str) -> Option<u8>) -> Self {
        match (get_variable("SecureBoot"), get_variable("SetupMode")) {
            (Some(1), Some(0)) => Self(1),
            (Some(0), Some(0) | Some(1)) => Self(2),
            _ => Self(0),
        }
    }

    pub fn label(self) -> &'static str {
        match self.0 {
            1 => "enabled",
            2 => "disabled",
            _ => "unknown",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Extras {
    pub smbios32: u64,
    pub smbios64: u64,
    pub gop: GopInfo,
    pub secure_boot: SecureBootState,
    /// SHA-256 of the embedded kernel as the application carries it (`efi_payload.py`), before it ran.
    pub image_sha256: [u8; 32],
    pub boot: BootPath,
}

/// Steps of a [`BootPath`] kept.
pub const PCI_STEPS: usize = 4;

/// The partition the application was loaded from.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootPath {
    /// GPT GUID as on the medium. Zero: the firmware names none.
    pub partition: [u8; 16],
    /// Device and function of each PCI step from the root bridge to the disk's controller.
    pub pci: [[u8; 2]; PCI_STEPS],
    /// 0 when the path has none, has more, or starts at another root bridge than the first.
    pub steps: u32,
    /// The disk's port on a SATA HBA, plus one. 0: not a SATA disk, or one behind a port multiplier.
    pub sata: u32,
}

/// Nodes of a device path looked at. A partition's path is far shorter.
const PATH_NODES: usize = 32;

/// What a device path says of a GPT partition. `at` reads one byte of the path. `None` for a path with no partition (a network boot, a bare medium), or one of an MBR disk.
pub fn path_partition(mut at: impl FnMut(usize) -> u8) -> Option<BootPath> {
    const END: u8 = 0x7F;
    // (type, subtype, length): UID at 8; function at 4, device at 5; signature at 24, its type at 41 (2: a GUID).
    const ACPI: (u8, u8, usize) = (2, 1, 12);
    const PCI: (u8, u8, usize) = (1, 1, 6);
    const HARD_DRIVE: (u8, u8, usize) = (4, 1, 42);
    // HBA port at 4, port multiplier's at 6 (0xFFFF: none).
    const SATA: (u8, u8, usize) = (3, 0x12, 10);
    let mut path = BootPath::default();
    let mut first_root = false;
    let mut steps = 0;
    let mut node = 0;
    for _ in 0..PATH_NODES {
        let (ty, sub) = (at(node), at(node + 1));
        let len = u16::from_le_bytes([at(node + 2), at(node + 3)]) as usize;
        if ty == END || len < 4 {
            return None;
        }
        match (ty, sub, len) {
            ACPI => first_root = (0..4).all(|i| at(node + 8 + i) == 0),
            PCI => {
                if let Some(step) = path.pci.get_mut(steps) {
                    *step = [at(node + 5), at(node + 4)];
                }
                steps += 1;
            }
            SATA => {
                let mut word = |i| u16::from_le_bytes([at(node + i), at(node + i + 1)]);
                let (port, multiplier) = (word(4), word(6));
                path.sata = if port != 0xFFFF && multiplier == 0xFFFF { port as u32 + 1 } else { 0 };
            }
            HARD_DRIVE => {
                path.partition = core::array::from_fn(|i| at(node + 24 + i));
                path.steps = if first_root && steps <= PCI_STEPS { steps as u32 } else { 0 };
                return (at(node + 41) == 2 && path.partition != [0; 16]).then_some(path);
            }
            _ => {}
        }
        node += len;
    }
    None
}

/// One reserved loader page, starting with the existing PVH header.
#[repr(C)]
pub struct EfiBootInfo {
    pub start: HvmStartInfo,
    pub map: [MemEntry; MAX_MEM_ENTRIES],
    pub extras: Extras,
    pub seed: [u8; 32],
    pub seed_len: u32,
}

const _: () = assert!(core::mem::size_of::<EfiBootInfo>() <= 4096);

/// Check the RSDP's two checksums within its mapped extent before exiting EFI.
pub fn valid_rsdp(b: &[u8]) -> bool {
    let checksum = |v: &[u8]| v.iter().fold(0u8, |sum, &x| sum.wrapping_add(x)) == 0;
    if b.len() < 20 || &b[..8] != b"RSD PTR " || !checksum(&b[..20]) {
        return false;
    }
    if b[15] < 2 {
        return true;
    }
    if b.len() < 36 {
        return false;
    }
    let len = u32_at(b, 20) as usize;
    len >= 36 && len <= b.len() && checksum(&b[..len])
}
