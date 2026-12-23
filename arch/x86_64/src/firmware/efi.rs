// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! UEFI memory map and configuration tables to the PVH-shaped boot information. Pure functions over byte slices.

use super::bootinfo::{
    HvmStartInfo, MemEntry, E820_ACPI, E820_NVS, E820_RAM, E820_RESERVED, E820_UNUSABLE,
    MAX_MEM_ENTRIES,
};

/// Bytes of the `EFI_MEMORY_DESCRIPTOR` fields we read. Firmware may use a larger stride.
pub const DESC_MIN: usize = 40;
/// A map with more descriptors is refused: the overlap check is quadratic.
pub const MAX_DESCRIPTORS: usize = 1024;
const PAGE: u64 = 4096;
pub const MAP_BYTES: usize = 64 * MAX_DESCRIPTORS;
pub const MAX_TABLES: usize = 1024;

pub const GUID_ACPI20: [u8; 16] = [
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81,
];
pub const GUID_ACPI10: [u8; 16] = [
    0x30, 0x2d, 0x9d, 0xeb, 0x88, 0x2d, 0xd3, 0x11, 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];
pub const GUID_SMBIOS: [u8; 16] = [
    0x31, 0x2d, 0x9d, 0xeb, 0x88, 0x2d, 0xd3, 0x11, 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];
pub const GUID_SMBIOS3: [u8; 16] = [
    0x44, 0x15, 0xfd, 0xf2, 0x94, 0x97, 0x2c, 0x4a, 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    BadStride,
    TooManyDescriptors,
    Misaligned,
    Empty,
    Wraps,
    Overlap,
    /// More ranges than the output holds. Dropping a reserved range would hand it to the allocator.
    OutputFull { count: usize },
    NoRam,
}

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

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// `(type, base, end)` of descriptor `i`. Callers have checked the stride and the length.
fn range(map: &[u8], stride: usize, i: usize) -> Result<(u32, u64, u64), Error> {
    let d = &map[i * stride..];
    let (mut ty, base, pages) = (u32_at(d, 0), u64_at(d, 8), u64_at(d, 24));
    // Runtime memory remains firmware-owned even if its type is unexpected.
    if u64_at(d, 32) & (1 << 63) != 0 {
        ty = 0;
    }
    if base % PAGE != 0 {
        return Err(Error::Misaligned);
    }
    if pages == 0 {
        return Err(Error::Empty);
    }
    let end = pages
        .checked_mul(PAGE)
        .and_then(|n| base.checked_add(n))
        .ok_or(Error::Wraps)?;
    Ok((ty, base, end))
}

fn overlaps(map: &[u8], stride: usize, n: usize) -> Result<bool, Error> {
    for i in 0..n {
        let (_, a0, a1) = range(map, stride, i)?;
        for j in i + 1..n {
            let (_, b0, b1) = range(map, stride, j)?;
            if cfg!(feature = "x86-efi-overlap-canary") {
                continue;
            }
            if a0 < b1 && b0 < a1 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The map as address-ordered, merged E820 entries. `Ok(n)` entries are stored in `out`.
/// Refuses a malformed, overlapping or RAM-less map: the caller does not boot on it.
pub fn to_e820(map: &[u8], stride: usize, out: &mut [MemEntry]) -> Result<usize, Error> {
    if stride < DESC_MIN || stride % 8 != 0 {
        return Err(Error::BadStride);
    }
    if map.len() % stride != 0 {
        return Err(Error::BadStride);
    }
    let n = map.len() / stride;
    if n > MAX_DESCRIPTORS {
        return Err(Error::TooManyDescriptors);
    }
    if overlaps(map, stride, n)? {
        return Err(Error::Overlap);
    }
    let (mut count, mut floor, mut ram) = (0usize, 0u64, false);
    let mut last_kind = None;
    loop {
        let mut next: Option<(u32, u64, u64)> = None;
        for i in 0..n {
            let (ty, b, e) = range(map, stride, i)?;
            if b >= floor && next.is_none_or(|(_, nb, _)| b < nb) {
                next = Some((ty, b, e));
            }
        }
        let Some((ty, b, e)) = next else { break };
        let kind = e820_kind(ty);
        ram |= kind == E820_RAM;
        if last_kind == Some(kind) && b == floor {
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
        floor = e;
        last_kind = Some(kind);
    }
    if count > out.len() {
        Err(Error::OutputFull { count })
    } else if ram {
        Ok(count)
    } else {
        Err(Error::NoRam)
    }
}

/// Vendor-table pointer for `guid` in the 24-byte `EFI_CONFIGURATION_TABLE` array. A pointer of 0 is none.
pub fn config_table(tables: &[u8], guid: &[u8; 16]) -> Option<u64> {
    if tables.len() % 24 != 0 || tables.len() / 24 > MAX_TABLES {
        return None;
    }
    tables
        .chunks_exact(24)
        .find(|t| t[..16] == guid[..])
        .map(|t| u64_at(t, 16))
        .filter(|&p| p != 0)
}

/// The ACPI 2.0 RSDP, else the 1.0 one.
pub fn rsdp(tables: &[u8]) -> Option<u64> {
    config_table(tables, &GUID_ACPI20).or_else(|| config_table(tables, &GUID_ACPI10))
}

/// GOP mode in the common framebuffer representation. A zero base means absent.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GopInfo {
    pub base: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub red_shift: u8,
    pub red_size: u8,
    pub green_shift: u8,
    pub green_size: u8,
    pub blue_shift: u8,
    pub blue_size: u8,
}

/// The two packed RGB formats and contiguous, non-overlapping bit masks.
pub fn gop(
    base: u64,
    size: u64,
    width: u32,
    height: u32,
    pixels: u32,
    format: u32,
    masks: [u32; 3],
) -> Option<GopInfo> {
    let pitch = pixels.checked_mul(4)?;
    let bytes = u64::from(pitch).checked_mul(u64::from(height))?;
    if base == 0
        || width == 0
        || height == 0
        || pixels < width
        || bytes > size
        || base.checked_add(bytes).is_none()
    {
        return None;
    }
    let [r, g, b] = match format {
        0 => [0xff, 0xff00, 0xff0000],
        1 => [0xff0000, 0xff00, 0xff],
        2 => masks,
        _ => return None,
    };
    if r & g != 0 || r & b != 0 || g & b != 0 {
        return None;
    }
    let channel = |mask: u32| {
        let shift = mask.trailing_zeros();
        let size = mask.count_ones();
        (size != 0 && size <= 8 && (mask >> shift).trailing_ones() == size)
            .then_some((shift as u8, size as u8))
    };
    let (red_shift, red_size) = channel(r)?;
    let (green_shift, green_size) = channel(g)?;
    let (blue_shift, blue_size) = channel(b)?;
    Some(GopInfo {
        base,
        width,
        height,
        pitch,
        red_shift,
        red_size,
        green_shift,
        green_size,
        blue_shift,
        blue_size,
    })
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

/// The firmware table must be in a readable memory descriptor wholly below the
/// supplied address limit. Call after `to_e820` validates the map.
pub fn firmware_range(map: &[u8], stride: usize, base: u64, len: usize, limit: u64) -> bool {
    let Some(end) = base.checked_add(len as u64) else {
        return false;
    };
    if base == 0 || len == 0 || end > limit || stride < DESC_MIN {
        return false;
    }
    map.chunks_exact(stride).any(|d| {
        let ty = u32_at(d, 0);
        matches!(ty, 1..=7 | 9 | 10)
            && u64_at(d, 32) & 0x2000 == 0
            && range(d, stride, 0).is_ok_and(|(_, start, stop)| start <= base && end <= stop)
    })
}

/// The framebuffer aperture may be absent from the map, or explicitly MMIO.
/// Reject a GOP address that aliases any other described physical memory.
pub fn gop_range(map: &[u8], stride: usize, fb: GopInfo) -> bool {
    if fb.base == 0 || stride < DESC_MIN {
        return false;
    }
    let Some(end) = fb
        .base
        .checked_add(u64::from(fb.pitch) * u64::from(fb.height))
    else {
        return false;
    };
    map.chunks_exact(stride).all(|d| {
        u32_at(d, 0) == 11
            || range(d, stride, 0).is_ok_and(|(_, start, stop)| end <= start || stop <= fb.base)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitError {
    StaleKey,
    Firmware,
}

/// The attempt must acquire and validate a fresh map before each exit call.
pub fn exit_with_retry(
    mut attempt: impl FnMut() -> Result<(), ExitError>,
) -> Result<(), ExitError> {
    for _ in 0..4 {
        match attempt() {
            Err(ExitError::StaleKey) => continue,
            result => return result,
        }
    }
    Err(ExitError::StaleKey)
}
