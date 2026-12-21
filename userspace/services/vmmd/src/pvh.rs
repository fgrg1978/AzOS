// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PVH `hvm_start_info` version 1 (xen/include/public/arch-x86/hvm/start_info.h). Paging is off and `ebx` holds its guest-physical address. No modules, `rsdp_paddr` 0.

use core::fmt::Write;

/// Where the blob goes: low memory, clear of the real-mode vectors and of the kernel at 1 MiB.
pub const BASE: u64 = 0x6000;
/// Most the blob takes. It is placed whole in the page at [`BASE`].
pub const MAX_BYTES: usize = 4096;

pub const MAGIC: u32 = 0x336e_c578;
const VERSION: u32 = 1;
const START_INFO_BYTES: usize = 56;
const MEMMAP_ENTRY_BYTES: usize = 24;
const E820_RAM: u32 = 1;
const E820_RESERVED: u32 = 2;
/// Legacy hole below 1 MiB: video memory, option ROMs, BIOS.
const HOLE_START: u64 = 0xA_0000;
const HOLE_END: u64 = 0x10_0000;

pub struct Info<'a> {
    /// Bytes of guest RAM, from address 0.
    pub ram_bytes: u64,
    /// Each device of the row: `(window base, window length, irq line)`.
    pub devices: &'a [(u64, u64, u32)],
    /// The owner's arguments, appended after the monitor's device lines.
    pub args: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PvhError {
    /// Guest RAM does not reach past the legacy hole.
    RamTooSmall,
    /// The blob does not fit [`MAX_BYTES`], or the caller's buffer.
    Full,
}

struct Cursor<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.at.checked_add(s.len()).filter(|&e| e <= self.buf.len()).ok_or(core::fmt::Error)?;
        self.buf[self.at..end].copy_from_slice(s.as_bytes());
        self.at = end;
        Ok(())
    }
}

fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

pub fn build(info: &Info, out: &mut [u8]) -> Result<usize, PvhError> {
    if info.ram_bytes <= HOLE_END {
        return Err(PvhError::RamTooSmall);
    }
    let out = out.get_mut(..MAX_BYTES).ok_or(PvhError::Full)?;
    out.fill(0);
    let map: [(u64, u64, u32); 3] = [
        (0, HOLE_START, E820_RAM),
        (HOLE_START, HOLE_END - HOLE_START, E820_RESERVED),
        (HOLE_END, info.ram_bytes - HOLE_END, E820_RAM),
    ];
    let map_at = START_INFO_BYTES;
    for (i, &(addr, size, kind)) in map.iter().enumerate() {
        let e = map_at + i * MEMMAP_ENTRY_BYTES;
        put64(out, e, addr);
        put64(out, e + 8, size);
        put32(out, e + 16, kind);
    }
    let cmd_at = map_at + map.len() * MEMMAP_ENTRY_BYTES;
    let mut c = Cursor { buf: &mut out[cmd_at..], at: 0 };
    // x86 PVH has no device tree; Linux discovers these MMIO devices from its command line.
    for &(base, len, irq) in info.devices {
        write!(c, "virtio_mmio.device={len:#x}@{base:#x}:{irq} ").map_err(|_| PvhError::Full)?;
    }
    if c.at + info.args.len() + 1 > c.buf.len() {
        return Err(PvhError::Full);
    }
    c.buf[c.at..c.at + info.args.len()].copy_from_slice(info.args);
    // A trailing space stays when there are no arguments. Command-line parsers ignore it.
    let cmd_end = cmd_at + c.at + info.args.len() + 1; // the NUL is already there

    put32(out, 0, MAGIC);
    put32(out, 4, VERSION);
    // flags 0: not a dom0. cmdline_paddr 24, memmap_paddr 40, memmap_entries 48. Modules and rsdp stay 0.
    put64(out, 24, BASE + cmd_at as u64);
    put64(out, 40, BASE + map_at as u64);
    put32(out, 48, map.len() as u32);
    Ok(cmd_end)
}
