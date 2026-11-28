// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EPT is not an x86 PTE. Bit 0 is read, 1 write, 2 execute, 5:3 the leaf memory type, 6 ignore-PAT, 7 a large page at levels 1 and 2, 8/9 accessed and dirty only when the EPTP enables them, 63 suppress #VE. Present is any of read, write or execute.
//! Table pointers are read+write+execute with bit 7 clear, so `mmu::translate` (present from bit 0, page size from bit 7, address from 12..51) walks the same leaf. Execute-only pages are never built. Always 4 levels (48-bit guest-physical; `gpa_bits` stays 47). Mappings are 4 KiB.

use crate::mmu::{TableMem, WalkError};

use super::mmio::GuestMem;
use super::npt::GuestAccess;

pub const READ: u64 = 1 << 0;
pub const WRITE: u64 = 1 << 1;
/// Supervisor execute when mode-based execute control is off.
pub const EXEC: u64 = 1 << 2;
pub const RWX: u64 = READ | WRITE | EXEC;
/// Leaf memory type starts here.
pub const MT_SHIFT: u32 = 3;
pub const MT_WB: u64 = 6;
/// Leaf: the EPT memory type is final, the guest PAT is ignored.
pub const IGNORE_PAT: u64 = 1 << 6;
/// Levels 1 and 2: a 2 MiB or 1 GiB page.
pub const LARGE: u64 = 1 << 7;
/// Accessed, only when the EPTP asks for it.
pub const ACCESSED: u64 = 1 << 8;
/// Dirty, only when the EPTP asks for it.
pub const DIRTY: u64 = 1 << 9;
pub const ADDR_MASK: u64 = ((1u64 << 52) - 1) & !0xFFF;

pub const LEVELS: usize = 4;
pub const GPA_BITS: u32 = 48;

const ENTRIES: usize = 512;
const PAGE: usize = 4096;

/// `EPTP` bits 2:0: the memory type of the paging structures (write-back).
const EPTP_MT_WB: u64 = 6;
/// `EPTP` bits 5:3: page-walk length minus one.
const EPTP_WALK_4: u64 = ((LEVELS as u64) - 1) << 3;
/// `EPTP` bit 6: accessed and dirty flags enabled.
const EPTP_AD: u64 = 1 << 6;

/// `ad` is `EPT_VPID_CAP[21]`. The monitor does not read the flags, so VMX entry leaves it off.
pub const fn eptp(root: u64, ad: bool) -> u64 {
    (root & ADDR_MASK) | EPTP_MT_WB | EPTP_WALK_4 | if ad { EPTP_AD } else { 0 }
}

pub const fn eptp_root(eptp: u64) -> u64 {
    eptp & ADDR_MASK
}

/// Any of read, write or execute. Bit 0 alone is not "present".
pub const fn present(word: u64) -> bool {
    word & RWX != 0
}

pub const fn table_entry(pa: u64) -> u64 {
    (pa & ADDR_MASK) | RWX
}

/// `IGNORE_PAT` stays clear, so a guest uncached device window keeps that type.
pub const fn leaf_entry(hpa: u64, a: GuestAccess) -> u64 {
    (hpa & ADDR_MASK)
        | READ
        | if a.write { WRITE } else { 0 }
        | if a.exec { EXEC } else { 0 }
        | MT_WB << MT_SHIFT
}

pub const fn access_of(word: u64) -> GuestAccess {
    GuestAccess { write: word & WRITE != 0, exec: word & EXEC != 0 }
}

pub const fn is_table(word: u64, level: usize) -> bool {
    level > 0 && present(word) && word & LARGE == 0
}

const fn index(gpa: usize, level: usize) -> usize {
    (gpa >> (12 + 9 * level)) & (ENTRIES - 1)
}

const fn span(level: usize) -> usize {
    PAGE << (9 * level)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Leaf {
    pub word: u64,
    /// 0 = 4 KiB, 1 = 2 MiB, 2 = 1 GiB.
    pub level: usize,
    pub phys: u64,
}

/// Caller `INVEPT`s before the next entry when this replaced a mapping. A new mapping needs nothing.
pub fn map<M: TableMem>(mem: &mut M, root: usize, gpa: usize, hpa: usize, a: GuestAccess) -> Result<(), WalkError> {
    if gpa >> GPA_BITS != 0 {
        return Err(WalkError::NotCanonical);
    }
    if gpa & (PAGE - 1) != 0 || hpa & (PAGE - 1) != 0 || hpa as u64 & !ADDR_MASK != 0 {
        return Err(WalkError::Misaligned);
    }
    let mut table = root;
    for level in (1..LEVELS).rev() {
        let idx = index(gpa, level);
        let w = mem.read(table, idx);
        if is_table(w, level) {
            table = (w & ADDR_MASK) as usize;
        } else if present(w) {
            // A 2 MiB or 1 GiB leaf already covers it.
            return Err(WalkError::HugeLeafInTheWay);
        } else {
            let next = mem.alloc_table().ok_or(WalkError::NoMemory)?;
            mem.write(table, idx, table_entry(next as u64));
            table = next;
        }
    }
    let idx = index(gpa, 0);
    if present(mem.read(table, idx)) {
        return Err(WalkError::AlreadyMapped);
    }
    mem.write(table, idx, leaf_entry(hpa as u64, a));
    Ok(())
}

pub fn translate<M: TableMem>(mem: &M, root: usize, gpa: usize) -> Option<Leaf> {
    if gpa >> GPA_BITS != 0 {
        return None;
    }
    let mut table = root;
    for level in (0..LEVELS).rev() {
        let w = mem.read(table, index(gpa, level));
        if !present(w) {
            return None;
        }
        if level == 0 || w & LARGE != 0 {
            let phys = (w & ADDR_MASK) + (gpa & (span(level) - 1)) as u64;
            return Some(Leaf { word: w, level, phys });
        }
        table = (w & ADDR_MASK) as usize;
    }
    None
}

/// Caller `INVEPT`s before freeing the frame. A larger leaf is [`WalkError::HugeLeafInTheWay`].
pub fn unmap<M: TableMem>(mem: &mut M, root: usize, gpa: usize) -> Result<u64, WalkError> {
    if gpa >> GPA_BITS != 0 {
        return Err(WalkError::NotCanonical);
    }
    let mut table = root;
    for level in (0..LEVELS).rev() {
        let idx = index(gpa, level);
        let w = mem.read(table, idx);
        if !present(w) {
            return Err(WalkError::NotMapped);
        }
        if level == 0 {
            mem.write(table, idx, 0);
            return Ok(w & ADDR_MASK);
        }
        if w & LARGE != 0 {
            return Err(WalkError::HugeLeafInTheWay);
        }
        table = (w & ADDR_MASK) as usize;
    }
    Err(WalkError::NotMapped)
}

pub type ReadPhys<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

struct Walk<'a>(ReadPhys<'a>);

impl TableMem for Walk<'_> {
    fn read(&self, table: usize, idx: usize) -> u64 {
        let mut b = [0u8; 8];
        if (self.0)(table as u64 + idx as u64 * 8, &mut b) { u64::from_le_bytes(b) } else { 0 }
    }
    fn write(&mut self, _table: usize, _idx: usize, _word: u64) {}
    fn alloc_table(&mut self) -> Option<usize> {
        None
    }
}

/// Bytes of an instruction, through the tree at `root` ([`super::mmio`]).
pub struct GuestRam<'a> {
    pub root: u64,
    pub read_phys: ReadPhys<'a>,
}

impl GuestMem for GuestRam<'_> {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        let walk = Walk(self.read_phys);
        let mut done = 0;
        while done < buf.len() {
            let at = gpa + done as u64;
            let Some(l) = translate(&walk, self.root as usize, at as usize) else { return false };
            let n = (PAGE - (at as usize & (PAGE - 1))).min(buf.len() - done);
            if !(self.read_phys)(l.phys, &mut buf[done..done + n]) {
                return false;
            }
            done += n;
        }
        true
    }
}
