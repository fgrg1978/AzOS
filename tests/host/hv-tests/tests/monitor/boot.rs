// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's side of a boot: the image it asks to lock, the page tables it hands over, and what a test reads back.

use super::mmu;
use super::ops::{self, PARANGE, RAM};
use super::ptcheck::pte_fmt::{make_table, AF, AP_RO, PXN, TYPE_TABLE_OR_PAGE, UXN, VALID};
use super::s2::{self, stage2::{S2Attrs, Stage2, TableMem, VtcrConfig}};
use super::state::HYP;
use azos_hyp_api::{DeriveReq, LockDesc, TextSite, Violation, LOCK_RAM_MAX};

pub const HOLE: [u64; 2] = [0x4100_0000, 0x4112_0000];
pub const TEXT: [u64; 2] = [0x4200_0000, 0x4200_2000];
pub const RODATA: [u64; 2] = [0x4200_2000, 0x4200_3000];
pub const RO_INIT: [u64; 2] = [0x4200_3000, 0x4200_4000];
/// The one entry a core may start at.
pub const ENTRY: u64 = TEXT[0] + 0x40;

/// The kernel half's tables, a root and one table of each level under it, and an empty page.
pub const TABLES: u64 = RAM;
pub const TABLE_PAGES: u64 = 4;
/// Last-level table: it maps the image's first pages, and then nothing.
pub const LAST: u64 = TABLES + 0x2000;
pub const TCR: u64 = 0x19 << 16;
const KERNEL_HALF: u64 = 0xFFFF_FF80_0000_0000;

/// The boot PE comes up: the boot map is on, before any lock.
pub fn start() {
    // SAFETY: once in this process, whose statics the tables are.
    unsafe { mmu::hyp_el2_init(0, 1) };
}

/// The image to lock, with the instructions the kernel may still rewrite.
pub fn lock_desc(sites: &[TextSite]) -> LockDesc {
    let mut d = LockDesc {
        text: TEXT,
        rodata: RODATA,
        ro_after_init: RO_INIT,
        va: [TEXT[0] | KERNEL_HALF, RODATA[0] | KERNEL_HALF, RO_INIT[0] | KERNEL_HALF],
        ram: [[0; 2]; LOCK_RAM_MAX],
        nram: 1,
        secondary_entry: ENTRY,
        sites: sites.as_ptr() as u64,
        nsites: sites.len() as u64,
    };
    d.ram[0] = [0x4000_0000, 0x8000_0000];
    d
}

pub fn lock_image() -> i64 {
    let d = lock_desc(&[]);
    s2::lock_kernel_image(&raw const d as u64)
}

/// The kernel's request to derive a key, at `at`.
pub fn ask(at: u64, salt: &[u8], info: &[u8]) {
    let req = DeriveReq::new(salt, info).unwrap();
    // SAFETY: a `repr(C)` struct of 32-bit lengths and bytes, a whole number of words with no padding.
    let words = unsafe { std::slice::from_raw_parts(&raw const req as *const u64, size_of::<DeriveReq>() / 8) };
    for (i, w) in words.iter().enumerate() {
        ops::poke(at + i as u64 * 8, *w);
    }
}

pub fn leaf(pa: u64, flags: u64) -> u64 {
    pa | VALID | TYPE_TABLE_OR_PAGE | AF | flags
}

/// The slot of the last-level table that maps the page `n` pages after the start of text.
pub fn slot(n: u64) -> u64 {
    LAST + ((TEXT[0] >> 12 & 511) + n) * 8
}

/// Map the image as the monitor asks for it, and run on those tables.
pub fn build_tables() {
    ops::poke(TABLES + (TEXT[0] >> 30 & 511) * 8, make_table(TABLES as usize + 0x1000));
    ops::poke(TABLES + 0x1000 + (TEXT[0] >> 21 & 511) * 8, make_table(LAST as usize));
    for n in 0..(RO_INIT[1] - TEXT[0]) / 0x1000 {
        let pa = TEXT[0] + n * 0x1000;
        ops::poke(slot(n), leaf(pa, AP_RO | UXN | if pa < TEXT[1] { 0 } else { PXN }));
    }
    ops::with(|m| m.walk = (TABLES, TCR, 1));
}

/// The tables as the hardware reads them, where the monitor put them.
struct Live;

impl TableMem for Live {
    fn alloc_tables(&mut self, _tables: u64) -> Option<u64> {
        None
    }
    fn read(&self, pa: u64) -> u64 {
        // SAFETY: an entry of the monitor's own pool, a static of this process.
        unsafe { std::ptr::read_volatile(pa as *const u64) }
    }
    fn write(&mut self, _pa: u64, _desc: u64) {
        unreachable!("a test only reads")
    }
}

/// What the host reaches at `ipa`.
pub fn host_map(ipa: u64) -> Option<(u64, S2Attrs)> {
    let (_, root) = s2::host_s2().expect("a map is live");
    Stage2::attach(VtcrConfig::new(40, PARANGE).unwrap(), root, &mut Live).translate(ipa)
}

pub fn host_writes(ipa: u64) -> bool {
    host_map(ipa).is_some_and(|(_, a)| a.write)
}

/// The stage-2 root stream `sid` walks.
pub fn stream_root(sid: u64) -> u64 {
    Live.read(ops::with(|m| m.stream_table) + sid * 64 + 24)
}

/// Are all of `bits` reported in force?
pub fn holds(bits: u64) -> bool {
    HYP.invariants() & bits == bits
}

/// Every record so far.
pub fn violations() -> Vec<Violation> {
    let (mut at, mut out) = (0, Vec::new());
    while let Some((next, v)) = HYP.ring_read(at) {
        out.push(v);
        at = next;
    }
    out
}

/// x0..x30 as the vector saved them, with `x` in the first.
pub fn regs(x: &[u64]) -> [u64; 31] {
    let mut r = [0; 31];
    r[..x.len()].copy_from_slice(x);
    r
}
