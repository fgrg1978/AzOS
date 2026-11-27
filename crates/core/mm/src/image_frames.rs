// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Executable pages are shared as mapped. Every other page is a private template, so nothing mapped is both shared and writable.
//! Records fill one kernel frame. [`map_into`] leaves every page present.

use azos_arch::ARCH;
use azos_arch_api::{MemType, Mmu, PagePerms, PAGE_SIZE};
use crate::addr::{phys_to_virt, PhysAddr};
use crate::{cow_table, pmm, vmm};

/// Pages one image may have to be kept (the records fill one frame).
pub const MAX_PAGES: usize = PAGE_SIZE / 16;

/// Record flag: the frame is shared (executable), mapped as is.
const SHARED: u64 = 1 << 11;
const R: u64 = 1 << 0;
const W: u64 = 1 << 1;
const X: u64 = 1 << 2;
const U: u64 = 1 << 3;
/// Memory type, two bits (WB 0, WC 1, NC 2, Device 3).
const MEM_SHIFT: u32 = 7;
const MEM_MASK: u64 = 0b11 << MEM_SHIFT;
const A: u64 = 1 << 5;
const D: u64 = 1 << 6;

fn mem_bits(m: MemType) -> u64 {
    (match m { MemType::WB => 0, MemType::WC => 1, MemType::NC => 2, MemType::Device => 3 }) << MEM_SHIFT
}

fn mem_from_bits(f: u64) -> MemType {
    match (f & MEM_MASK) >> MEM_SHIFT { 0 => MemType::WB, 1 => MemType::WC, 2 => MemType::NC, _ => MemType::Device }
}

fn encode(p: PagePerms) -> u64 {
    (p.read as u64) * R | (p.write as u64) * W | (p.exec as u64) * X | (p.user as u64) * U
        | mem_bits(p.mem) | (p.accessed as u64) * A | (p.dirty as u64) * D
}

fn decode(f: u64) -> PagePerms {
    PagePerms {
        read: f & R != 0, write: f & W != 0, exec: f & X != 0, user: f & U != 0,
        mem: mem_from_bits(f), accessed: f & A != 0, dirty: f & D != 0,
    }
}

/// Entry, break, stack bytes, and the five auxiliary-vector values the frames do not hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeptImage {
    pub entry: u64,
    pub brk: u64,
    pub stack: usize,
    pub aux: [u64; 5],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImagePages {
    meta: usize,
    n: u16,
    shared: u16,
    sealed: u16,
}

impl ImagePages {
    pub fn pages(&self) -> u32 { self.n as u32 }
    pub fn shared(&self) -> u32 { self.shared as u32 }
    /// Record frame, templates, and shared frames.
    pub fn frames_held(&self) -> u32 { 1 + self.n as u32 }
    /// Sealed-run pages left out. The spawn maps that window itself.
    pub fn sealed(&self) -> u32 { self.sealed as u32 }

    fn records(&self) -> &[[u64; 2]] {
        // SAFETY: `meta` is a frame `capture` filled with `n` records, mapped through the kernel's RAM map, freed only by `release`.
        unsafe { core::slice::from_raw_parts(phys_to_virt(self.meta) as *const [u64; 2], self.n as usize) }
    }
}

fn user_leaf(user_pt: usize, va: usize) -> Option<u64> {
    let ptr = vmm::walk(user_pt, va, false).ok()?;
    // SAFETY: `walk` returned an aligned entry of a live table page.
    let pte = unsafe { core::ptr::read_volatile(ptr) };
    if !ARCH.pte_is_valid(pte) || !ARCH.pte_is_leaf(pte, 0) { return None; }
    Some(pte)
}

/// `None` keeps nothing: a page was not an ordinary user frame, or the image, the frame cap, or memory ran out.
pub fn capture(user_pt: usize, lo: usize, hi: usize, max_frames: u32) -> Option<ImagePages> {
    if lo & (PAGE_SIZE - 1) != 0 || hi <= lo { return None; }
    let pages = (hi - lo) / PAGE_SIZE;
    if pages > MAX_PAGES || (pages as u32).saturating_add(1) > max_frames { return None; }
    let meta = pmm::alloc_page().ok()?.as_usize();
    let mut kept = ImagePages { meta, n: 0, shared: 0, sealed: 0 };
    let recs = phys_to_virt(meta) as *mut [u64; 2];
    let mut va = lo;
    while va < hi {
        let Some(pte) = user_leaf(user_pt, va) else { va += PAGE_SIZE; continue };
        let perms = ARCH.pte_perms(pte);
        let phys = ARCH.pte_phys(pte);
        if crate::sealed::contains(phys) {
            kept.sealed += 1;
            va += PAGE_SIZE;
            continue;
        }
        if !perms.user || ARCH.pte_is_cow(pte) || pmm::frame_index(phys).is_none() {
            release(kept);
            return None;
        }
        // Gate canary `image-share-all-canary`: data pages are shared too.
        let share = cfg!(feature = "image-share-all-canary") || (perms.exec && !perms.write);
        let rec = if share {
            if cow_table::page_addref(phys).is_err() { release(kept); return None; }
            kept.shared += 1;
            [va as u64 | encode(perms) | SHARED, phys as u64]
        } else {
            // SAFETY: the copy below writes every byte before the frame is recorded.
            let Ok(t) = (unsafe { pmm::alloc_page_uninit() }) else { release(kept); return None };
            let t = t.as_usize();
            // SAFETY: both are whole frames reached through the kernel's map.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(phys) as *const u8, phys_to_virt(t) as *mut u8, PAGE_SIZE,
                );
            }
            [va as u64 | encode(perms), t as u64]
        };
        // SAFETY: `kept.n < pages <= MAX_PAGES` records fit in the frame.
        unsafe { recs.add(kept.n as usize).write(rec) };
        kept.n += 1;
        va += PAGE_SIZE;
    }
    if kept.n == 0 { release(kept); return None; }
    Some(kept)
}

/// On `None`, pages already mapped stay in `user_pt` for the caller to tear down.
pub fn map_into(p: &ImagePages, user_pt: usize) -> Option<u32> {
    for &[w, phys] in p.records() {
        let va = (w & !(PAGE_SIZE as u64 - 1)) as usize;
        let perms = decode(w);
        let phys = phys as usize;
        if w & SHARED != 0 {
            cow_table::page_addref(phys).ok()?;
            if vmm::map(user_pt, va, phys, perms).is_err() {
                // The records still hold the frame: never the last decref.
                let _ = cow_table::page_decref(phys);
                return None;
            }
        } else {
            // SAFETY: the copy below overwrites the whole frame before it is mapped.
            let page = unsafe { pmm::alloc_page_uninit() }.ok()?;
            // SAFETY: two whole frames reached through the kernel's map.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(phys) as *const u8, phys_to_virt(page.as_usize()) as *mut u8, PAGE_SIZE,
                );
            }
            if vmm::map(user_pt, va, page.as_usize(), perms).is_err() {
                let _ = pmm::free_page(page);
                return None;
            }
        }
    }
    Some(p.n as u32)
}

/// A shared frame is freed only when this was the last reference.
pub fn release(p: ImagePages) {
    for &[w, phys] in p.records() {
        let phys = phys as usize;
        if w & SHARED == 0 || cow_table::page_decref(phys) {
            let _ = pmm::free_page(PhysAddr::new(phys));
        }
    }
    let _ = pmm::free_page(PhysAddr::new(p.meta));
}
