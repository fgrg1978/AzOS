// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Executable pages are shared as mapped. Every other page is a private template, so nothing mapped is both shared and writable.
//! Records fill one kernel frame. [`map_into`] leaves every kept page present.

use azos_arch::ARCH;
use azos_arch_api::{MemType, Mmu, PagePerms, PAGE_SIZE};
use core::sync::atomic::Ordering::Relaxed;
use crate::addr::PhysAddr;
use crate::held_frame::page_decref_kept;
use crate::pmm::{self, NewFrames};
use crate::{cow_table, vmm};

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
const G: u64 = 1 << 9;

fn mem_bits(m: MemType) -> u64 {
    (match m { MemType::WB => 0, MemType::WC => 1, MemType::NC => 2, MemType::Device => 3 }) << MEM_SHIFT
}

fn mem_from_bits(f: u64) -> MemType {
    match (f & MEM_MASK) >> MEM_SHIFT { 0 => MemType::WB, 1 => MemType::WC, 2 => MemType::NC, _ => MemType::Device }
}

fn encode(p: PagePerms) -> u64 {
    (p.read as u64) * R | (p.write as u64) * W | (p.exec as u64) * X | (p.user as u64) * U
        | mem_bits(p.mem) | (p.accessed as u64) * A | (p.dirty as u64) * D | (p.guarded as u64) * G
}

fn decode(f: u64) -> PagePerms {
    PagePerms {
        read: f & R != 0, write: f & W != 0, exec: f & X != 0, user: f & U != 0,
        mem: mem_from_bits(f), accessed: f & A != 0, dirty: f & D != 0, guarded: f & G != 0,
    }
}

/// `(start, end)` of an image's relocated data, and of the addresses its system image calls it at. An empty range: none.
pub type SealedPages = [(usize, usize); 2];

/// Entry, break, stack bytes, and the five auxiliary-vector values the frames do not hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeptImage {
    pub entry: u64,
    pub brk: u64,
    pub stack: usize,
    /// The pages the loader sealed: captured read-only, sealed again at the next spawn.
    pub relro: SealedPages,
    /// The whole pages with no file byte: no frame is kept for them, the spawn backs them again.
    pub zero: (usize, usize),
    /// Whether the verified image requested wide user addresses.
    pub wide_va: bool,
    pub aux: [u64; 5],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImagePages {
    meta: usize,
    n: u16,
    shared: u16,
    sealed_at: Option<usize>,
    text_only: bool,
}

impl ImagePages {
    pub fn text_only(&self) -> bool { self.text_only }
    pub fn pages(&self) -> u32 { self.n as u32 }
    pub fn shared(&self) -> u32 { self.shared as u32 }
    /// Record frame, templates, and shared frames.
    pub fn frames_held(&self) -> u32 { 1 + self.n as u32 }
    /// Every frame still holds what the verified load left (`scrub`). An image that does not is not mapped again.
    pub fn intact(&self) -> bool { crate::scrub::intact(self.meta) }
    /// The first sealed-run frame left out. The spawn maps the window that holds it.
    pub fn sealed_at(&self) -> Option<usize> { self.sealed_at }

    /// The record frame is the image's from `capture` to `release`: its words are there.
    fn records(&self) -> impl Iterator<Item = [u64; 2]> + '_ {
        (0..self.n as usize).filter_map(move |i| pmm::with_frame_words(self.meta, |w| [w[2 * i].load(Relaxed), w[2 * i + 1].load(Relaxed)]))
    }

    fn push(&mut self, rec: [u64; 2]) {
        let i = 2 * self.n as usize;
        let _ = pmm::with_frame_words(self.meta, |w| {
            w[i].store(rec[0], Relaxed);
            w[i + 1].store(rec[1], Relaxed);
        });
        self.n += 1;
    }
}

fn user_leaf(user_pt: usize, va: usize) -> Option<u64> {
    let ptr = vmm::walk(user_pt, va, false).ok()?;
    let pte = vmm::pt_peek(ptr);
    if !ARCH.pte_is_valid(pte) || !ARCH.pte_is_leaf(pte, 0) { return None; }
    Some(pte)
}

/// The pages of `zero` are left out. `None` keeps nothing: a page was not an ordinary user frame, or the image, the frame cap, or memory ran out.
pub fn capture(user_pt: usize, lo: usize, hi: usize, zero: (usize, usize), max_frames: u32) -> Option<ImagePages> {
    if lo & (PAGE_SIZE - 1) != 0 || hi <= lo { return None; }
    let (from, to) = if zero.0 % PAGE_SIZE == 0 && (lo..hi).contains(&zero.0) && zero.0 < zero.1 { zero } else { (hi, hi) };
    let addresses = (lo..from).step_by(PAGE_SIZE).chain((to..hi).step_by(PAGE_SIZE));
    capture_pages(user_pt, addresses, false, max_frames)
}

/// Executable pages in verified program-header order. Their destinations are drawn again on replay.
pub fn capture_text(user_pt: usize, addresses: impl Iterator<Item = usize>, max_frames: u32) -> Option<ImagePages> {
    capture_pages(user_pt, addresses, true, max_frames)
}

fn capture_pages(user_pt: usize, addresses: impl Iterator<Item = usize>, text_only: bool, max_frames: u32) -> Option<ImagePages> {
    let meta = pmm::alloc_page().ok()?.as_usize();
    let mut kept = ImagePages { meta, n: 0, shared: 0, sealed_at: None, text_only };
    for va in addresses {
        let Some(pte) = user_leaf(user_pt, va) else {
            if text_only { release(kept); return None; }
            continue;
        };
        let perms = ARCH.pte_perms(pte);
        let phys = ARCH.pte_phys(pte);
        if text_only && (!perms.exec || perms.write || crate::sealed::contains(phys)) {
            release(kept);
            return None;
        }
        if crate::sealed::contains(phys) {
            kept.sealed_at.get_or_insert(phys);
            continue;
        }
        if !perms.user || ARCH.pte_is_cow(pte) || pmm::frame_index(phys).is_none() {
            release(kept);
            return None;
        }
        // The holes between the segments hold nothing: only a page that is there counts.
        if kept.n as usize == MAX_PAGES || kept.frames_held() >= max_frames {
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
            let Ok(t) = NewFrames::copy_of(phys) else { release(kept); return None };
            [va as u64 | encode(perms), t.hand_over().as_usize() as u64]
        };
        kept.push(rec);
    }
    if kept.n == 0 { release(kept); return None; }
    let _ = kept.records().all(|[_, phys]| crate::scrub::watch(kept.meta, phys as usize));
    Some(kept)
}

/// On `None`, pages already mapped stay in `user_pt` for the caller to tear down.
pub fn map_into(p: &ImagePages, user_pt: usize) -> Option<u32> {
    if p.text_only { return None; }
    map_pages(p, user_pt, |word| Some((word & !(PAGE_SIZE as u64 - 1)) as usize))
}

/// Map the same text frames at this spawn's executable segment addresses.
pub fn map_text_into(p: &ImagePages, user_pt: usize, mut addresses: impl Iterator<Item = usize>) -> Option<u32> {
    if !p.text_only { return None; }
    let count = map_pages(p, user_pt, |_| addresses.next())?;
    addresses.next().is_none().then_some(count)
}

fn map_pages(p: &ImagePages, user_pt: usize, mut address: impl FnMut(u64) -> Option<usize>) -> Option<u32> {
    for [w, phys] in p.records() {
        let va = address(w)?;
        let perms = decode(w);
        let phys = phys as usize;
        if w & SHARED != 0 {
            cow_table::page_addref(phys).ok()?;
            if vmm::map(user_pt, va, phys, perms).is_err() {
                // The records still hold the frame.
                page_decref_kept(phys);
                return None;
            }
        } else {
            let page = NewFrames::copy_of(phys).ok()?;
            vmm::map(user_pt, va, page.phys(), perms).ok()?;
            let _ = page.hand_over();
        }
    }
    Some(p.n as u32)
}

/// A shared frame is freed only when this was the last reference.
pub fn release(p: ImagePages) {
    crate::scrub::forget_immutable(p.meta);
    for [_, phys] in p.records() {
        let phys = phys as usize;
        // The scrub may hold a reference to a template too.
        if cow_table::page_decref(phys) {
            pmm::free_page(PhysAddr::new(phys));
        }
    }
    pmm::free_page(PhysAddr::new(p.meta));
}
