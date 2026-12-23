// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every live heap block is listed with its allocation number, CPU, and an approximate call chain (no frame pointers).
//! The record sits in front of the red zone and outlives the free, so a second free can still name the allocation.
//! A block a cache still holds counts as live. [`since`] reports what is still allocated.

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use azos_arch::ARCH;
use azos_arch_api::Cpu;
use azos_sync::SpinLock;
use crate::kheap::Block;

pub const FRAMES: usize = azos_limits::KHEAP_LEAKS_FRAMES as usize;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Record {
    next: *mut Record,
    prev: *mut Record,
    seq: u64,
    body: usize,
    size: usize,
    cpu: u32,
    depth: u32,
    frames: [usize; FRAMES],
}

pub const HDR: usize = core::mem::size_of::<Record>();

struct Live {
    head: *mut Record,
    walker: Option<Walker>,
}

type Walker = fn(&mut [usize]) -> usize;

// SAFETY: the list is touched only under its lock.
unsafe impl Send for Live {}

static LIVE: SpinLock<Live> = SpinLock::new(Live { head: core::ptr::null_mut(), walker: None });
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Innermost frame first. Blocks allocated before this carry no chain.
pub fn set_walker(f: Walker) {
    let t = crate::kheap::irq_off();
    LIVE.lock().walker = Some(f);
    crate::kheap::irq_restore(t);
}

#[derive(Clone, Copy, Default)]
pub struct Leak {
    pub addr: usize,
    pub size: usize,
    pub seq: u64,
    pub cpu: u32,
    pub depth: u32,
    pub frames: [usize; FRAMES],
}

/// [`since`] reports blocks at or after this number.
pub fn mark() -> u64 {
    SEQ.load(Relaxed)
}

/// List `block`, whose body is at `body`: the record goes at the start of the block.
pub(crate) fn register(block: &Block, body: usize, size: usize) {
    let r = block.ptr(0) as *mut Record;
    let mut frames = [0usize; FRAMES];
    let t = crate::kheap::irq_off();
    let walker = LIVE.lock().walker;
    crate::kheap::irq_restore(t);
    let depth = walker.map_or(0, |f| f(&mut frames).min(FRAMES));
    // The first frames are the allocator's own. Inlining changes how many, so the reader skips them.
    block.write(0, Record {
        next: core::ptr::null_mut(),
        prev: core::ptr::null_mut(),
        seq: 0,
        body,
        size,
        // percpu-hint: a label on a report; a task that migrates here is named for the CPU it started on
        cpu: ARCH.hart_id() as u32,
        depth: depth as u32,
        frames,
    });
    let t = crate::kheap::irq_off();
    let mut l = LIVE.lock();
    // SAFETY: `r` is the record just written in a live block, and the list is touched under its lock.
    unsafe {
        // The number is taken under the lock so the list is in order: newest first.
        (*r).seq = SEQ.fetch_add(1, Relaxed);
        (*r).next = l.head;
        if !l.head.is_null() {
            (*l.head).prev = r;
        }
    }
    l.head = r;
    drop(l);
    crate::kheap::irq_restore(t);
}

/// Unlist `block`, which [`register`] listed and this has not.
pub(crate) fn unregister(block: &Block) {
    let r = block.ptr(0) as *mut Record;
    let t = crate::kheap::irq_off();
    let mut l = LIVE.lock();
    // SAFETY: the records on the list sit in live blocks, `r` is one of them, and the list is touched under its lock.
    unsafe {
        let (n, p) = ((*r).next, (*r).prev);
        if !n.is_null() {
            (*n).prev = p;
        }
        if p.is_null() {
            l.head = n;
        } else {
            (*p).next = n;
        }
    }
    drop(l);
    crate::kheap::irq_restore(t);
}

/// Newest first, so the walk stops at the first older block. Returns the count and the bytes callers asked for. `out` gets the newest that fit.
pub fn since(mark: u64, cpu: Option<u32>, out: &mut [Leak]) -> (usize, usize) {
    let (mut n, mut bytes) = (0, 0);
    let t = crate::kheap::irq_off();
    let l = LIVE.lock();
    let mut p = l.head;
    while !p.is_null() {
        // SAFETY: a record on the list is in a live block, and the lock is held.
        let r = unsafe { &*p };
        if r.seq < mark {
            break;
        }
        if cpu.is_none_or(|c| c == r.cpu) {
            if let Some(slot) = out.get_mut(n) {
                *slot = Leak {
                    addr: r.body,
                    size: r.size,
                    seq: r.seq,
                    cpu: r.cpu,
                    depth: r.depth,
                    frames: r.frames,
                };
            }
            n += 1;
            bytes += r.size;
        }
        p = r.next;
    }
    drop(l);
    crate::kheap::irq_restore(t);
    (n, bytes)
}

pub(crate) struct Site<'a>(pub &'a Block);

impl fmt::Display for Site<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let r: Record = self.0.read(0);
        write!(f, "; allocation {} on cpu {}, chain", r.seq, r.cpu)?;
        for a in &r.frames[..(r.depth as usize).min(FRAMES)] {
            write!(f, " {:#x}", a)?;
        }
        Ok(())
    }
}
