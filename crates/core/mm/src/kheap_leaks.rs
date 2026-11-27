// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every live heap block is listed with its allocation number, CPU, and an approximate call chain (no frame pointers).
//! The record sits in front of the red zone and outlives the free, so a second free can still name the allocation.
//! A block a cache still holds counts as live. [`since`] reports what is still allocated.

use core::fmt;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use azos_arch::ARCH;
use azos_arch_api::Cpu;
use azos_sync::SpinLock;

pub const FRAMES: usize = azos_limits::KHEAP_LEAKS_FRAMES as usize;

#[repr(C)]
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

struct Live(*mut Record);
// SAFETY: the list is touched only under its lock.
unsafe impl Send for Live {}

static LIVE: SpinLock<Live> = SpinLock::new(Live(core::ptr::null_mut()));
static SEQ: AtomicU64 = AtomicU64::new(0);
static WALKER: AtomicUsize = AtomicUsize::new(0);

/// Innermost frame first. Blocks allocated before this carry no chain.
pub fn set_walker(f: fn(&mut [usize]) -> usize) {
    WALKER.store(f as usize, Relaxed);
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

/// # Safety
/// `base` is the start of a guard block, `body` its body.
pub(crate) unsafe fn register(base: *mut u8, body: usize, size: usize) {
    let r = base as *mut Record;
    let mut frames = [0usize; FRAMES];
    let w = WALKER.load(Relaxed);
    let depth = if w == 0 {
        0
    } else {
        // SAFETY: `w` came from `set_walker`.
        let f: fn(&mut [usize]) -> usize = unsafe { core::mem::transmute(w) };
        f(&mut frames).min(FRAMES)
    };
    // The first frames are the allocator's own. Inlining changes how many, so the reader skips them.
    unsafe {
        r.write(Record {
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
    }
    let t = crate::kheap::irq_off();
    let mut l = LIVE.lock();
    unsafe {
        // The number is taken under the lock so the list is in order: newest first.
        (*r).seq = SEQ.fetch_add(1, Relaxed);
        (*r).next = l.0;
        if !l.0.is_null() {
            (*l.0).prev = r;
        }
    }
    l.0 = r;
    drop(l);
    crate::kheap::irq_restore(t);
}

/// # Safety
/// `base` was passed to [`register`] and not yet here.
pub(crate) unsafe fn unregister(base: *mut u8) {
    let r = base as *mut Record;
    let t = crate::kheap::irq_off();
    let mut l = LIVE.lock();
    unsafe {
        let (n, p) = ((*r).next, (*r).prev);
        if !n.is_null() {
            (*n).prev = p;
        }
        if p.is_null() {
            l.0 = n;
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
    let mut p = l.0;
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

pub(crate) struct Site(pub *const u8);

impl fmt::Display for Site {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SAFETY: the guard passes the base of a block it made.
        let r = unsafe { &*(self.0 as *const Record) };
        write!(f, "; allocation {} on cpu {}, chain", r.seq, r.cpu)?;
        for a in &r.frames[..(r.depth as usize).min(FRAMES)] {
            write!(f, " {:#x}", a)?;
        }
        Ok(())
    }
}
