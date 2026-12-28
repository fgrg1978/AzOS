// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One contiguous run, so those pages can be made read-only and every later word goes through the pool's writer.
//! A handed-back page was never linked and is still zero. It next serves the same level.

use crate::addr::{phys_to_virt, virt_to_phys, PhysAddr};
use azos_arch_api::PAGE_SIZE;
use azos_common::error::{KResult, KernelError};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

pub const MAX_PAGES: usize = azos_limits::PT_POOL_PAGES as usize;
const MAX_LEVELS: usize = 5;
const NONE: u16 = u16::MAX;

struct Pool {
    next: usize,
    /// Per level, the head of the chain of pages handed back; `link` chains them.
    free: [u16; MAX_LEVELS],
    link: [u16; MAX_PAGES],
}

static POOL: SpinLock<Pool> = SpinLock::new(Pool { next: 0, free: [NONE; MAX_LEVELS], link: [NONE; MAX_PAGES] });
static BASE: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
/// The level each handed-out page serves, read without the lock by every write.
static LEVEL: [AtomicU8; MAX_PAGES] = [const { AtomicU8::new(0) }; MAX_PAGES];

static ARMED_LO: AtomicUsize = AtomicUsize::new(0);
static ARMED_LEN: AtomicUsize = AtomicUsize::new(0);

/// `Err` is the word found. A refusal never returns.
pub type PoolWriter = fn(entry_pa: usize, expected: u64, new: u64, level: usize) -> Result<(), u64>;

azos_common::ro_hook! {
    static POOL_WRITER: PoolWriter;
}

pub fn set_writer_hook(f: PoolWriter) {
    POOL_WRITER.set(f);
}

/// `None` past [`MAX_PAGES`].
pub fn pages_for(ram: usize, levels: usize, entries: usize, giga: bool, stack_tables: usize, margin: usize) -> Option<usize> {
    let mut span = PAGE_SIZE.checked_mul(entries)?;
    let mut pages = 1usize;
    for level in 1..levels.checked_sub(1)? {
        span = span.checked_mul(entries)?;
        let tables = ram.div_ceil(span).checked_add(1)?;
        // With level-2 leaves only the two partial GiBs may need a level-1 table.
        pages = pages.checked_add(if giga && level == 1 { tables.min(2) } else { tables })?;
    }
    let total = pages.checked_add(stack_tables)?.checked_add(margin)?;
    (total <= MAX_PAGES).then_some(total)
}

pub fn init(base: PhysAddr, count: usize) {
    debug_assert!(count <= MAX_PAGES);
    COUNT.store(count, Ordering::Relaxed);
    BASE.store(base.as_usize(), Ordering::Relaxed);
}

pub fn take(level: usize) -> KResult<PhysAddr> {
    let mut p = POOL.lock_irqsave();
    let head = p.free[level];
    let idx = if head != NONE {
        p.free[level] = p.link[head as usize];
        head as usize
    } else if p.next < COUNT.load(Ordering::Relaxed) {
        p.next += 1;
        p.next - 1
    } else {
        return Err(KernelError::OutOfMemory);
    };
    LEVEL[idx].store(level as u8, Ordering::Relaxed);
    Ok(PhysAddr::new(BASE.load(Ordering::Relaxed) + idx * PAGE_SIZE))
}

pub fn give_back(page: PhysAddr) {
    let idx = (page.as_usize() - BASE.load(Ordering::Relaxed)) / PAGE_SIZE;
    let mut p = POOL.lock_irqsave();
    let level = LEVEL[idx].load(Ordering::Relaxed) as usize;
    p.link[idx] = p.free[level];
    p.free[level] = idx as u16;
}

pub fn contains(page: PhysAddr) -> bool {
    let base = BASE.load(Ordering::Relaxed);
    base != 0 && (base..base + COUNT.load(Ordering::Relaxed) * PAGE_SIZE).contains(&page.as_usize())
}

pub fn overlaps(pa: usize, bytes: usize) -> bool {
    let base = BASE.load(Ordering::Relaxed);
    base != 0 && pa < base + COUNT.load(Ordering::Relaxed) * PAGE_SIZE && base < pa.saturating_add(bytes)
}

pub fn extent() -> (usize, usize, usize) {
    (BASE.load(Ordering::Relaxed), POOL.lock_irqsave().next, COUNT.load(Ordering::Relaxed))
}

pub fn arm() {
    ARMED_LEN.store(COUNT.load(Ordering::Relaxed) * PAGE_SIZE, Ordering::Relaxed);
    ARMED_LO.store(phys_to_virt(BASE.load(Ordering::Relaxed)), Ordering::Release);
}

#[inline(always)]
pub(crate) fn owns(slot: usize) -> bool {
    !cfg!(feature = "ptpool-unrouted-canary") && slot.wrapping_sub(ARMED_LO.load(Ordering::Relaxed)) < ARMED_LEN.load(Ordering::Relaxed)
}

#[inline(always)]
pub(crate) fn route(slot: usize, seen: u64, new: u64) -> Option<Result<u64, u64>> {
    if !owns(slot) {
        return None;
    }
    Some(through_writer(slot, seen, new))
}

#[cold]
#[inline(never)]
fn through_writer(slot: usize, seen: u64, new: u64) -> Result<u64, u64> {
    let pa = virt_to_phys(slot);
    let level = LEVEL[(pa - BASE.load(Ordering::Relaxed)) / PAGE_SIZE].load(Ordering::Relaxed) as usize;
    let set = POOL_WRITER.get().expect("the pool is armed after the hook is set");
    match set(pa, seen, new, level) {
        Ok(()) => Ok(seen),
        Err(cur) => Err(cur),
    }
}

/// Swapped until the writer takes `word`.
#[cold]
#[inline(never)]
pub(crate) fn replace(slot: &core::sync::atomic::AtomicU64, word: u64) {
    let mut cur = slot.load(Ordering::Relaxed);
    while let Err(now) = through_writer(slot as *const _ as usize, cur, word) {
        cur = now;
    }
}
