// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Slot `i` spans `STRIDE = 2P` (P: `STACK_SIZE` rounded up to a power of two). The stack is the first `STACK_SIZE` bytes. The rest is unmapped and is the guard of the slot above. An SP inside a stack has bit `P` clear. One past the bottom has it set, which trap entry tests on riscv64 and aarch64. Slot 0 is never handed out.
//! A reaped stack stays mapped in a per-CPU cache. Past that it is unmapped here and its frames return at once, but the slot waits: another CPU may still hold the translations. Half full, with interrupts on, those slots are invalidated on every CPU with no lock held. A full list keeps the stack mapped as a spare.

use core::sync::atomic::{AtomicUsize, Ordering};
use azos_arch::ARCH;
use azos_arch_api::{Cpu, Mmu, PagePerms, PAGE_SIZE};
use azos_sync::SpinLock;
use crate::addr::PhysAddr;
use crate::kstack_lists::{area_step, guard_below, slot_in, Lists};
use crate::pmm;
use crate::vmm;

pub const SIZE: usize = azos_limits::KERNEL_STACK_SIZE_BYTES;
const P: usize = SIZE.next_power_of_two();
pub const STRIDE: usize = 2 * P;
const PAGES: usize = SIZE / PAGE_SIZE;
const CPUS: usize = azos_limits::NR_CPUS;
const CACHE: usize = 2;
/// Past this a reaped stack stays mapped. The room beyond is one extra per CPU and path, the stacks already being unmapped.
const PENDING_MAX: usize = 32;
const PENDING_ROOM: usize = PENDING_MAX + 2 * CPUS;
pub const SLOTS: usize = azos_limits::MAX_TASKS + CPUS * CACHE + PENDING_ROOM + 1;
/// At least 1 GiB, which costs no memory, so `BASE >> WINDOW_SHIFT` fits the trap entry's immediates.
pub const WINDOW: usize = {
    // One spare step, so the area always has somewhere to move.
    let w = ((SLOTS + azos_limits::KASLR_KSTACK as usize) * STRIDE).next_power_of_two();
    if w < 1 << 30 { 1 << 30 } else { w }
};

#[cfg(target_os = "none")]
const END: usize = azos_arch::mmu::KSTACK_WINDOW_END;
#[cfg(not(target_os = "none"))]
const END: usize = 1 << 46;
const BASE: usize = END - WINDOW;

pub const TABLES: usize = {
    // A moved area can start inside a leaf table's span and end inside one more.
    let off_grid = if azos_limits::KASLR_KSTACK { L0_SPAN - PAGE_SIZE } else { 0 };
    (SLOTS * STRIDE + off_grid).div_ceil(L0_SPAN) + WINDOW.div_ceil(L0_SPAN * L0_SPAN / PAGE_SIZE)
};
const L0_SPAN: usize = PAGE_SIZE * (PAGE_SIZE / 8);

const _: () = assert!(SIZE % PAGE_SIZE == 0, "KERNEL_STACK_SIZE_KB must be a whole number of pages");
const _: () = assert!(BASE % WINDOW == 0, "the stack window must be aligned to its size");
// arch-only: the 64-slot limit is Sv39's; the other ISAs' kernel halves are wider.
#[cfg(all(target_os = "none", target_arch = "riscv64"))]
const _: () = assert!(WINDOW <= 64 << 30, "the stack window must stay in the top 64 kernel-only slots of Sv39");

pub const OVERFLOW_BIT: u32 = P.trailing_zeros();
pub const WINDOW_SHIFT: u32 = WINDOW.trailing_zeros();
pub const WINDOW_TAG: usize = BASE >> WINDOW_SHIFT;
/// What an arithmetic shift of a kernel-half SP sees on aarch64, where the window is in the upper half.
pub const WINDOW_NEG_TAG: usize = BASE.wrapping_neg() >> WINDOW_SHIFT;

static LISTS: SpinLock<Lists<SLOTS>> = SpinLock::new(Lists::new());

static CPU_CACHE: [[AtomicUsize; CACHE]; CPUS] = [const { [const { AtomicUsize::new(0) }; CACHE] }; CPUS];
static READY: AtomicUsize = AtomicUsize::new(0);

/// Bytes from the window's start to slot 0, a multiple of `STRIDE`. Written once, before the first stack.
static AREA: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn area_base() -> usize {
    BASE + if azos_limits::KASLR_KSTACK { AREA.load(Ordering::Relaxed) } else { 0 }
}

/// The places the area can take. 1 without `KASLR_KSTACK`.
pub const AREA_STEPS: usize = if azos_limits::KASLR_KSTACK { WINDOW / STRIDE - SLOTS + 1 } else { 1 };

/// Which of [`AREA_STEPS`] this boot took.
pub fn area_step_taken() -> usize { (area_base() - BASE) / STRIDE }

#[inline]
fn slot_base(slot: u32) -> usize { area_base() + slot as usize * STRIDE }
#[inline]
fn slot_of(base: usize) -> u32 { ((base - area_base()) / STRIDE) as u32 }

/// No `virt_to_phys` of a window address is meaningful.
#[inline]
pub fn in_window(va: usize) -> bool { va.wrapping_sub(BASE) < WINDOW }

pub fn slot_holding(sp: usize) -> usize {
    slot_in(sp.wrapping_sub(1).wrapping_sub(area_base()), SLOTS, STRIDE, SIZE).unwrap_or(usize::MAX)
}

/// The slot whose stack ran out when `addr` lies in a guard: a fault there, or `sp - 1` of a full stack. Asked by a trap that
/// already left the stack (x86_64's #DF); it takes no lock and touches no memory of the window.
pub fn guard_of(addr: usize) -> Option<usize> {
    guard_below(addr.wrapping_sub(area_base()), SLOTS, STRIDE, SIZE)
}

/// Before any user root copies the kernel half. False when the window overlaps a mapping. Canary `stack-guard-skip` (`guard_too`): every stack is mapped with its guard, so an overflow runs into the slot above.
/// `word` picks the area's place; `None` leaves it at the window's start.
pub fn init(guard_too: bool, word: Option<u64>) -> bool {
    let kpt = vmm::kernel_pagetable();
    if kpt == 0 { return false; }
    let mut probe = BASE;
    while probe < END {
        if vmm::translate(kpt, probe).is_some() { return false; }
        probe += vmm::MEGA_SIZE.max(STRIDE);
    }
    let Ok(pa) = pmm::alloc_page() else { return false };
    // A page mapped and unmapped in every level-0 span of the slots builds the
    // window's tables now, while the boot may still write them freely.
    if let Some(w) = word {
        AREA.store(area_step(w, AREA_STEPS) * STRIDE, Ordering::Relaxed);
    }
    let mut ok = true;
    let mut at = slot_base(1);
    while ok && at < slot_base(SLOTS as u32) {
        ok = vmm::map(kpt, at, pa.as_usize(), PagePerms::KERNEL_RW).is_ok();
        vmm::unmap_kernel(kpt, at);
        ARCH.flush_tlb_page(at);
        at = (at & !(L0_SPAN - 1)) + L0_SPAN;
    }
    pmm::free_page(pa);
    if !ok { return false; }
    {
        let mut l = LISTS.lock_irqsave();
        // Highest slot first, so the stack pops the lowest.
        let mut n = 0;
        for s in (1..SLOTS as u32).rev() {
            l.free[n] = s;
            n += 1;
        }
        l.nfree = n;
    }
    GUARD_TOO.store(guard_too as usize, Ordering::Relaxed);
    READY.store(1, Ordering::Release);
    true
}

static GUARD_TOO: AtomicUsize = AtomicUsize::new(0);

pub fn first_guard() -> usize { slot_base(1) - 1 }

pub fn ready() -> bool { READY.load(Ordering::Acquire) != 0 }

pub fn alloc() -> Option<usize> {
    if !ready() { return None; }
    flush_pending_if_due();
    if let Some(b) = cache_pop() { return Some(b); }
    let slot = {
        let mut l = LISTS.lock_irqsave();
        if l.nspare > 0 {
            l.nspare -= 1;
            return Some(slot_base(l.spare[l.nspare]));
        }
        if l.nfree == 0 { return None; }
        l.nfree -= 1;
        l.free[l.nfree]
    };
    let base = slot_base(slot);
    let pages = if GUARD_TOO.load(Ordering::Relaxed) != 0 { STRIDE / PAGE_SIZE } else { PAGES };
    if map_pages(base, pages) { return Some(base); }
    // Some pages may have been mapped and so be cached anywhere: the slot
    // waits for an invalidation like a reaped one.
    unmap_pages(base, pages);
    park(slot);
    None
}

pub fn free(base: usize) {
    let off = base.wrapping_sub(area_base());
    if off % STRIDE != 0 || !(1..SLOTS).contains(&(off / STRIDE)) { return; }
    if cache_push(base) { return; }
    let slot = slot_of(base);
    {
        let mut l = LISTS.lock_irqsave();
        if l.npending >= PENDING_MAX {
            let n = l.nspare;
            l.spare[n] = slot;
            l.nspare = n + 1;
            return;
        }
    }
    let pages = if GUARD_TOO.load(Ordering::Relaxed) != 0 { STRIDE / PAGE_SIZE } else { PAGES };
    unmap_pages(base, pages);
    park(slot);
}

fn map_pages(base: usize, pages: usize) -> bool {
    let kpt = vmm::kernel_pagetable();
    for i in 0..pages {
        let Ok(pa) = pmm::alloc_page() else { return false };
        if vmm::map(kpt, base + i * PAGE_SIZE, pa.as_usize(), PagePerms::KERNEL_RW).is_err() {
            pmm::free_page(pa);
            return false;
        }
    }
    true
}

/// Frames return now. A stale entry on another CPU names a reused frame, and nothing in this slot is live until the invalidation.
fn unmap_pages(base: usize, pages: usize) {
    let kpt = vmm::kernel_pagetable();
    for i in 0..pages {
        let va = base + i * PAGE_SIZE;
        if let Some(pa) = vmm::translate(kpt, va) {
            vmm::unmap_kernel(kpt, va);
            pmm::free_page(PhysAddr::new(pa & !(PAGE_SIZE - 1)));
        }
    }
}

/// Always fits: a slot is in at most one list.
fn park(slot: u32) {
    LISTS.lock_irqsave().park(slot);
}

fn invalidate(slot: u32) {
    let base = slot_base(slot);
    for i in 0..STRIDE / PAGE_SIZE {
        crate::shoot::kernel_page(base + i * PAGE_SIZE);
    }
}

/// No lock across the flush, so a CPU waiting for it with interrupts masked is not waited on.
fn flush_pending_if_due() {
    if LISTS.lock_irqsave().npending < PENDING_MAX / 2 || !irqs_on() { return; }
    flush_pending();
}

/// The slot a ktest parked, 0 for none. Canary `kstack-reuse-no-shootdown-canary`: that slot alone is freed with no invalidation
/// and is held aside for the test ([`KTEST_ASIDE`]) instead of joining the free list, so the stale translation is the one the test
/// reads and no task gets a stack another CPU sees wrong.
static KTEST_SLOT: AtomicUsize = AtomicUsize::new(0);
/// The parked slot the canary kept out of the free list, 0 for none: only `ktest_alloc_uncached` takes it.
static KTEST_ASIDE: AtomicUsize = AtomicUsize::new(0);

pub fn flush_pending() {
    let mut batch = [0u32; PENDING_MAX];
    loop {
        let n = LISTS.lock_irqsave().take_pending(&mut batch);
        if n == 0 { return; }
        let mut kept = 0;
        for k in 0..n {
            let s = batch[k];
            if cfg!(feature = "kstack-reuse-no-shootdown-canary") && s as usize == KTEST_SLOT.load(Ordering::Relaxed) {
                KTEST_ASIDE.store(s as usize, Ordering::Release);
                continue;
            }
            invalidate(s);
            batch[kept] = s;
            kept += 1;
        }
        LISTS.lock_irqsave().release(&batch[..kept]);
    }
}

fn irqs_on() -> bool {
    let t = crate::kheap::irq_off();
    let on = crate::kheap::irq_was_on(t);
    crate::kheap::irq_restore(t);
    on
}

fn cache_pop() -> Option<usize> {
    let t = crate::kheap::irq_off();
    let cpu = ARCH.hart_id();
    let mut got = None;
    if cpu < CPUS {
        for e in &CPU_CACHE[cpu] {
            let b = e.swap(0, Ordering::Relaxed);
            if b != 0 { got = Some(b); break; }
        }
    }
    crate::kheap::irq_restore(t);
    got
}

fn cache_push(base: usize) -> bool {
    let t = crate::kheap::irq_off();
    let cpu = ARCH.hart_id();
    let mut put = false;
    if cpu < CPUS {
        for e in &CPU_CACHE[cpu] {
            if e.load(Ordering::Relaxed) == 0 {
                e.store(base, Ordering::Relaxed);
                put = true;
                break;
            }
        }
    }
    crate::kheap::irq_restore(t);
    put
}

pub fn census() -> (usize, usize, usize, usize) {
    let (free, pending, spare) = {
        let l = LISTS.lock_irqsave();
        (l.nfree, l.npending, l.nspare)
    };
    let cached = CPU_CACHE.iter().flatten().filter(|e| e.load(Ordering::Relaxed) != 0).count();
    (SLOTS - 1 - free, pending, spare, cached)
}

#[cfg(feature = "ktest")]
pub fn ktest_pending() -> usize { LISTS.lock_irqsave().npending }

#[cfg(feature = "ktest")]
pub fn ktest_free_uncached(base: usize) {
    let pages = if GUARD_TOO.load(Ordering::Relaxed) != 0 { STRIDE / PAGE_SIZE } else { PAGES };
    unmap_pages(base, pages);
    KTEST_SLOT.store(slot_of(base) as usize, Ordering::Relaxed);
    park(slot_of(base));
}

/// The end of the test that parked `base`: what its canary left stale goes, before the slot can be a task's stack.
#[cfg(feature = "ktest")]
pub fn ktest_invalidate(base: usize) {
    KTEST_SLOT.store(0, Ordering::Relaxed);
    invalidate(slot_of(base));
}

#[cfg(feature = "ktest")]
pub fn ktest_alloc_uncached() -> Option<usize> {
    let aside = KTEST_ASIDE.swap(0, Ordering::AcqRel) as u32;
    let slot = if aside != 0 { aside } else {
        let mut l = LISTS.lock_irqsave();
        if l.nfree == 0 { return None; }
        l.nfree -= 1;
        l.free[l.nfree]
    };
    let base = slot_base(slot);
    if map_pages(base, PAGES) { return Some(base); }
    unmap_pages(base, PAGES);
    park(slot);
    None
}
