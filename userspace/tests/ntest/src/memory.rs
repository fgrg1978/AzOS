// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory as ring 3 sees it: the edge of a mapping, an unmap beside live pages, a clone that owns its bytes, the
//! refusals of a create or map word, and two threads mapping and unmapping at once. A fault ends the whole process
//! that makes it, so every store that must fault runs in a child of its own.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use azos_abi::exit_note::code::FAULT_ACCESS;
use azos_abi::syscall_nr::{
    SHM_ATTR_RETAIN, SHM_ATTR_SECRET, SHM_ATTR_SWAPPABLE, SHM_ATTR_VOLATILE, SHM_CLASS_SHIFT, SHM_CREATE_ATTR_SHIFT,
    SHM_CREATE_CLONE, SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG, SYS_MO_MAP,
};
use azos_libsys as sys;

use crate::{run_child, st, Deadline, Tap};

pub(crate) fn page() -> usize {
    sys::page_size()
}
const STACK_PAGES: usize = 4;
/// Bytes one leaf page table maps.
pub(crate) fn leaf_span() -> usize {
    page() * (page() / 8)
}

/// Child exit codes. A fault is the kernel's own note.
const PASSED: i32 = 0x40;
const NOT_ZERO: i32 = 0x41;
const FOREIGN: i32 = 0x42;
const REFUSED: i32 = 0x43;
const LAST_OK: i32 = 0x51;
const LAST_LOST: i32 = 0x52;
const STORED_PAST: i32 = 0x53;
const SLOW: i32 = 0x54;
const STILL_PINNED: i32 = 0x55;

const SHOOT_ROUNDS: usize = 6;
const RACE_ITERS: u64 = 200;

/// Pages charged to this Domain, or -1 when it cannot be read.
pub(crate) fn pages_used() -> isize {
    sys::domain::own().map_or(-1, |o| o.pages_used as isize)
}

/// Leaf tables a page at `to` adds to those a page at `from` left. An unmap gives back the pages and keeps the table, so
/// a process stays charged one for each span it touched; anonymous addresses only climb.
pub(crate) fn tables_between(from: usize, to: usize) -> isize {
    (to / leaf_span()) as isize - (from / leaf_span()) as isize
}

pub(crate) fn map(pages: usize) -> Option<usize> {
    sys::mem::map_anon(pages * page(), sys::Prot::READ_WRITE).ok().map(|p| p.as_ptr() as usize)
}

pub(crate) fn unmap(at: usize, pages: usize) -> isize {
    match core::ptr::NonNull::new(at as *mut u8) {
        // SAFETY: the memory probes return their unused ranges.
        Some(p) => sys::call_error::word_of(unsafe { sys::mem::unmap_anon(p, pages * page()) }),
        None => sys::E_INVAL,
    }
}

/// Every word of `pages` pages at `at` becomes `tag ^ index`.
pub(crate) fn fill(at: usize, pages: usize, tag: u64) {
    for i in 0..pages * page() / 8 {
        // SAFETY: `at` is a writable mapping of this process at least `pages` pages long.
        unsafe { write_volatile((at as *mut u64).add(i), tag ^ i as u64) };
    }
}

/// Every word is what [`fill`] with `tag` wrote.
pub(crate) fn holds(at: usize, pages: usize, tag: u64) -> bool {
    // SAFETY: `at` is a readable mapping of this process at least `pages` pages long.
    (0..pages * page() / 8).all(|i| unsafe { read_volatile((at as *const u64).add(i)) } == tag ^ i as u64)
}

fn zeroed(at: usize, pages: usize) -> bool {
    // SAFETY: as `holds`.
    (0..pages * page() / 8).all(|i| unsafe { read_volatile((at as *const u64).add(i)) } == 0)
}

pub fn run(t: &mut Tap) {
    neighbours(t);
    edges(t);
    shootdown(t);
    clones(t);
    reserved_words(t);
    restore_pinned(t);
    let rc = run_child(b"memory", b"fair", 10_000);
    t.check(b"a program that takes a fair priority pins no memory", rc == PASSED as isize, rc);
    let rc = run_child(b"memory", b"race", 60_000);
    t.check(b"two threads map and unmap on every CPU and never see another owner's bytes", rc == PASSED as isize, rc);
}

pub fn child(mode: &[u8]) {
    match mode {
        b"last" => edge(false),
        b"next" => edge(true),
        b"shoot" => shoot(),
        b"race" => race(),
        b"fair" => fair_unpins(),
        _ => {}
    }
}

/// Three pages, the middle one unmapped: the two beside it keep every byte, and an unaligned unmap changes nothing.
/// Kernel fault: an unmap whose range is rounded to the next page or whose start is rounded down. Mutant: `sys_munmap`
/// ends one page late; canary `munmap-rounds-start-canary` (host only).
fn neighbours(t: &mut Tap) {
    let warm = map(3).unwrap_or(0);
    if warm != 0 {
        fill(warm, 3, 0);
        let _ = unmap(warm, 3);
    }
    let before = pages_used();
    let Some(base) = map(3) else {
        t.check(b"map three pages", false, -1);
        return;
    };
    for i in 0..3 {
        fill(base + i * page(), 1, 0x1000 + i as u64);
    }
    let rc = unmap(base + page(), 1);
    t.check(b"unmap of the middle page", rc == 0, rc);
    let kept = holds(base, 1, 0x1000) && holds(base + 2 * page(), 1, 0x1002);
    t.check(b"the pages beside an unmapped one keep every byte", kept, kept as isize);
    let rc = unmap(base + 1, 1);
    t.check(b"an unaligned unmap is Invalid", rc == st(sys::Status::Invalid), rc);
    t.check(b"an unaligned unmap leaves the page", holds(base, 1, 0x1000), 0);
    let rc = unmap(base, 1) | unmap(base + 2 * page(), 1);
    let left = pages_used() - before - tables_between(warm + 2 * page(), base + 2 * page());
    t.check(b"the charge after the unmaps is what it was", rc == 0 && left == 0, left);
}

/// The last byte of a mapping takes a store; the first byte past it ends the process with an access fault, and this
/// process lives on. Kernel fault: a mapping one page longer than asked, or a fault that ends the wrong process.
fn edges(t: &mut Tap) {
    let rc = run_child(b"memory", b"last", 20_000);
    t.check(b"the last byte of a mapping stores and reads back", rc == LAST_OK as isize, rc);
    let rc = run_child(b"memory", b"next", 20_000);
    t.check(b"a store one byte past a mapping faults its own process", rc == FAULT_ACCESS as isize, rc);
}

fn edge(next: bool) -> ! {
    let Some(base) = map(2) else { sys::exit(REFUSED) };
    if unmap(base + page(), 1) != 0 {
        sys::exit(REFUSED);
    }
    let last = (base + page() - 1) as *mut u8;
    // SAFETY: the last byte of the page still mapped.
    let back = unsafe {
        write_volatile(last, 0xA5);
        read_volatile(last)
    };
    if back != 0xA5 {
        sys::exit(LAST_LOST);
    }
    if !next {
        sys::exit(LAST_OK);
    }
    // SAFETY: the page was unmapped above: the kernel ends this process at this store, which is the test.
    unsafe { write_volatile((base + page()) as *mut u8, 0x5A) };
    sys::exit(STORED_PAST)
}

/// A sibling thread stores to a page on another CPU while this thread unmaps it: its next store faults. Kernel fault:
/// an unmap that returns before every CPU of the process forgot the page, so the sibling writes a freed frame.
/// Mutant: drop the remote shootdown of `sys_munmap`. Passes on one CPU.
// covers: SYS_MO_UNMAP race
fn shootdown(t: &mut Tap) {
    let (mut stale, mut faulted, mut other) = (0isize, 0isize, 0isize);
    for _ in 0..SHOOT_ROUNDS {
        match run_child(b"memory", b"shoot", 20_000) {
            rc if rc == FAULT_ACCESS as isize => faulted += 1,
            rc if rc == STORED_PAST as isize => stale += 1,
            rc if rc == SLOW as isize => {}
            _ => other += 1,
        }
    }
    t.check(b"a store after a sibling's unmap faults on every CPU", stale == 0 && other == 0 && faulted > 0, stale);
}

static MID: AtomicUsize = AtomicUsize::new(0);
static PHASE: AtomicU32 = AtomicU32::new(0);
static TOUCHES: AtomicU64 = AtomicU64::new(0);
static SURVIVED: AtomicU32 = AtomicU32::new(0);

extern "C" fn toucher(_: u64, _: u64, _: u64) -> ! {
    let at = MID.load(Ordering::Acquire) as *mut u64;
    let mut n = 0u64;
    loop {
        let after = PHASE.load(Ordering::Acquire) == 2;
        // SAFETY: mapped until the other thread unmaps it; a store after that must fault.
        unsafe { write_volatile(at, n) };
        n = n.wrapping_add(1);
        TOUCHES.store(n, Ordering::Release);
        if after {
            SURVIVED.store(1, Ordering::Release);
            let _ = sys::futex::wake(&SURVIVED, 1);
            sys::thread_exit(0)
        }
    }
}

fn start_thread(entry: sys::ThreadEntry, arg: u64, ctid: *mut u32) -> bool {
    let Some(stack) = map(STACK_PAGES) else { return false };
    // SAFETY: pages mapped for this thread alone and never unmapped; a caller's `ctid` is null or a static.
    unsafe { sys::thread::create_with_tls(entry, stack + STACK_PAGES * page(), arg, ctid, 0) }.is_ok()
}

fn shoot() -> ! {
    let Some(base) = map(3) else { sys::exit(REFUSED) };
    fill(base, 3, 7);
    MID.store(base + page(), Ordering::Release);
    if !start_thread(toucher, 0, core::ptr::null_mut()) {
        sys::exit(REFUSED);
    }
    let d = Deadline::in_ms(5_000);
    while TOUCHES.load(Ordering::Acquire) < 1000 {
        if d.expired() {
            sys::exit(SLOW);
        }
        sys::yield_now();
    }
    if unmap(base + page(), 1) != 0 {
        sys::exit(REFUSED);
    }
    PHASE.store(2, Ordering::Release);
    let d = Deadline::in_ms(5_000);
    while SURVIVED.load(Ordering::Acquire) == 0 && !d.expired() {
        let _ = sys::futex::wait(&SURVIVED, 0, 10_000_000);
    }
    sys::exit(if SURVIVED.load(Ordering::Acquire) != 0 { STORED_PAST } else { SLOW })
}

/// Three regions mapped at once and released, the lowest first. The maps that follow take their addresses, or the ones right below
/// while those wait in the quarantine: either way in a page table that is there and charged.
fn warm_regions() {
    const PAGES: usize = 2;
    let table = page() * (page() / 8);
    for _ in 0..2 {
        let held = [(); 3].map(|()| sys::mem::create_mapped(PAGES as u64, sys::SHM_RW).ok());
        let low = held.iter().flatten().map(|(_, at)| at.as_ptr() as usize).min();
        for (shm, _) in held.into_iter().rev().flatten() {
            let _ = sys::mem::release(shm);
        }
        if low.is_some_and(|at| at % table >= 3 * PAGES * page()) {
            return;
        }
    }
}

/// Clones own their bytes. `c1` is copied at once (the source is mapped writable); `c2`, cloned from `c1` that
/// nobody maps, shares its frames until its write mapping gives it its own. Kernel faults: a clone that shares a
/// written frame, a second map of one region. Canary `memobj-cow-no-break-canary` (needs its kernel line): `c1`
/// reads `c2`'s bytes.
fn clones(t: &mut Tap) {
    warm_regions();
    let before = pages_used();
    let Ok((src, a)) = sys::mem::create_mapped(2, sys::SHM_RW) else {
        t.check(b"create and map a region", false, -1);
        return;
    };
    let a = a.as_ptr() as usize;
    fill(a, 2, 0xA1);
    let again = sys::call_error::word_of(sys::mem::map(&src).map(|p| p.as_ptr() as usize));
    t.check(b"a second map of one region is Busy", again == st(sys::Status::Busy), again);
    let c1 = match sys::mem::snapshot(&src, sys::SHM_RW) {
        Ok(c) => c,
        Err(e) => {
            t.check(b"clone a mapped region", false, e.word());
            let _ = sys::mem::release(src);
            return;
        }
    };
    let c2 = match sys::mem::snapshot(&c1, sys::SHM_RW) {
        Ok(c) => c,
        Err(e) => {
            t.check(b"clone a clone nobody maps", false, e.word());
            let _ = sys::mem::release(c1);
            let _ = sys::mem::release(src);
            return;
        }
    };
    let m2 = sys::mem::map(&c2).map_or(0, |p| p.as_ptr() as usize);
    let m2_ok = m2 != 0 && holds(m2, 2, 0xA1);
    if m2 != 0 {
        fill(m2, 2, 0xC2);
    }
    let m1 = sys::mem::map(&c1).map_or(0, |p| p.as_ptr() as usize);
    let m1_ok = m1 != 0 && holds(m1, 2, 0xA1);
    t.check(b"a clone reads its source's bytes", m1_ok && m2_ok, m1_ok as isize + m2_ok as isize);
    if m1 != 0 {
        fill(m1, 2, 0xC1);
    }
    fill(a, 2, 0xA2);
    let apart = m1 != 0 && m2 != 0 && holds(m1, 2, 0xC1) && holds(m2, 2, 0xC2) && holds(a, 2, 0xA2);
    t.check(b"a clone and its source never see each other's stores", apart, apart as isize);
    let rc = sys::call_error::word_of(sys::mem::release(c2))
        | sys::call_error::word_of(sys::mem::release(c1))
        | sys::call_error::word_of(sys::mem::release(src));
    let after = pages_used();
    t.check(b"released regions give their charge back", rc == 0 && after == before, after - before);
}

/// Words a create or an anonymous map must refuse with `Invalid`, changing nothing. Kernel fault: a reserved bit
/// served (a class, a retained or secret object, an executable anonymous page). Canaries
/// `memobj-retain-known-canary`, `memobj-secret-known-canary`, `memobj-class-known-canary` (azos_abi, need their kernel
/// line). Mutant: `sys_mmap` without its `Prot::from_bits` refusal.
// covers: SYS_MO_CREATE err:Invalid
// covers: SYS_MO_MAP err:Invalid
fn reserved_words(t: &mut Tap) {
    let rw = sys::SHM_RW;
    let words: [u64; 12] = [
        2,
        3,
        rw | 1 << 2,
        rw | 1 << 7,
        rw | 1 << SHM_CREATE_KIND_SHIFT,
        rw | SHM_ATTR_RETAIN << SHM_CREATE_ATTR_SHIFT,
        rw | SHM_ATTR_SECRET << SHM_CREATE_ATTR_SHIFT,
        rw | 0x80 << SHM_CREATE_ATTR_SHIFT,
        rw | SHM_KIND_CONTIG << SHM_CREATE_KIND_SHIFT | SHM_ATTR_VOLATILE << SHM_CREATE_ATTR_SHIFT,
        rw | SHM_CREATE_CLONE,
        rw | 1 << SHM_CLASS_SHIFT,
        rw | 1 << 32,
    ];
    let before = pages_used();
    let mut served = 0isize;
    for w in words {
        match sys::mem::create(1, w) {
            Ok(cap) => {
                served += 1;
                let _ = sys::mem::release(cap);
            }
            Err(e) if e.word() != st(sys::Status::Invalid) => served += 1,
            Err(_) => {}
        }
    }
    t.check(b"a create word with a reserved bit is Invalid", served == 0, served);
    let mut mapped = 0isize;
    for (prot, flags) in [(4u64, 0u64), (3, 1), (3, 2), (3, 1 << 40)] {
        // SAFETY: an anonymous map reads and writes no memory of the caller; the words are the test.
        let r = unsafe { azos_rt_core::syscall5(SYS_MO_MAP, 0, 0, page() as u64, prot, flags) };
        if r != st(sys::Status::Invalid) {
            mapped += 1;
            if r > 0 {
                let _ = unmap(r as usize, 1);
            }
        }
    }
    t.check(b"an anonymous map with an unnamed prot or flag bit is Invalid", mapped == 0, mapped);
    // SAFETY: as above.
    let empty = unsafe { azos_rt_core::syscall5(SYS_MO_MAP, 0, 0, 0, 3, 0) };
    t.check(b"an anonymous map of no length is Invalid", empty == st(sys::Status::Invalid), empty);
    let after = pages_used();
    t.check(b"refused words leave the charge as it was", after == before, after - before);
}

/// This image's row is `soft_rt`, a real-time class, so the process pins memory: `MEMOBJ_RESTORE` answers 0, and the
/// reference it takes goes with the release. Kernel fault: a pinning process refused its setup call. Mutant:
/// `memobj_holder_pins` false. The refusal of a process that pins nothing is [`fair_unpins`]'s.
fn restore_pinned(t: &mut Tap) {
    let before = pages_used();
    let Ok(cap) = sys::mem::create(1, sys::SHM_RW | SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT) else {
        t.check(b"create a swappable region", false, -1);
        return;
    };
    let rc = sys::call_error::word_of(sys::mem::restore(&cap));
    t.check(b"restore by a process of a real-time class succeeds", rc == 0, rc);
    let rel = sys::call_error::word_of(sys::mem::release(cap));
    let after = pages_used();
    t.check(b"the reference of a restore goes with the release", rel == 0 && after == before, after - before);
}

/// `MEMOBJ_RESTORE` is for a process that pins memory: it answers 0 while the row's real-time class is in force, and `Invalid` once this
/// thread, the only one, has asked for a fair priority. Kernel fault: the row's class outlives the change. Mutant `fair-keeps-row-class`.
fn fair_unpins() -> ! {
    let restore = || {
        let cap = sys::mem::create(1, sys::SHM_RW | SHM_ATTR_SWAPPABLE << SHM_CREATE_ATTR_SHIFT).ok()?;
        let rc = sys::call_error::word_of(sys::mem::restore(&cap));
        let _ = sys::mem::release(cap);
        Some(rc)
    };
    if restore() != Some(0) {
        sys::exit(REFUSED);
    }
    if sys::sched::schedule(sys::sched::Class::Fair { prio: crate::sched::FAIR_LAST, warrant: None }).is_err() {
        sys::exit(REFUSED);
    }
    sys::exit(if restore() == Some(st(sys::Status::Invalid)) { PASSED } else { STILL_PINNED })
}

static RACE_FAIL: AtomicU32 = AtomicU32::new(0);
static RACE_STOP: AtomicU32 = AtomicU32::new(0);
static RACE_CTID: AtomicU32 = AtomicU32::new(0);

fn race_fail(code: i32) {
    let _ = RACE_FAIL.compare_exchange(0, code as u32, Ordering::AcqRel, Ordering::Acquire);
}

/// One page, anonymous or a region, that must arrive zeroed and hold this owner's bytes until it goes.
fn race_round(who: u64, i: u64) {
    let tag = who << 56 | i << 8 | 0x5A;
    if (i + who) % 2 == 0 {
        let Some(p) = map(1) else { return race_fail(REFUSED) };
        if !zeroed(p, 1) {
            race_fail(NOT_ZERO);
        }
        fill(p, 1, tag);
        sys::yield_now();
        if !holds(p, 1, tag) {
            race_fail(FOREIGN);
        }
        if unmap(p, 1) != 0 {
            race_fail(REFUSED);
        }
    } else {
        let Ok((shm, p)) = sys::mem::create_mapped(1, sys::SHM_RW) else { return race_fail(REFUSED) };
        let p = p.as_ptr() as usize;
        if !zeroed(p, 1) {
            race_fail(NOT_ZERO);
        }
        fill(p, 1, tag);
        sys::yield_now();
        if !holds(p, 1, tag) {
            race_fail(FOREIGN);
        }
        if sys::mem::release(shm).is_err() {
            race_fail(REFUSED);
        }
    }
}

extern "C" fn racer(_: u64, _: u64, _: u64) -> ! {
    for i in 0..RACE_ITERS {
        if RACE_STOP.load(Ordering::Acquire) != 0 || RACE_FAIL.load(Ordering::Acquire) != 0 {
            break;
        }
        race_round(1, i);
    }
    sys::thread_exit(0)
}

/// Two threads map, fill, check and give back one page at a time, one anonymous while the other uses a region.
/// Kernel fault: a release or unmap that clears a sibling's mapping booked at the address it held, or an address
/// that goes back before its frames were shot down. Mutant `mo-unmap-before-lock` (tools/test/mutants.tsv).
fn race() -> ! {
    RACE_CTID.store(u32::MAX, Ordering::Release);
    if !start_thread(racer, 0, RACE_CTID.as_ptr()) {
        sys::exit(REFUSED);
    }
    let d = Deadline::in_ms(30_000);
    for i in 0..RACE_ITERS {
        if RACE_FAIL.load(Ordering::Acquire) != 0 || d.expired() {
            break;
        }
        race_round(0, i);
    }
    RACE_STOP.store(1, Ordering::Release);
    let d = Deadline::in_ms(10_000);
    loop {
        let v = RACE_CTID.load(Ordering::Acquire);
        if v == 0 || d.expired() {
            break;
        }
        let _ = sys::futex::wait(&RACE_CTID, v, 10_000_000);
    }
    let f = RACE_FAIL.load(Ordering::Acquire);
    sys::exit(if f != 0 { f as i32 } else { PASSED })
}
