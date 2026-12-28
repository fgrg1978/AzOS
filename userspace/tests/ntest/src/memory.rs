// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Memory as ring 3 sees it: the edge of a mapping, an unmap beside live pages, a clone that owns its bytes, the
//! refusals of a create or map word, and two threads mapping and unmapping at once. A fault ends the whole process
//! that makes it, so every store that must fault runs in a child of its own.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use azos_abi::exit_note::code::FAULT_ACCESS;
use azos_abi::syscall_nr::{
    SHM_ATTR_RETAIN, SHM_ATTR_SECRET, SHM_ATTR_SWAPPABLE, SHM_ATTR_VOLATILE, SHM_CLASS_SHIFT, SHM_CREATE_ATTR_SHIFT,
    SHM_CREATE_CLONE, SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG, SYS_MO_MAP, SYS_MO_UNMAP,
};
use azos_libsys as sys;
use sys::mem::Pages;
use sys::targets::Shm;
use sys::Cap;

use crate::{join, run_child, st, Deadline, Tap, STACK};

pub(crate) fn page() -> usize {
    sys::page_size()
}
/// Bytes one leaf page table maps.
fn leaf_span() -> usize {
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

pub(crate) fn map(pages: usize) -> Option<Pages> {
    sys::mem::pages(pages * page(), sys::Prot::READ_WRITE).ok()
}

pub(crate) fn unmap(pages: Pages) -> isize {
    sys::call_error::word_of(sys::mem::unmap_pages(pages))
}

pub(crate) fn words(pages: &Pages) -> &[AtomicU64] {
    pages.shared().and_then(|m| m.cells(0, m.len() / 8)).unwrap_or_default()
}

/// A memory call no typed call makes, which the kernel must refuse.
enum Crooked<'a> {
    /// An unmap that starts one byte inside the first page.
    UnmapInside(&'a Pages),
    /// An anonymous map with these words.
    Map { len: usize, prot: u64, flags: u64 },
}

fn crooked(call: Crooked) -> isize {
    let (nr, [a, b, c, d, e]) = match call {
        Crooked::UnmapInside(p) => (SYS_MO_UNMAP, [0, p.base() as u64 + 1, page() as u64, 0, 0]),
        Crooked::Map { len, prot, flags } => (SYS_MO_MAP, [0, 0, len as u64, prot, flags]),
    };
    // SAFETY: no page begins where the unmap does, so nothing goes; an anonymous map touches no memory of the caller.
    unsafe { azos_rt_core::syscall5(nr, a, b, c, d, e) }
}

/// A region this process has mapped, and its handle.
pub(crate) struct Region {
    shm: Cap<Shm>,
    at: NonNull<u8>,
    pages: usize,
}

impl Region {
    /// A new one, zeroed.
    pub(crate) fn create(pages: usize) -> Option<Self> {
        let (shm, at) = sys::mem::create_mapped(pages as u64, sys::SHM_RW).ok()?;
        Some(Self { shm, at, pages })
    }

    /// The first page of a region another program made.
    pub(crate) fn first_page(shm: Cap<Shm>) -> Result<Self, isize> {
        let at = sys::mem::map(&shm).map_err(|e| e.word())?;
        Ok(Self { shm, at, pages: 1 })
    }

    /// Map `shm`, a clone of this region or of a clone of it. The handle comes back where it does not map.
    fn map_clone(&self, shm: Cap<Shm>) -> Result<Self, Cap<Shm>> {
        match sys::mem::map(&shm) {
            Ok(at) => Ok(Self { shm, at, pages: self.pages }),
            Err(_) => Err(shm),
        }
    }

    pub(crate) fn cap(&self) -> &Cap<Shm> {
        &self.shm
    }

    pub(crate) fn base(&self) -> usize {
        self.at.as_ptr() as usize
    }

    pub(crate) fn words(&self) -> &[AtomicU64] {
        // SAFETY: the region has at least `pages` pages, mapped read-write until `release` takes the value.
        let map = unsafe { sys::SharedMap::from_mapping(self.base(), self.pages * page()) };
        map.and_then(|m| m.cells(0, m.len() / 8)).unwrap_or_default()
    }

    pub(crate) fn release(self) -> isize {
        sys::call_error::word_of(sys::mem::release(self.shm))
    }
}

/// Every word becomes `tag ^ index`.
pub(crate) fn fill(words: &[AtomicU64], tag: u64) {
    for (w, i) in words.iter().zip(0u64..) {
        w.store(tag ^ i, Ordering::Relaxed);
    }
}

/// Every word is what [`fill`] with `tag` wrote.
pub(crate) fn holds(words: &[AtomicU64], tag: u64) -> bool {
    !words.is_empty() && words.iter().zip(0u64..).all(|(w, i)| w.load(Ordering::Relaxed) == tag ^ i)
}

fn zeroed(words: &[AtomicU64]) -> bool {
    words.iter().all(|w| w.load(Ordering::Relaxed) == 0)
}

pub fn run(t: &mut Tap) {
    neighbours(t);
    edges(t);
    shootdown(t);
    clones(t);
    reserved_words(t);
    restore_pinned(t);
    changed_word(t);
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
    let warm = map(3).map_or(0, |p| {
        let base = p.base();
        fill(words(&p), 0);
        let _ = unmap(p);
        base
    });
    let before = pages_used();
    let cut = map(3).and_then(|mut low| {
        let mut middle = low.split_off(page())?;
        let high = middle.split_off(page())?;
        Some((low, middle, high))
    });
    let Some((low, middle, high)) = cut else {
        t.check(b"map three pages", false, -1);
        return;
    };
    let base = low.base();
    for (p, tag) in [&low, &middle, &high].into_iter().zip(0x1000..) {
        fill(words(p), tag);
    }
    let rc = unmap(middle);
    t.check(b"unmap of the middle page", rc == 0, rc);
    let kept = holds(words(&low), 0x1000) && holds(words(&high), 0x1002);
    t.check(b"the pages beside an unmapped one keep every byte", kept, kept as isize);
    let rc = crooked(Crooked::UnmapInside(&low));
    t.check(b"an unaligned unmap is Invalid", rc == st(sys::Status::Invalid), rc);
    t.check(b"an unaligned unmap leaves the page", holds(words(&low), 0x1000), 0);
    let rc = unmap(low) | unmap(high);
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
    let Some(mut low) = map(2) else { sys::exit(REFUSED) };
    if low.split_off(page()).map(unmap) != Some(0) {
        sys::exit(REFUSED);
    }
    let back = low.shared().and_then(|m| m.cells::<AtomicU8>(page() - 1, 1)).map(|last| {
        last[0].store(0xA5, Ordering::Relaxed);
        core::hint::black_box(last)[0].load(Ordering::Relaxed)
    });
    if back != Some(0xA5) {
        sys::exit(LAST_LOST);
    }
    if !next {
        sys::exit(LAST_OK);
    }
    MID.store(low.base() + page(), Ordering::Release);
    store_mid(0x5A);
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

/// The page the kernel ends this process at once it is unmapped.
static MID: AtomicUsize = AtomicUsize::new(0);
static PHASE: AtomicU32 = AtomicU32::new(0);
static TOUCHES: AtomicU64 = AtomicU64::new(0);
static SURVIVED: AtomicU32 = AtomicU32::new(0);

fn store_mid(n: u64) {
    // SAFETY: a page of this process while it is mapped; a store after that must fault, which is the test.
    unsafe { (MID.load(Ordering::Acquire) as *mut u64).write_volatile(n) };
}

extern "C" fn toucher(_: u64, _: u64, _: u64) -> ! {
    let mut n = 0u64;
    loop {
        let after = PHASE.load(Ordering::Acquire) == 2;
        store_mid(n);
        n = n.wrapping_add(1);
        TOUCHES.store(n, Ordering::Release);
        if after {
            SURVIVED.store(1, Ordering::Release);
            let _ = sys::futex::wake(&SURVIVED, 1);
            sys::thread_exit(0)
        }
    }
}

fn shoot() -> ! {
    let Some(mut low) = map(3) else { sys::exit(REFUSED) };
    fill(words(&low), 7);
    let Some(mut middle) = low.split_off(page()) else { sys::exit(REFUSED) };
    let _high = middle.split_off(page());
    MID.store(middle.base(), Ordering::Release);
    if sys::thread::start(toucher, &STACK, 0).is_err() {
        sys::exit(REFUSED);
    }
    let d = Deadline::in_ms(5_000);
    while TOUCHES.load(Ordering::Acquire) < 1000 {
        if d.expired() {
            sys::exit(SLOW);
        }
        sys::yield_now();
    }
    if unmap(middle) != 0 {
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
    let Some(src) = Region::create(2) else {
        t.check(b"create and map a region", false, -1);
        return;
    };
    fill(src.words(), 0xA1);
    let again = sys::call_error::word_of(sys::mem::map(src.cap()).map(|p| p.as_ptr() as usize));
    t.check(b"a second map of one region is Busy", again == st(sys::Status::Busy), again);
    let c1 = match sys::mem::snapshot(src.cap(), sys::SHM_RW) {
        Ok(c) => c,
        Err(e) => {
            t.check(b"clone a mapped region", false, e.word());
            let _ = src.release();
            return;
        }
    };
    let c2 = match sys::mem::snapshot(&c1, sys::SHM_RW) {
        Ok(c) => c,
        Err(e) => {
            t.check(b"clone a clone nobody maps", false, e.word());
            let _ = sys::mem::release(c1);
            let _ = src.release();
            return;
        }
    };
    let m2 = src.map_clone(c2);
    let m2_ok = m2.as_ref().is_ok_and(|r| holds(r.words(), 0xA1));
    if let Ok(r) = &m2 {
        fill(r.words(), 0xC2);
    }
    let m1 = src.map_clone(c1);
    let m1_ok = m1.as_ref().is_ok_and(|r| holds(r.words(), 0xA1));
    t.check(b"a clone reads its source's bytes", m1_ok && m2_ok, m1_ok as isize + m2_ok as isize);
    if let Ok(r) = &m1 {
        fill(r.words(), 0xC1);
    }
    fill(src.words(), 0xA2);
    let own = |r: &Result<Region, Cap<Shm>>, tag| r.as_ref().is_ok_and(|r| holds(r.words(), tag));
    let apart = own(&m1, 0xC1) && own(&m2, 0xC2) && holds(src.words(), 0xA2);
    t.check(b"a clone and its source never see each other's stores", apart, apart as isize);
    let release = |r: Result<Region, Cap<Shm>>| r.map_or_else(|c| sys::call_error::word_of(sys::mem::release(c)), Region::release);
    let rc = release(m2) | release(m1) | src.release();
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
        mapped += isize::from(crooked(Crooked::Map { len: page(), prot, flags }) != st(sys::Status::Invalid));
    }
    t.check(b"an anonymous map with an unnamed prot or flag bit is Invalid", mapped == 0, mapped);
    let empty = crooked(Crooked::Map { len: 0, prot: 3, flags: 0 });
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

/// A requeue names the value its word had, so a wake that came between is seen. Kernel fault: waiters moved by a stale read.
// covers: SYS_FUTEX_WAKE err:Again
fn changed_word(t: &mut Tap) {
    let (from, to) = (AtomicU32::new(5), AtomicU32::new(0));
    let stale = sys::futex_requeue(&from, 1, &to, 1, 4).map_or_else(|e| st(e), |(woken, moved)| (woken + moved) as isize);
    let now = sys::futex_requeue(&from, 1, &to, 1, 5);
    t.check(b"a requeue of a word that changed is Again, and of one that did not is served", stale == st(sys::Status::Again) && now == Ok((0, 0)), stale);
}

/// `MEMOBJ_RESTORE` is for a process that pins memory: it answers 0 while the row's real-time class is in force, and `Invalid` once this
/// thread, the only one, has asked for a fair priority. Kernel fault: the row's class outlives the change. Mutant `fair-keeps-row-class`.
// covers: MEMOBJ_RESTORE err:Invalid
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

fn race_fail(code: i32) {
    let _ = RACE_FAIL.compare_exchange(0, code as u32, Ordering::AcqRel, Ordering::Acquire);
}

/// One page, anonymous or a region, that must arrive zeroed and hold this owner's bytes until it goes.
fn race_round(who: u64, i: u64) {
    let tag = who << 56 | i << 8 | 0x5A;
    let keeps = |words: &[AtomicU64]| {
        if !zeroed(words) {
            race_fail(NOT_ZERO);
        }
        fill(words, tag);
        sys::yield_now();
        if !holds(words, tag) {
            race_fail(FOREIGN);
        }
    };
    let gone = if (i + who) % 2 == 0 {
        map(1).map(|p| {
            keeps(words(&p));
            unmap(p)
        })
    } else {
        Region::create(1).map(|r| {
            keeps(r.words());
            r.release()
        })
    };
    if gone != Some(0) {
        race_fail(REFUSED);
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
    if sys::thread::start(racer, &STACK, 0).is_err() {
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
    let _ = join(&STACK, 10_000);
    let f = RACE_FAIL.load(Ordering::Acquire);
    sys::exit(if f != 0 { f as i32 } else { PASSED })
}
