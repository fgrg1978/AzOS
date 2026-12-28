// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Limits as ring 3 meets them: threads and memory objects up to the documented refusal, room again after one
//! goes, the same count on a second fill, and a soak of legal calls after which the Domain's charge, its tasks and
//! its room for handles are what they were. The limits are found, never assumed: Kconfig sizes them.

use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use azos_libsys as sys;

use crate::memory::{fill, holds, leaf_span, map, page, pages_used, unmap};
use crate::{st, Deadline, Line, Tap};

/// One create past the most this build allows: its limit counts the first thread.
const MAX_THREADS: usize = azos_limits::GROUP_THREADS_MAX;
/// A parked thread makes two calls and holds no buffer.
const STACK: usize = 4096;
/// Past the most memory objects any build allows (Kconfig `MAX_MEMOBJS` ends at 4096).
const MAX_OBJECTS: usize = 4096;
const SOAK_CYCLES: u64 = 200;

static GO: [AtomicU32; MAX_THREADS] = [const { AtomicU32::new(0) }; MAX_THREADS];
static CTID: [AtomicU32; MAX_THREADS] = [const { AtomicU32::new(0) }; MAX_THREADS];

#[repr(C, align(16))]
struct Stack([u8; STACK]);

/// Part of the image, which the row's page budget covers whatever the thread limit is: a mapped stack would meet the
/// budget first.
static mut STACKS: [Stack; MAX_THREADS] = [const { Stack([0; STACK]) }; MAX_THREADS];
static OBJECTS: [AtomicUsize; MAX_OBJECTS] = [const { AtomicUsize::new(0) }; MAX_OBJECTS];

pub fn run(t: &mut Tap) {
    let objects = memory_objects(t);
    threads(t);
    soak(t, objects);
}

fn members() -> isize {
    sys::domain::own().map_or(-1, |o| o.members as isize)
}

/// The lowest charge over 100 ms: a thread leaves the Domain's count before its last page is back.
fn charge_rest() -> isize {
    let d = Deadline::in_ms(100);
    let mut low = pages_used();
    while !d.expired() {
        sys::sleep(1);
        low = low.min(pages_used());
    }
    low
}

/// The charge above `want` once it is back there, or the last one read at the deadline. Pages that come back late (a thread's exit
/// still being finished) are said: how long it took and how many there were.
fn charge_settle(want: isize) -> isize {
    let d = Deadline::in_ms(5_000);
    let (first, mut waited) = (pages_used() - want, 0);
    loop {
        let left = pages_used() - want;
        if left == 0 || d.expired() {
            if waited > 0 {
                let mut l = Line::new();
                l.put(b"[NTEST] note exhaust: charge late, ms, first, left ");
                for (i, n) in [waited, first as i64, left as i64].into_iter().enumerate() {
                    if i > 0 {
                        l.put(b" ");
                    }
                    l.int(n);
                }
                l.end();
            }
            return left;
        }
        sys::sleep(1);
        waited += 1;
    }
}

/// The Domain's task count once it is back at `want`, or the last one read at the deadline.
fn members_settle(want: isize) -> isize {
    let d = Deadline::in_ms(5_000);
    loop {
        let m = members();
        if m == want || d.expired() {
            return m;
        }
        sys::sleep(1);
    }
}

extern "C" fn parked(_: u64, _: u64, slot: u64) -> ! {
    let go = &GO[slot as usize];
    while go.load(Ordering::Acquire) == 0 {
        let _ = sys::futex::wait(go, 0, 100_000_000);
    }
    sys::thread_exit(0)
}

/// Start a parked thread in `slot`: 0, or the refusal's word. Its handle closes at once; the thread runs on.
fn start(slot: usize) -> isize {
    GO[slot].store(0, Ordering::Release);
    CTID[slot].store(u32::MAX, Ordering::Release);
    let top = addr_of_mut!(STACKS) as usize + (slot + 1) * STACK;
    // SAFETY: the slot's stack is free until `stop` saw its word cleared; the word is a static.
    match unsafe { sys::thread::create_with_tls(parked, top, slot as u64, CTID[slot].as_ptr(), 0) } {
        Ok(_) => 0,
        Err(e) => {
            CTID[slot].store(0, Ordering::Release);
            e.word()
        }
    }
}

/// Let the thread in `slot` exit and wait for its cleared word.
fn stop(slot: usize) -> bool {
    GO[slot].store(1, Ordering::Release);
    let _ = sys::futex::wake(&GO[slot], 1);
    let d = Deadline::in_ms(5_000);
    loop {
        let v = CTID[slot].load(Ordering::Acquire);
        if v == 0 {
            return true;
        }
        if d.expired() {
            return false;
        }
        let _ = sys::futex::wait(&CTID[slot], v, 10_000_000);
    }
}

fn stop_all(n: usize) -> bool {
    (0..n).fold(true, |ok, s| stop(s) && ok)
}

/// Threads until the first refusal: how many, and the refusal's word.
fn fill_threads() -> (usize, isize) {
    for slot in 0..MAX_THREADS {
        let r = start(slot);
        if r != 0 {
            return (slot, r);
        }
    }
    (MAX_THREADS, 0)
}

/// Threads up to `Again`; one ends and exactly one more starts; all end and the Domain counts the tasks it had; a
/// second fill reaches the same number. Kernel faults: a thread past the limit, a group slot an exit does not give
/// back, a refused create that keeps a slot. Canary `threads-no-cleartid-canary` (no join), mutant: the group's
/// `live` not decremented at a thread's exit.
// covers: SYS_THREAD_CREATE good err:Again
fn threads(t: &mut Tap) {
    let again = st(sys::Status::Again);
    let first = members();
    // SAFETY: a stack that is no multiple of 16 is refused before a thread is made.
    let crooked = unsafe { sys::thread::create_with_tls(parked, addr_of_mut!(STACKS) as usize + STACK - 8, 0, core::ptr::null_mut(), 0) };
    let word = crooked.map_or_else(|e| e.word(), |_| 0);
    t.check(b"a thread on a crooked stack is Invalid", word == st(sys::Status::Invalid), word);
    let (n, why) = fill_threads();
    t.check(b"thread creates stop at Again below the most any build allows", why == again && n > 0, n as isize);
    if n == 0 || n == MAX_THREADS {
        let _ = stop_all(n);
        return;
    }
    let ended = stop(0);
    let d = Deadline::in_ms(5_000);
    let mut room = start(0);
    while room == again && !d.expired() {
        sys::sleep(1);
        room = start(0);
    }
    t.check(b"a thread that ended makes room for one more", ended && room == 0, room);
    let over = start(n);
    t.check(b"and for no second one", over == again, over);
    let top = if over == 0 { n + 1 } else { n };
    let all = stop_all(top);
    let m = members_settle(first);
    t.check(b"every thread ends and the Domain counts its tasks as before", all && m == first, m - first);
    let charged = pages_used();
    let (n2, why2) = fill_threads();
    let all = stop_all(n2);
    let m = members_settle(first);
    t.check(b"a second fill starts as many threads", all && n2 == n && why2 == why, n2 as isize - n as isize);
    let after = pages_used();
    t.check(b"after the second fill the charge and the tasks are as before", after == charged && m == first, after - charged);
}

/// One-page regions until the first refusal: how many, the refusal's word, and whether the refusal left the charge
/// of the last success.
fn fill_objects() -> (usize, isize, bool) {
    for i in 0..MAX_OBJECTS {
        let before = pages_used();
        match sys::mem::create(1, sys::SHM_RW) {
            Ok(c) => OBJECTS[i].store(c.into_raw() as usize, Ordering::Release),
            Err(e) => return (i, e.word(), pages_used() == before),
        }
    }
    (MAX_OBJECTS, 0, true)
}

/// Release what [`fill_objects`] made: how many releases were refused.
fn release_objects(n: usize) -> isize {
    let mut refused = 0;
    for o in &OBJECTS[..n] {
        let w = o.swap(0, Ordering::AcqRel);
        if !sys::Cap::from_raw(w as sys::HandleWord).is_some_and(|c| sys::mem::release(c).is_ok()) {
            refused += 1;
        }
    }
    refused
}

/// Memory objects up to a documented refusal (`Quota` for the Domain's share or budget, `TableFull` for the table of
/// objects or of handles, `NoMemory`), which leaves the charge of the last success; every release gives the charge
/// back; a second fill holds as many. Kernel faults: a failed mint that keeps frames charged, a release that keeps a
/// charge or a slot. Canary `memobj-charge-stays-canary` (needs its kernel line). The count, for the soak.
fn memory_objects(t: &mut Tap) -> usize {
    let base = pages_used();
    let (n, why, kept) = fill_objects();
    let documented = [sys::Status::Quota, sys::Status::TableFull, sys::Status::NoMemory].iter().any(|s| st(*s) == why);
    t.check(b"memory objects stop at Quota, TableFull or NoMemory", documented && n > 0, why);
    t.check(b"the refused create leaves the charge of the last success", kept, n as isize);
    let refused = release_objects(n);
    let after = pages_used();
    t.check(b"releasing every object gives the charge back", refused == 0 && after == base, after - base);
    let (n2, why2, _) = fill_objects();
    let _ = release_objects(n2);
    t.check(b"a second fill holds as many objects", n2 == n && why2 == why, n2 as isize - n as isize);
    n
}

/// Pages this Domain may still be charged. The row's kernel memory outlasts them (`frames_first_kmem_kib`): a table the soak
/// left takes more of that than one object does.
fn room() -> usize {
    let own = sys::domain::own().ok();
    own.and_then(|o| Some(o.page_limit?.saturating_sub(o.pages_used) as usize)).unwrap_or(usize::MAX)
}

/// The leaf tables a walk of mappings reached, by the lowest and the highest span it touched. Fresh addresses come next to the last
/// ones (those given back wait), so every span between the two was touched.
#[derive(Clone, Copy)]
struct Reach {
    lo: usize,
    hi: usize,
}

impl Reach {
    const NONE: Reach = Reach { lo: usize::MAX, hi: 0 };

    fn touch(&mut self, at: usize, pages: usize) {
        self.lo = self.lo.min(at / leaf_span());
        self.hi = self.hi.max((at + pages * page() - 1) / leaf_span());
    }

    fn tables(self) -> isize {
        if self.lo > self.hi { 0 } else { (self.hi - self.lo + 1) as isize }
    }
}

/// Where a cycle's mappings went: the anonymous ones climb from the break, the regions go down from the mmap area's cursor, and
/// neither reaches the other's tables.
#[derive(Clone, Copy)]
struct Walks {
    anon: Reach,
    region: Reach,
}

impl Walks {
    /// Leaf tables these walks reach that `before` did not: an unmap keeps its table, so the soak stays charged for them.
    fn tables_past(self, before: Walks) -> isize {
        self.anon.tables() - before.anon.tables() + self.region.tables() - before.region.tables()
    }
}

/// One pass over the legal good paths: an anonymous mapping, a region and its clone, a thread.
fn cycle(i: u64, walks: &mut Walks) -> bool {
    let mut ok = match map(2) {
        Some(p) => {
            walks.anon.touch(p, 2);
            fill(p, 2, i);
            holds(p, 2, i) && unmap(p, 2) == 0
        }
        None => false,
    };
    ok &= match sys::mem::create_mapped(1, sys::SHM_RW) {
        Ok((shm, p)) => {
            let p = p.as_ptr() as usize;
            walks.region.touch(p, 1);
            fill(p, 1, !i);
            let copy = sys::mem::snapshot(&shm, sys::SHM_RO);
            let held = holds(p, 1, !i);
            let copied = copy.is_ok_and(|c| sys::mem::release(c).is_ok());
            held && copied && sys::mem::release(shm).is_ok()
        }
        Err(_) => false,
    };
    ok && start(0) == 0 && stop(0)
}

/// `SOAK_CYCLES` cycles (fewer if the clock runs out: a slow machine is no failure), after one to warm the tables:
/// the charge, but for the tables of the addresses the soak climbed over, the task count and the room for objects end
/// where they started. Kernel fault: anything a legal call keeps. Canaries `memobj-charge-stays-canary`,
/// `budget-munmap-keeps-charge-canary` (need their kernel lines).
fn soak(t: &mut Tap, objects: usize) {
    let mut walks = Walks { anon: Reach::NONE, region: Reach::NONE };
    // Before the first cycle: its thread may still be ending when the cycle returns.
    let first = members();
    let warm = cycle(0, &mut walks);
    let from = walks;
    // The thread first: until it has ended its page is still charged, and the soak would seem to give one back too many.
    let members0 = members_settle(first);
    let pages0 = charge_rest();
    let d = Deadline::in_ms(40_000);
    let (mut done, mut ok) = (0u64, warm);
    while done < SOAK_CYCLES && !d.expired() {
        done += 1;
        ok &= cycle(done, &mut walks);
    }
    t.check(b"every legal call of the soak succeeds", ok, done as isize);
    let m = members_settle(members0);
    let tables = walks.tables_past(from);
    let left = charge_settle(pages0 + tables);
    t.check(b"after the soak the charge is what it was", left == 0, left);
    t.check(b"after the soak the Domain counts its tasks as before", m == members0, m - members0);
    let fit = objects.min(room());
    let (n, _, _) = fill_objects();
    let _ = release_objects(n);
    t.check(b"after the soak as many objects fit", n == fit, n as isize - fit as isize);
}
