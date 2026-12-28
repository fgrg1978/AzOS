// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Limits as ring 3 meets them: threads and memory objects up to the documented refusal, room again after one
//! goes, the same count on a second fill, and a soak of legal calls after which the Domain's charge, its tasks and
//! its room for handles are what they were. The limits are found, never assumed: Kconfig sizes them.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use azos_libsys as sys;
use sys::thread::Stack;

use crate::memory::{fill, holds, map, pages_used, unmap, words, Region};
use crate::{join, st, Deadline, Line, Tap};

/// One create past the most this build allows: its limit counts the first thread.
const MAX_THREADS: usize = azos_limits::GROUP_THREADS_MAX;
/// A parked thread makes two calls and holds no buffer. 4 KiB with the word of [`Stack`].
const STACK: usize = 4096 - 16;
/// Past the most memory objects any build allows (Kconfig `MAX_MEMOBJS` ends at 4096).
const MAX_OBJECTS: usize = 4096;
const SOAK_CYCLES: u64 = 200;
/// Addresses given back wait before they serve again. After this many cycles as many ranges wait as ever will: a cycle takes the
/// addresses an earlier one left, whose page tables are there, and the charge of a cycle is what it gives back.
const WARM_CYCLES: u64 = azos_limits::MM_VA_QUARANTINE_RANGES as u64;

static GO: [AtomicU32; MAX_THREADS] = [const { AtomicU32::new(0) }; MAX_THREADS];

/// Part of the image, which the row's page budget covers whatever the thread limit is: a mapped stack would meet the
/// budget first.
static STACKS: [Stack<STACK>; MAX_THREADS] = [const { Stack::new() }; MAX_THREADS];
static OBJECTS: [AtomicUsize; MAX_OBJECTS] = [const { AtomicUsize::new(0) }; MAX_OBJECTS];

pub fn run(t: &mut Tap) {
    let objects = memory_objects(t);
    threads(t);
    soak(t, objects);
}

fn members() -> isize {
    sys::domain::own().map_or(-1, |o| o.members as isize)
}

/// The pages this Domain is charged, and the bytes of them the kernel keeps for it (tables among them).
fn charge() -> (isize, i64) {
    let kernel = sys::domain::memory().ok().and_then(|m| m.get(azos_abi::invoke::MEMORY_KERNEL));
    (pages_used(), kernel.map_or(-1, |b| b.used as i64))
}

/// What the charge was, is, and is 100 ms later: a table is in both numbers, a page of the program in the first alone.
fn charge_differs(before: (isize, i64), after: (isize, i64)) {
    sys::sleep(100);
    let mut l = Line::new();
    l.put(b"[NTEST] note exhaust: pages, kernel bytes: before, after, 100 ms later");
    for (pages, kernel) in [before, after, charge()] {
        l.put(b" ");
        l.int(pages as i64);
        l.put(b" ");
        l.int(kernel);
    }
    l.end();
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
    sys::thread::start(parked, &STACKS[slot], slot as u64).map_or_else(|e| e.word(), |_| 0)
}

/// Let the thread in `slot` exit and wait for its end.
fn stop(slot: usize) -> bool {
    GO[slot].store(1, Ordering::Release);
    let _ = sys::futex::wake(&GO[slot], 1);
    join(&STACKS[slot], 5_000)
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
    let crooked = core::ptr::from_ref(&STACKS[0]) as usize + STACK - 8;
    // SAFETY: a stack that is no multiple of 16 is refused before a thread is made.
    let crooked = unsafe { sys::thread::create_with_tls(parked, crooked, 0, core::ptr::null_mut(), 0) };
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

/// One pass over the legal good paths: an anonymous mapping, a region and its clone, a thread.
fn cycle(i: u64) -> bool {
    let mut ok = match map(2) {
        Some(p) => {
            fill(words(&p), i);
            holds(words(&p), i) && unmap(p) == 0
        }
        None => false,
    };
    ok &= match Region::create(1) {
        Some(r) => {
            fill(r.words(), !i);
            let copy = sys::mem::snapshot(r.cap(), sys::SHM_RO);
            let held = holds(r.words(), !i);
            let copied = copy.is_ok_and(|c| sys::mem::release(c).is_ok());
            held && copied && r.release() == 0
        }
        None => false,
    };
    ok && start(0) == 0 && stop(0)
}

/// `SOAK_CYCLES` cycles (fewer if the clock runs out: a slow machine is no failure), after `WARM_CYCLES`: the charge, the task
/// count and the room for objects end where they started. Kernel fault: anything a legal call keeps. Canaries
/// `memobj-charge-stays-canary`, `budget-munmap-keeps-charge-canary` (need their kernel lines).
fn soak(t: &mut Tap, objects: usize) {
    // Before the first cycle: its thread may still be ending when the cycle returns.
    let first = members();
    let mut ok = (0..WARM_CYCLES).fold(true, |ok, i| cycle(i) && ok);
    let members0 = members_settle(first);
    let before = charge();
    let d = Deadline::in_ms(40_000);
    let mut done = 0u64;
    while done < SOAK_CYCLES && !d.expired() {
        done += 1;
        ok &= cycle(done);
    }
    t.check(b"every legal call of the soak succeeds", ok, done as isize);
    let m = members_settle(members0);
    let after = charge();
    let left = after.0 - before.0;
    if left != 0 {
        charge_differs(before, after);
    }
    t.check(b"after the soak the charge is what it was", left == 0, left);
    t.check(b"after the soak the Domain counts its tasks as before", m == members0, m - members0);
    let fit = objects.min(room());
    let (n, _, _) = fill_objects();
    let _ = release_objects(n);
    t.check(b"after the soak as many objects fit", n == fit, n as isize - fit as isize);
}
