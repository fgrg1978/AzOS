// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native PI calls `pi.rs` makes, answered as a kernel that names the calling thread [`NAME`] would. Each call is counted.
//! By default a held word answers `Again` instead of sleeping. With [`blocking`] the calls sleep and hand over as the kernel does, which is what the condition variable needs.

use core::sync::atomic::{AtomicU32, Ordering};
use std::cell::Cell;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use azos_abi::error::Status;

pub const NAME: u32 = 0x41;
const OWNER: u32 = azos_abi::syscall_nr::FUTEX_PI_OWNER_MASK;
const WAITERS: u32 = azos_abi::syscall_nr::FUTEX_PI_WAITERS;
const DIED: u32 = azos_abi::syscall_nr::FUTEX_PI_OWNER_DIED;
/// A word an owner let go with [`DIED`] set.
const CLOSED: u32 = OWNER | DIED;

thread_local! {
    pub static TRAPS: Cell<u32> = const { Cell::new(0) };
    static MINE: Cell<u32> = const { Cell::new(NAME) };
    static BLOCKING: Cell<bool> = const { Cell::new(false) };
    static WAIT_FAILS: Cell<Option<Status>> = const { Cell::new(None) };
}

/// The calling thread's next `wait_requeue_pi` answers `s` and owns nothing.
pub fn fail_next_wait(s: Status) {
    WAIT_FAILS.with(|f| f.set(Some(s)));
}

/// Name the calling thread `n` from now on, and make its calls sleep and hand over.
pub fn blocking(n: u32) {
    MINE.with(|m| m.set(n));
    BLOCKING.with(|b| b.set(true));
}

fn mine() -> u32 {
    MINE.with(Cell::get)
}

fn word(addr: usize) -> &'static AtomicU32 {
    TRAPS.with(|t| t.set(t.get() + 1));
    // SAFETY: the tests pass the address of a live `AtomicU32`.
    unsafe { &*(addr as *const AtomicU32) }
}

fn status(s: Status) -> isize {
    s.to_syscall_ret() as isize
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Cond { pi: usize },
    Lock,
}

struct Waiter {
    id: u64,
    name: u32,
    on: usize,
    kind: Kind,
    owns: bool,
    closed: bool,
}

#[derive(Default)]
struct Model {
    next: u64,
    queue: Vec<Waiter>,
}

static M: Mutex<Model> = Mutex::new(Model { next: 0, queue: Vec::new() });
static CV: Condvar = Condvar::new();
pub static REQUEUE_CALLS: AtomicU32 = AtomicU32::new(0);

fn join(m: &mut Model, name: u32, on: usize, kind: Kind) -> u64 {
    m.next += 1;
    m.queue.push(Waiter { id: m.next, name, on, kind, owns: false, closed: false });
    m.next
}

fn slot(m: &mut Model, id: u64) -> Option<&mut Waiter> {
    m.queue.iter_mut().find(|w| w.id == id)
}

fn leave(m: &mut Model, id: u64) {
    m.queue.retain(|w| w.id != id);
}

/// Sleep until `id` owns its word, or `timeout_ns` (`WAIT_FOREVER`: none) passes. Always leaves the queue.
fn sleep_until_owner(mut m: std::sync::MutexGuard<'static, Model>, id: u64, timeout_ns: u64) -> isize {
    let forever = timeout_ns == azos_abi::invoke::WAIT_FOREVER;
    let limit = std::time::Instant::now() + if forever { Duration::ZERO } else { Duration::from_nanos(timeout_ns) };
    loop {
        if slot(&mut m, id).is_some_and(|w| w.owns) {
            leave(&mut m, id);
            return 0;
        }
        if slot(&mut m, id).is_some_and(|w| w.closed) {
            leave(&mut m, id);
            return status(Status::NotRecoverable);
        }
        if forever {
            m = CV.wait(m).unwrap();
        } else {
            let left = limit.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                leave(&mut m, id);
                return status(Status::TimedOut);
            }
            m = CV.wait_timeout(m, left).unwrap().0;
        }
    }
}

pub fn trylock(addr: usize) -> isize {
    match word(addr).compare_exchange(0, mine(), Ordering::Acquire, Ordering::Relaxed) {
        Ok(_) => 0,
        Err(w) if w & !WAITERS == CLOSED => status(Status::NotRecoverable),
        Err(_) => status(Status::Again),
    }
}

/// The caller holds the lock at `addr`, a `PiLock` (one word), and takes it from an owner that ended.
pub fn owner_ended(addr: usize) {
    word(addr).fetch_or(DIED, Ordering::AcqRel);
}

/// A held word: the kernel marks it waited on before the caller sleeps.
pub fn lock(addr: usize) -> isize {
    let w = word(addr);
    if w.load(Ordering::Acquire) & !WAITERS == CLOSED {
        return status(Status::NotRecoverable);
    }
    if !BLOCKING.with(Cell::get) {
        if w.load(Ordering::Relaxed) == 0 {
            w.store(mine(), Ordering::Release);
            return 0;
        }
        w.fetch_or(WAITERS, Ordering::AcqRel);
        return status(Status::Again);
    }
    let mut m = M.lock().unwrap();
    loop {
        let seen = w.load(Ordering::Acquire);
        if seen & !WAITERS == CLOSED {
            return status(Status::NotRecoverable);
        }
        if seen & OWNER == 0 {
            if w.compare_exchange(seen, mine() | (seen & DIED), Ordering::AcqRel, Ordering::Acquire).is_ok() {
                return 0;
            }
        } else if w.compare_exchange(seen, seen | WAITERS, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            break;
        }
    }
    let id = join(&mut m, mine(), addr, Kind::Lock);
    sleep_until_owner(m, id, azos_abi::invoke::WAIT_FOREVER)
}

pub fn unlock(addr: usize) -> isize {
    let w = word(addr);
    if w.load(Ordering::Acquire) & OWNER != mine() {
        return status(Status::NotOwner);
    }
    let mut m = M.lock().unwrap();
    if w.load(Ordering::Acquire) & DIED != 0 {
        w.store(CLOSED, Ordering::Release);
        m.queue.iter_mut().filter(|q| q.on == addr && q.kind == Kind::Lock).for_each(|q| q.closed = true);
        CV.notify_all();
        return 0;
    }
    let heir = m.queue.iter_mut().filter(|q| q.on == addr && q.kind == Kind::Lock && !q.owns).min_by_key(|q| q.id);
    match heir {
        Some(q) => {
            q.owns = true;
            w.store(q.name | WAITERS, Ordering::Release);
            CV.notify_all();
        }
        None => w.store(0, Ordering::Release),
    }
    0
}

pub fn wait_requeue_pi(cond: usize, expected: u32, timeout_ns: u64, pi: usize) -> isize {
    let c = word(cond);
    if let Some(s) = WAIT_FAILS.with(Cell::take) {
        return status(s);
    }
    let mut m = M.lock().unwrap();
    if c.load(Ordering::Acquire) != expected {
        return status(Status::Again);
    }
    let id = join(&mut m, mine(), cond, Kind::Cond { pi });
    sleep_until_owner(m, id, timeout_ns)
}

pub fn cmp_requeue_pi(cond: usize, nr_requeue: u32, pi: usize, expected: u32) -> isize {
    REQUEUE_CALLS.fetch_add(1, Ordering::Relaxed);
    let c = word(cond);
    let p = word(pi);
    let mut m = M.lock().unwrap();
    if c.load(Ordering::Acquire) != expected {
        return status(Status::Again);
    }
    let mut ids: Vec<u64> = m.queue.iter().filter(|q| q.on == cond && matches!(q.kind, Kind::Cond { .. })).map(|q| q.id).collect();
    ids.sort_unstable();
    ids.truncate(nr_requeue as usize + 1);
    for (i, id) in ids.iter().enumerate() {
        let q = slot(&mut m, *id).unwrap();
        if i == 0 && p.compare_exchange(0, q.name, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            q.owns = true;
        } else {
            q.kind = Kind::Lock;
            q.on = pi;
            p.fetch_or(WAITERS, Ordering::AcqRel);
        }
    }
    CV.notify_all();
    ids.len() as isize
}
