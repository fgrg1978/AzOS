// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native threads: storm, join, objects, handles, PI names and the thread pointer.

use crate::*;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering as AO};

#[repr(C, align(16))]
struct ThreadStack([u8; 16 * 1024]);

static mut T_STACKS: [ThreadStack; 3] = [const { ThreadStack([0; 16 * 1024]) }; 3];

/// The top of thread stack `i` (16-byte aligned).
fn t_stack_top(i: usize) -> usize {
    unsafe { (core::ptr::addr_of_mut!(T_STACKS[i]) as usize) + 16 * 1024 }
}

/// Start `entry` on stack `i` with `arg` and the clear word `T_CTID[i]`. Its
/// handle is closed at once (the thread runs on): the handle's word, or the
/// failure's status as a negative word.
pub(crate) fn t_start(entry: sys::ThreadEntry, i: usize, arg: u64) -> isize {
    match sys::thread::create(entry, t_stack_top(i), arg, T_CTID[i].as_ptr()) {
        Ok(t) => t.raw() as isize,
        Err(e) => -(e.code() as isize),
    }
}

/// Clear-tid words (a join waits for 0) and the shared state the checks read.
pub(crate) static T_CTID: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

static T_COUNT: AtomicU64 = AtomicU64::new(0);

static T_LOCK: AtomicU32 = AtomicU32::new(0);

static mut T_PLAIN: u64 = 0;

static T_HANDLE: AtomicU32 = AtomicU32::new(0);

static T_READ_OK: AtomicU32 = AtomicU32::new(0);

static T_OPENED: AtomicU32 = AtomicU32::new(0);

static T_GATE: AtomicU32 = AtomicU32::new(0);

static T_TID: AtomicU32 = AtomicU32::new(0);

/// A futex lock: 0 free, 1 held, 2 held with waiters.
fn t_lock() {
    if T_LOCK.compare_exchange(0, 1, AO::Acquire, AO::Relaxed).is_ok() {
        return;
    }
    // Timed: the lock stays correct if a wake goes missing (the
    // `futex-wake-noop-canary` build), so that canary fails only the wake
    // check below instead of hanging the whole run.
    while T_LOCK.swap(2, AO::Acquire) != 0 {
        let _ = sys::futex_wait(&T_LOCK, 2, 50_000_000);
    }
}

fn t_unlock() {
    if T_LOCK.swap(0, AO::Release) == 2 {
        let _ = sys::futex_wake(&T_LOCK, 1);
    }
}

const T_ITERS: u64 = 2000;

/// Contend on the lock with a plain (non-atomic) increment under it, and
/// bump the atomic counter once per iteration.
extern "C" fn t_contend(_z: u64, _stack: u64, _arg: u64) -> ! {
    for _ in 0..T_ITERS {
        t_lock();
        unsafe { T_PLAIN = core::ptr::read_volatile(core::ptr::addr_of!(T_PLAIN)) + 1 };
        t_unlock();
        T_COUNT.fetch_add(1, AO::Relaxed);
    }
    sys::thread_exit(0)
}

/// Use the creator's file handle, open a file of its own for the creator,
/// then wait at the gate until released (so it is alive for the task-list
/// check).
extern "C" fn t_tables(_z: u64, _stack: u64, _arg: u64) -> ! {
    let mut b = [0u8; 1];
    let h = T_HANDLE.load(AO::Acquire);
    if sys::posix::file_read_typed(h as u32, &mut b) == 1 {
        T_READ_OK.store(1, AO::Release);
    }
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    T_OPENED.store(if f >= 0 { f as u32 } else { 0 }, AO::Release);
    T_TID.store(self_tid() as u32, AO::Release);
    let _ = sys::futex_wake(&T_TID, 1);
    while T_GATE.load(AO::Acquire) == 0 {
        let _ = sys::futex_wait(&T_GATE, 0, 0);
    }
    sys::thread_exit(0)
}

static T_WAKE_WORD: AtomicU32 = AtomicU32::new(0);

static T_WAKE_RC: AtomicU64 = AtomicU64::new(0);

/// Wait on `T_WAKE_WORD` for up to 2 s and record how the wait ended.
extern "C" fn t_waiter(_z: u64, _stack: u64, _arg: u64) -> ! {
    let rc = sys::futex_wait(&T_WAKE_WORD, 0, 2_000_000_000);
    T_WAKE_RC.store(rc as i64 as u64, AO::Release);
    sys::thread_exit(0)
}

/// A thread that exits at once.
extern "C" fn t_exit_now(_z: u64, _stack: u64, _arg: u64) -> ! {
    sys::thread_exit(0)
}

/// Rounds of [`check_thread_storm`].
const STORM_ROUNDS: usize = 200;

/// Thread-group exits, many times over, on every hart (CTXHUNT).
/// Each round: a child process whose two threads spin on one counter exits 7
/// (its exit must stop them); a thread exits and is joined; a child process
/// whose thread faults while the process exits is reaped.
///
/// Three kernel bugs failed it in about a second on `-smp 4`: the exit path
/// ran `do_schedule` with the hart id it entered on after a wait had moved it
/// (another hart's `current_idx` taken as its own), a Zombie's stack was
/// freed while its hart still ran on it, and the second of two threads
/// breaking one copy-on-write page died (`NotMapped` for an entry the first
/// had just broken). Canaries (gate rows): `exit-stale-hart-canary` and
/// `reap-window-canary` fault or wedge the kernel; `cow-spurious-canary`
/// fails the first check.
pub(crate) fn check_thread_storm() {
    let (mut code_ok, mut joined, mut faulted_reaped) = (0usize, 0usize, 0usize);
    for round in 0..STORM_ROUNDS {
        // The spinners run a millisecond, both bumping one counter, before
        // the exit stops them.
        // What each step saw, for the line a failed round prints: the
        // pid/tid, the reaped pid and status, and the guest ms it took. A
        // deadline that ran out reads ~20000 (reap) or ~5000 (join) here;
        // a wrong status at a short time is the kernel, not the clock.
        let mut seen = [[0isize; 4]; 3];
        let t0 = sys::vdso_uptime_ms();
        let pid = spawn_child(&[b"storm-spin"]);
        if pid > 0 {
            let (got, st) = reap_by_tid(pid);
            if got == pid && st == 7 { code_ok += 1; }
            seen[0] = [pid, got, st as isize, 0];
        }
        let t1 = sys::vdso_uptime_ms();
        seen[0][3] = (t1 - t0) as isize;
        T_CTID[2].store(u32::MAX, AO::Release);
        let t = t_start(t_exit_now, 2, 0);
        let j = t > 0 && t_join(2);
        if j { joined += 1; }
        let t2 = sys::vdso_uptime_ms();
        seen[1] = [t, j as isize, T_CTID[2].load(AO::Acquire) as isize, (t2 - t1) as isize];
        let pid = spawn_child(&[b"storm-fault"]);
        if pid > 0 {
            let (got, st) = reap_by_tid(pid);
            if got == pid { faulted_reaped += 1; }
            seen[2] = [pid, got, st as isize, 0];
        }
        seen[2][3] = (sys::vdso_uptime_ms() - t2) as isize;
        // One failed round answers each check: stop, so a canary that
        // breaks the join (`threads-no-cleartid-canary`) does not wait out
        // every round's deadline.
        if code_ok + joined + faulted_reaped != 3 * (round + 1) {
            out(b"[ABITEST] thread storm: round ");
            print_i(round as isize);
            let names: [&[u8]; 3] = [b" stopped. spin pid=", b" | join tid=", b" | fault pid="];
            let mid: [&[u8]; 3] = [b" got=", b" ok=", b" got="];
            let third: [&[u8]; 3] = [b" st=", b" ctid=", b" st="];
            for k in 0..3 {
                out(names[k]); print_i(seen[k][0]);
                out(mid[k]); print_i(seen[k][1]);
                out(third[k]); print_i(seen[k][2]);
                out(b" ms="); print_i(seen[k][3]);
            }
            out(b"\n");
            break;
        }
    }
    expect_eq(b"thread storm: every spinning child exits with its own code", code_ok as isize,
              STORM_ROUNDS as isize);
    expect_eq(b"thread storm: every thread that exits at once is joined", joined as isize,
              STORM_ROUNDS as isize);
    expect_eq(b"thread storm: every child whose thread faulted is reaped", faulted_reaped as isize,
              STORM_ROUNDS as isize);
}

/// Join: wait until the thread's exit cleared its word, within 5 s.
pub(crate) fn t_join(i: usize) -> bool {
    let mut deadline = Deadline::in_ms(5_000);
    while !deadline.expired() {
        let v = T_CTID[i].load(AO::Acquire);
        if v == 0 {
            return true;
        }
        let _ = sys::futex_wait(&T_CTID[i], v, 100_000_000);
    }
    false
}

/// Native threads: two threads and the main thread contend on a
/// futex lock over shared memory; a thread uses the creator's file handle
/// and opens one the creator then uses (one capability table, one
/// descriptor table); the task list shows the thread; `exit` from any thread
/// ends the whole process.
///
/// Canaries (gate rows): `threads-private-table-canary` gives a thread its
/// own table, so the handle checks fail; `futex-wake-noop-canary` makes a
/// wake wake nobody, so the joins time out.
pub(crate) fn check_threads() {
    // 1. Contention and join.
    T_COUNT.store(0, AO::Relaxed);
    unsafe { T_PLAIN = 0 };
    let mut tids = [0isize; 2];
    for i in 0..2 {
        T_CTID[i].store(u32::MAX, AO::Release);
        tids[i] = t_start(t_contend, i, 0);
    }
    expect_true(b"threads: create two threads", tids[0] > 0 && tids[1] > 0);
    for _ in 0..T_ITERS {
        t_lock();
        unsafe { T_PLAIN = core::ptr::read_volatile(core::ptr::addr_of!(T_PLAIN)) + 1 };
        t_unlock();
    }
    let joined = t_join(0) && t_join(1);
    expect_true(b"threads: both joined through their cleared word", joined);
    expect_eq(b"threads: the atomic count is every thread's", T_COUNT.load(AO::Relaxed) as isize,
              (2 * T_ITERS) as isize);
    expect_eq(b"threads: the futex lock kept the plain count exact",
              unsafe { core::ptr::read_volatile(core::ptr::addr_of!(T_PLAIN)) } as isize, (3 * T_ITERS) as isize);
    // 2. The futex answers.
    let w = AtomicU32::new(5);
    expect_eq(b"threads: futex_wait on a word that differs -> EAGAIN", sys::futex_wait(&w, 6, 0), -(sys::Status::Again as isize));
    expect_eq(b"threads: futex_wait times out -> ETIMEDOUT", sys::futex_wait(&w, 5, 2_000_000), -(sys::Status::TimedOut as isize));
    expect_eq(b"threads: futex_wake with no waiter wakes 0", sys::futex_wake(&w, 1), 0);
    // A wake reaches a waiting thread: it returns 0, not its timeout.
    T_WAKE_WORD.store(0, AO::Release);
    T_WAKE_RC.store(u64::MAX, AO::Release);
    T_CTID[0].store(u32::MAX, AO::Release);
    let t = t_start(t_waiter, 0, 0);
    // No sleep stands in for "the waiter is parked". It used to be
    // `sleep(50)`, then a store of 1 and one wake: a waiter that first ran
    // after that read 1, answered Again, and the wake found nobody (4 boots
    // in 30 of the `vdso-write-window` row under gate load; a new thread
    // first ran 65-84 ms after its creation there). The word now never
    // changes, so a late waiter still parks, and the wake is retried until
    // it finds the waiter queued (it returns 1): the only proof of "parked"
    // ring 3 has.
    let mut woke = 0isize;
    let mut deadline = Deadline::in_ms(5_000);
    while t > 0 && !deadline.expired() {
        woke = sys::futex_wake(&T_WAKE_WORD, 1);
        if woke != 0 {
            break;
        }
        sys::sleep(1);
    }
    let joined = t > 0 && t_join(0);
    let rc = T_WAKE_RC.load(AO::Acquire) as i64 as isize;
    let ok = joined && woke == 1 && rc == 0;
    expect_true(b"threads: futex_wake wakes the waiting thread (it returns 0)", ok);
    if !ok {
        // Which half failed. Not a check: the threads row counts seventeen.
        out(b"[ABITEST]        wake woke=");
        print_i(woke);
        out(b" waiter rc=");
        print_i(rc);
        out(b" joined=");
        print_i(joined as isize);
        out(b"\n");
    }
    // 3. One capability table, one descriptor table.
    let h = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    expect_true(b"threads: open a file for the thread", h >= 0);
    T_HANDLE.store(if h >= 0 { h as u32 } else { 0 }, AO::Release);
    T_READ_OK.store(0, AO::Relaxed);
    T_OPENED.store(u32::MAX, AO::Relaxed);
    T_GATE.store(0, AO::Relaxed);
    T_TID.store(0, AO::Relaxed);
    T_CTID[2].store(u32::MAX, AO::Release);
    let mut before = [(0u32, 0u32, 0u8); 64];
    let nb = task_rows(&mut before).unwrap_or(0).min(before.len());
    let t = t_start(t_tables, 2, 0);
    expect_true(b"threads: create a thread that uses the tables", t > 0);
    let mut deadline = Deadline::in_ms(20_000);
    while T_TID.load(AO::Acquire) == 0 && !deadline.expired() {
        let _ = sys::futex_wait(&T_TID, 0, 100_000_000);
    }
    expect_eq(b"threads: getpid in a thread is its process's", T_TID.load(AO::Acquire) as isize, self_tid());
    expect_true(b"threads: the thread read through the creator's handle", T_READ_OK.load(AO::Acquire) == 1);
    let opened = T_OPENED.load(AO::Acquire);
    let mut b = [0u8; 1];
    expect_true(b"threads: the creator reads through the thread's handle",
                opened != 0 && opened != u32::MAX && sys::posix::file_read_typed(opened as u32, &mut b) == 1);
    // 4. The task list shows the thread: a task nobody is the parent of
    // (a thread is nobody's child) that was not there before it was made.
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
    let new_thread = |r: &(u32, u32, u8)| r.1 == 0 && !before[..nb].iter().any(|b| b.0 == r.0);
    expect_true(b"threads: the task list shows the thread", t > 0 && rows[..n].iter().any(new_thread));
    T_GATE.store(1, AO::Release);
    let _ = sys::futex_wake(&T_GATE, 1);
    expect_true(b"threads: the table thread joined", t_join(2));
    if opened != 0 && opened != u32::MAX { sys::close_typed(opened as u32); }
    if h >= 0 { sys::close_typed(h as u32); }
    // 5. `exit` from any thread ends the process: a child whose spinning
    // thread would otherwise run forever reports its code.
    let pid = spawn_child(&[b"threads-exit"]);
    if pid > 0 {
        let (got, st) = reap_by_tid(pid);
        expect_true(b"threads: exit ends every thread of the process", got == pid && st == 7);
    }
}

/// The port handle a thread created for [`check_thread_objects`]
/// (`u32::MAX` until it made one).
static X_PORT: AtomicU32 = AtomicU32::new(u32::MAX);

/// The argument [`x_arg`] received.
static X_ARG: AtomicU64 = AtomicU64::new(0);

/// A thread that records its argument and exits.
extern "C" fn x_arg(_z: u64, _stack: u64, arg: u64) -> ! {
    X_ARG.store(arg, AO::Release);
    sys::thread_exit(0)
}

/// A thread creates a port and exits at once.
extern "C" fn x_make_port(_z: u64, _stack: u64, _arg: u64) -> ! {
    let p = sys::port::create();
    X_PORT.store(p.map_or(u32::MAX - 1, sys::Cap::into_raw), AO::Release);
    sys::thread_exit(0)
}

/// What a thread creates belongs to its process (plan 4a): a port a
/// thread made, and then exited, is still the process's. Before, the thread's
/// exit freed it (`port_release_all` of the thread's TID) and the handle in
/// the shared table answered `CapStale`.
///
/// Canary `thread-objects-canary` (gate row): the port is booked to the
/// thread again, and this check fails.
pub(crate) fn check_thread_objects() {
    const E_EAGAIN: isize = -(sys::Status::Again as isize);
    X_PORT.store(u32::MAX, AO::Release);
    T_CTID[0].store(u32::MAX, AO::Release);
    let t = t_start(x_make_port, 0, 0);
    let joined = t > 0 && t_join(0);
    let port = X_PORT.load(AO::Acquire);
    let made = joined && port < u32::MAX - 1;
    let held = if made { sys::Cap::<sys::targets::Port>::from_raw(port) } else { None };
    let rc = match &held {
        Some(p) => match sys::port::poll(p.as_ref()) {
            Ok(None) => E_EAGAIN,
            Ok(Some(_)) => 16,
            Err(e) => -(e.code() as isize),
        },
        None => -1,
    };
    report(b"proc objects: a port a thread made outlives the thread (poll -> EAGAIN)",
           made && rc == E_EAGAIN, rc);
    drop(held);
    check_thread_handles();
    check_pi_names();
    check_thread_pointer();
    // A new thread receives the argument `thread::create` was given (aarch64
    // used to start every thread with its registers zeroed, so it read 0;
    // canary `thread-regs-canary`).
    X_ARG.store(0, AO::Release);
    T_CTID[0].store(u32::MAX, AO::Release);
    let t = t_start(x_arg, 0, 0x77);
    let joined = t > 0 && t_join(0);
    let got = X_ARG.load(AO::Acquire) as i64 as isize;
    report(b"args: a new thread receives its argument (0x77)", joined && got == 0x77, got);
}

/// What [`x_park`] waits on before it exits.
static X_GATE: AtomicU32 = AtomicU32::new(0);

/// A thread that waits until [`X_GATE`] is set, then exits.
extern "C" fn x_park(_z: u64, _stack: u64, _arg: u64) -> ! {
    while X_GATE.load(AO::Acquire) == 0 {
        let _ = sys::futex_wait(&X_GATE, 0, 0);
    }
    sys::thread_exit(0)
}

/// A thread is named by the handle its create gave and by nothing else.
/// `SYS_IPC_REPLY_DELEGATE` takes the handle: with a call handle that names
/// no call it answers the call's own refusal (`NotOwner`), past the handle.
/// The process id (`getpid`, the native `self_id`) is `CapStale` there, and
/// so is the handle once closed, while the thread still runs.
///
/// Canaries (gate rows): `delegate-by-tid-canary` takes a word naming a
/// thread of the process by its task id, so the process id line fails;
/// `thread-cap-close-keeps-canary` leaves the closed slot, so the last fails.
fn check_thread_handles() {
    const NO_CALL: u64 = 1 << 63;
    let rc = |r: Result<(), sys::call_error::IpcError>| r.map_or_else(|e| -(e.code() as isize), |()| 0);
    X_GATE.store(0, AO::Release);
    T_CTID[0].store(u32::MAX, AO::Release);
    let t = sys::thread::create(x_park, t_stack_top(0), 0, T_CTID[0].as_ptr());
    let ty = t.as_ref().map_or(0, |h| sys::cap_info(h.raw()).map_or(0, |i| i.ty));
    report(b"thread handle: a create gives a Thread handle", ty == sys::ty::THREAD.raw(), ty as isize);
    let held = t.as_ref().map_or(-1, |h| rc(sys::ipc::reply_delegate(NO_CALL, h.as_ref())));
    report(b"thread handle: the delegate takes it", held == -(sys::Status::NotOwner as isize), held);
    // The process id `check_threads` saw a thread read (its `getpid`).
    let by_pid = match T_TID.load(AO::Acquire) {
        0 => -1,
        // SAFETY: not zero: a word no `Cap` holds, checked by the kernel like any other.
        p => rc(sys::ipc::reply_delegate(NO_CALL, unsafe { sys::CapRef::<sys::targets::Thread>::from_raw_unchecked(p) })),
    };
    report(b"thread handle: the process id is no thread handle", by_pid == -(sys::Status::CapStale as isize), by_pid);
    let word = t.as_ref().map_or(0, |h| h.raw());
    drop(t);
    let after = match word {
        0 => -1,
        // SAFETY: not zero: the word of the handle just closed.
        w => rc(sys::ipc::reply_delegate(NO_CALL, unsafe { sys::CapRef::<sys::targets::Thread>::from_raw_unchecked(w) })),
    };
    report(b"thread handle: a closed handle is refused", after == -(sys::Status::CapStale as isize), after);
    X_GATE.store(1, AO::Release);
    let _ = sys::futex_wake(&X_GATE, 1);
    let _ = t_join(0);
}

/// What [`x_pi`] learned and saw: its PI name, then the answer of its trylock
/// of [`PI_HELD`] while the main thread holds it.
static PI_NAME: AtomicU32 = AtomicU32::new(0);

static PI_SEEN: AtomicU64 = AtomicU64::new(0);

static PI_HELD: sys::pi::PiLock = sys::pi::PiLock::new();

/// A thread learns its PI name; with `arg` 1 it tries [`PI_HELD`], which the
/// main thread holds, and tries to let it go.
extern "C" fn x_pi(_z: u64, _stack: u64, arg: u64) -> ! {
    let code = |r: Result<(), sys::Status>| r.map_or_else(|e| e as u64, |()| 0);
    match sys::pi::PiSelf::learn() {
        Ok(me) => {
            PI_NAME.store(me.name(), AO::Release);
            if arg == 1 {
                let tried = code(PI_HELD.try_lock(me));
                let freed = code(PI_HELD.unlock(me));
                PI_SEEN.store(tried << 32 | freed, AO::Release);
            }
        }
        Err(e) => PI_NAME.store(u32::MAX - e as u32, AO::Release),
    }
    sys::thread_exit(0)
}

/// A PI word names its owner by a name only the kernel makes, looked up in
/// this process only. Two threads learn two names; an uncontended lock writes
/// the owner's and makes no call; another thread's trylock of a held word is
/// `Again` and its unlock `NotOwner`; a name of a thread that ended, after its
/// slot was taken again, and a forged one, boost nobody (`CapStale`); a
/// foreign name is the caller's own.
///
/// Canary (gate row): `pi-name-no-generation-canary` takes the stale name as
/// the slot's new thread, so the stale line fails.
fn check_pi_names() {
    use sys::pi::{PiLock, PiSelf};
    let rc = |r: Result<(), sys::Status>| r.map_or_else(|e| -(e as isize), |()| 0);
    let Ok(me) = PiSelf::learn() else {
        report(b"pi lock: a thread learns its own name", false, -1);
        return;
    };
    report(b"pi lock: a thread learns its own name", me.name() != 0, me.name() as isize);
    let l = PiLock::new();
    let took = rc(l.lock(me));
    let word = l.word();
    let freed = rc(l.unlock(me));
    report(b"pi lock: an uncontended lock writes the owner's name", took == 0 && word == me.name() && freed == 0 && l.word() == 0, word as isize);

    PI_NAME.store(0, AO::Release);
    PI_SEEN.store(u64::MAX, AO::Release);
    let held = rc(PI_HELD.lock(me));
    T_CTID[1].store(u32::MAX, AO::Release);
    let started = t_start(x_pi, 1, 1) > 0;
    let joined = started && t_join(1);
    let other = PI_NAME.load(AO::Acquire);
    let seen = PI_SEEN.load(AO::Acquire);
    let _ = PI_HELD.unlock(me);
    report(b"pi lock: two threads have two names", joined && held == 0 && other != 0 && other != me.name(), other as isize);
    let again = sys::Status::Again as u64;
    let not_owner = sys::Status::NotOwner as u64;
    report(b"pi lock: a held word is Again to another thread, its unlock NotOwner", seen == again << 32 | not_owner, seen as isize);

    // The ended thread's slot is taken again (by a thread that parks until
    // the gate opens); its name gives nobody now.
    X_GATE.store(0, AO::Release);
    T_CTID[1].store(u32::MAX, AO::Release);
    let again_started = t_start(x_park, 1, 0) > 0;
    let stale_rc = pi_trylock_word(other);
    X_GATE.store(1, AO::Release);
    let _ = sys::futex_wake(&X_GATE, 1);
    let _ = t_join(1);
    X_GATE.store(0, AO::Release);
    let stale_ok = stale_rc == -(sys::Status::CapStale as isize);
    report(b"pi lock: a stale name boosts nobody (CapStale)", again_started && stale_ok, stale_rc);
    let forged = pi_trylock_word(0x3FFF_FFE1);
    report(b"pi lock: a forged name boosts nobody (CapStale)", forged == -(sys::Status::CapStale as isize), forged);

    let named = rc(sys::futex_pi_name(77));
    let fw = AtomicU32::new(0);
    let took = rc(sys::futex_lock_pi_foreign_addr(fw.as_ptr() as usize, 0, true));
    let seen = fw.load(AO::Acquire);
    let freed = rc(sys::futex_unlock_pi_foreign_addr(fw.as_ptr() as usize));
    let _ = sys::futex_pi_name(0);
    report(b"pi lock: a foreign name is the caller's own", named == 0 && took == 0 && seen == 77 && freed == 0, seen as isize);
}

/// `FUTEX_OP_PI_TRYLOCK` on a word that holds `name`.
fn pi_trylock_word(name: u32) -> isize {
    let w = AtomicU32::new(name);
    sys::futex_trylock_pi_addr(w.as_ptr() as usize)
}

/// The thread pointer [`check_thread_pointer`]'s first thread is given: 8 is
/// a user address on every ISA, and x86_64 tells it from 0 by [`TP_WORDS`].
const TP_A: u64 = 8;

/// x86_64 has no ring-3 read of the FS base (CR4.FSGSBASE is off): an
/// FS-relative load of `TP_WORDS[0]`'s address reads `TP_WORDS[0]` with
/// base 0 and `TP_WORDS[1]` with base [`TP_A`].
// arch-only: the other ISAs read their thread pointer register directly.
#[cfg(target_arch = "x86_64")]
static TP_WORDS: [u64; 2] = [0x7470_7a65_726f_0000, 0x7470_7a65_726f_0008];

/// What [`thread_pointer`] answered in the first thread (given [`TP_A`]) and
/// in the thread it made with 0.
static TP_SEEN: [AtomicU64; 2] = [const { AtomicU64::new(u64::MAX) }; 2];

/// The calling thread's thread pointer (x86_64: 0 or [`TP_A`], else
/// `u64::MAX - 1`).
fn thread_pointer() -> u64 {
    let tp: u64;
    #[cfg(target_arch = "riscv64")]
    // SAFETY: a register read.
    unsafe { core::arch::asm!("mv {0}, tp", out(reg) tp, options(nomem, nostack, preserves_flags)) };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a register EL0 reads.
    unsafe { core::arch::asm!("mrs {0}, TPIDR_EL0", out(reg) tp, options(nomem, nostack, preserves_flags)) };
    #[cfg(target_arch = "x86_64")]
    {
        let w: u64;
        // SAFETY: with base 0 or TP_A the load reads one of the two words.
        unsafe {
            core::arch::asm!("mov {0}, qword ptr fs:[{1}]", out(reg) w, in(reg) TP_WORDS.as_ptr(),
                options(readonly, nostack, preserves_flags))
        };
        tp = if w == TP_WORDS[0] { 0 } else if w == TP_WORDS[1] { TP_A } else { u64::MAX - 1 };
    }
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
    compile_error!("abitest: no thread-pointer read for this ISA");
    tp
}

/// Given [`TP_A`]: records its own pointer, makes a thread with 0 and joins it.
extern "C" fn x_tp_given(_z: u64, _stack: u64, _arg: u64) -> ! {
    TP_SEEN[0].store(thread_pointer(), AO::Release);
    T_CTID[2].store(u32::MAX, AO::Release);
    if t_start(x_tp_zero, 2, 0) > 0 {
        let _ = t_join(2);
    }
    sys::thread_exit(0)
}

/// Made with 0: records its own pointer.
extern "C" fn x_tp_zero(_z: u64, _stack: u64, _arg: u64) -> ! {
    TP_SEEN[1].store(thread_pointer(), AO::Release);
    sys::thread_exit(0)
}

/// tls-hygiene: `SYS_THREAD_CREATE`'s thread pointer is exactly the one it
/// was given, on every ISA: a thread made with [`TP_A`] reads [`TP_A`], and
/// the thread IT makes with 0 reads 0, not its creator's [`TP_A`] (riscv64
/// used to copy the creator's `tp`; aarch64 and x86_64 gave 0). Canary
/// `thread-tls-zero-canary` (the old rule): the second line fails on riscv64.
fn check_thread_pointer() {
    T_CTID[1].store(u32::MAX, AO::Release);
    let t = sys::thread::create_with_tls(x_tp_given, t_stack_top(1), 0, T_CTID[1].as_ptr(), TP_A);
    let joined = t.is_ok() && t_join(1);
    let (a, b) = (TP_SEEN[0].load(AO::Acquire), TP_SEEN[1].load(AO::Acquire));
    report(b"tls: a thread made with tls = 8 starts with 8", joined && a == TP_A, a as i64 as isize);
    report(b"tls: a thread made with tls = 0 starts with 0, not its creator's", joined && b == 0, b as i64 as isize);
}
