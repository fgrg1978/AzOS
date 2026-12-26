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

/// Start `entry` on stack `i`, which no running thread uses, with `arg`, the clear word `T_CTID[i]` and the thread pointer `tls`.
fn t_create(entry: sys::ThreadEntry, i: usize, arg: u64, tls: u64) -> Result<sys::Cap<sys::targets::Thread>, sys::call_error::ThreadError> {
    // SAFETY: the stack is mapped and free, the word is a static, and no entry of this file reads thread-local storage.
    unsafe { sys::thread::create_with_tls(entry, t_stack_top(i), arg, T_CTID[i].as_ptr(), tls) }
}

/// Start `entry` on stack `i` with `arg` and the clear word `T_CTID[i]`. Its
/// handle is closed at once (the thread runs on): the handle's word, or the
/// failure's status as a negative word.
pub(crate) fn t_start(entry: sys::ThreadEntry, i: usize, arg: u64) -> isize {
    match t_create(entry, i, arg, 0) {
        Ok(t) => t.raw() as isize,
        Err(e) => -(e.code() as isize),
    }
}

/// Clear-tid words (a join waits for 0) and the shared state the checks read.
pub(crate) static T_CTID: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

static T_COUNT: AtomicU64 = AtomicU64::new(0);

static T_LOCK: AtomicU32 = AtomicU32::new(0);

/// Counted by a load and a store, so two threads that count at once lose one.
static T_PLAIN: AtomicU64 = AtomicU64::new(0);

static T_HANDLE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

static T_READ_OK: AtomicU32 = AtomicU32::new(0);

static T_OPENED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

static T_GATE: AtomicU32 = AtomicU32::new(0);

static T_LABEL: AtomicU32 = AtomicU32::new(0);

/// A futex lock: 0 free, 1 held, 2 held with waiters.
fn t_lock() {
    if T_LOCK.compare_exchange(0, 1, AO::Acquire, AO::Relaxed).is_ok() {
        return;
    }
    // Timed: the lock stays correct if a wake goes missing (the
    // `futex-wake-noop-canary` build), so that canary fails only the wake
    // check below instead of hanging the whole run.
    while T_LOCK.swap(2, AO::Acquire) != 0 {
        let _ = sys::futex::wait(&T_LOCK, 2, 50_000_000);
    }
}

fn t_unlock() {
    if T_LOCK.swap(0, AO::Release) == 2 {
        let _ = sys::futex::wake(&T_LOCK, 1);
    }
}

const T_ITERS: u64 = 2000;

/// Contend on the lock with a plain (load, then store) increment under it, and
/// bump the atomic counter once per iteration.
extern "C" fn t_contend(_z: u64, _stack: u64, _arg: u64) -> ! {
    for _ in 0..T_ITERS {
        t_lock();
        T_PLAIN.store(T_PLAIN.load(AO::Relaxed) + 1, AO::Relaxed);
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
    if read_at_word(h as azos_abi::cap::HandleWord, 0, &mut b) == 1 {
        T_READ_OK.store(1, AO::Release);
    }
    let f = open_root(sys::cstr!(b"/fat/CONFIG.INI"), sys::OpenFlags::READ);
    T_OPENED.store(if f >= 0 { f as usize } else { 0 }, AO::Release);
    T_LABEL.store(sys::domain::self_label().unwrap_or(0) as u32, AO::Release);
    let _ = sys::futex::wake(&T_LABEL, 1);
    while T_GATE.load(AO::Acquire) == 0 {
        let _ = sys::futex::wait(&T_GATE, 0, sys::WAIT_FOREVER);
    }
    sys::thread_exit(0)
}

static T_WAKE_WORD: AtomicU32 = AtomicU32::new(0);

static T_WAKE_RC: AtomicU64 = AtomicU64::new(0);

/// Wait on `T_WAKE_WORD` for up to 2 s and record how the wait ended.
extern "C" fn t_waiter(_z: u64, _stack: u64, _arg: u64) -> ! {
    let rc = sys::call_error::word_of(sys::futex::wait(&T_WAKE_WORD, 0, 2_000_000_000));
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
        let _ = sys::futex::wait(&T_CTID[i], v, 100_000_000);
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
// covers: SYS_THREAD_CREATE good
// covers: SYS_THREAD_EXIT good
pub(crate) fn check_threads() {
    // 1. Contention and join.
    T_COUNT.store(0, AO::Relaxed);
    T_PLAIN.store(0, AO::Relaxed);
    let mut tids = [0isize; 2];
    for i in 0..2 {
        T_CTID[i].store(u32::MAX, AO::Release);
        tids[i] = t_start(t_contend, i, 0);
    }
    expect_true(b"threads: create two threads", tids[0] > 0 && tids[1] > 0);
    for _ in 0..T_ITERS {
        t_lock();
        T_PLAIN.store(T_PLAIN.load(AO::Relaxed) + 1, AO::Relaxed);
        t_unlock();
    }
    let joined = t_join(0) && t_join(1);
    expect_true(b"threads: both joined through their cleared word", joined);
    expect_eq(b"threads: the atomic count is every thread's", T_COUNT.load(AO::Relaxed) as isize,
              (2 * T_ITERS) as isize);
    expect_eq(b"threads: the futex lock kept the plain count exact",
              T_PLAIN.load(AO::Relaxed) as isize, (3 * T_ITERS) as isize);
    // 2. The futex answers.
    let w = AtomicU32::new(5);
    expect_eq(b"threads: futex_wait on a word that differs -> Again", sys::call_error::word_of(sys::futex::wait(&w, 6, 0)), -(sys::Status::Again as isize));
    expect_eq(b"threads: futex_wait times out -> TimedOut", sys::call_error::word_of(sys::futex::wait(&w, 5, 2_000_000)), -(sys::Status::TimedOut as isize));
    expect_eq(b"threads: futex_wake with no waiter wakes 0", sys::call_error::word_of(sys::futex::wake(&w, 1)), 0);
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
        woke = sys::call_error::word_of(sys::futex::wake(&T_WAKE_WORD, 1));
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
        // Which half failed. Not a check: the threads row counts them.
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
    T_HANDLE.store(if h >= 0 { h as usize } else { 0 }, AO::Release);
    T_READ_OK.store(0, AO::Relaxed);
    T_OPENED.store(usize::MAX, AO::Relaxed);
    T_GATE.store(0, AO::Relaxed);
    T_LABEL.store(0, AO::Relaxed);
    T_CTID[2].store(u32::MAX, AO::Release);
    let mut before = [(0u32, 0u32, 0u8); 64];
    let nb = task_rows(&mut before).unwrap_or(0).min(before.len());
    let t = t_start(t_tables, 2, 0);
    expect_true(b"threads: create a thread that uses the tables", t > 0);
    let mut deadline = Deadline::in_ms(20_000);
    while T_LABEL.load(AO::Acquire) == 0 && !deadline.expired() {
        let _ = sys::futex::wait(&T_LABEL, 0, 100_000_000);
    }
    expect_eq(b"threads: the label in a thread is its process's", T_LABEL.load(AO::Acquire) as isize, sys::domain::self_label().unwrap_or(0) as u32 as isize);
    expect_true(b"threads: the thread read through the creator's handle", T_READ_OK.load(AO::Acquire) == 1);
    let opened = T_OPENED.load(AO::Acquire);
    let mut b = [0u8; 1];
    expect_true(b"threads: the creator reads through the thread's handle",
                opened != 0 && opened != usize::MAX && read_at_word(opened as azos_abi::cap::HandleWord, 0, &mut b) == 1);
    // 4. The task list shows the thread: a task nobody is the parent of
    // (a thread is nobody's child) that was not there before it was made.
    let mut rows = [(0u32, 0u32, 0u8); 64];
    let n = task_rows(&mut rows).unwrap_or(0).min(rows.len());
    let new_thread = |r: &(u32, u32, u8)| r.1 == 0 && !before[..nb].iter().any(|b| b.0 == r.0);
    expect_true(b"threads: the task list shows the thread", t > 0 && rows[..n].iter().any(new_thread));
    T_GATE.store(1, AO::Release);
    let _ = sys::futex::wake(&T_GATE, 1);
    expect_true(b"threads: the table thread joined", t_join(2));
    if opened != 0 && opened != usize::MAX { let _ = sys::caps::close(opened as azos_abi::cap::HandleWord); }
    if h >= 0 { let _ = sys::caps::close(h as azos_abi::cap::HandleWord); }
    // 5. A thread refused for want of a slot for its handle ends alone: its process goes on. Before, its exit ended the process.
    let pid = spawn_child(&[b"thread-refused"]);
    // The child joins one thread per handle. The late-start canary adds 100 ms to each.
    // No build has more (Kconfig MAX_CAPS_PER_TASK).
    let slots = 1024u64;
    let st = if pid > 0 {
        let (got, st) = shared::reap_within(pid, 20_000 + (slots + 2) * 100);
        if got == pid { st as isize } else { -1 }
    } else { -2 };
    expect_eq(b"threads: a refused thread ends alone", st, 7);
    // 6. `exit` from any thread ends the process: a child whose spinning
    // thread would otherwise run forever reports its code.
    let pid = spawn_child(&[b"threads-exit"]);
    if pid > 0 {
        let (got, st) = reap_by_tid(pid);
        expect_true(b"threads: exit ends every thread of the process", got == pid && st == 7);
    }
}

/// The port handle a thread created for [`check_thread_objects`]
/// (`u32::MAX` until it made one).
static X_PORT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);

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
    X_PORT.store(p.map_or(usize::MAX - 1, sys::Cap::into_raw), AO::Release);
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
    X_PORT.store(usize::MAX, AO::Release);
    T_CTID[0].store(u32::MAX, AO::Release);
    let t = t_start(x_make_port, 0, 0);
    let joined = t > 0 && t_join(0);
    let port = X_PORT.load(AO::Acquire);
    let made = joined && port < usize::MAX - 1;
    let held = if made { sys::Cap::<sys::targets::Port>::from_raw(port) } else { None };
    let rc = match &held {
        Some(p) => match sys::port::poll(p.as_ref()) {
            Ok(None) => E_EAGAIN,
            Ok(Some(_)) => 16,
            Err(e) => -(e.code() as isize),
        },
        None => -1,
    };
    report(b"proc objects: a port a thread made outlives the thread (poll -> Again)",
           made && rc == E_EAGAIN, rc);
    drop(held);
    check_thread_handles();
    check_pi_names();
    check_pi_condvar();
    check_thread_pointer();
    check_set_thread_pointer();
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
        let _ = sys::futex::wait(&X_GATE, 0, sys::WAIT_FOREVER);
    }
    sys::thread_exit(0)
}

/// A thread is named by the handle its create gave and by nothing else.
/// `SYS_IPC_REPLY_DELEGATE` takes the handle: with a call handle that names
/// no call it answers the call's own refusal (`NotOwner`), past the handle.
/// The process id (its leader's task id) is `CapStale` there, and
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
    let t = t_create(x_park, 0, 0, 0);
    let ty = t.as_ref().map_or(0, |h| sys::caps::describe(h.raw()).map_or(0, |i| i.ty));
    report(b"thread handle: a create gives a Thread handle", ty == sys::ty::THREAD.raw(), ty as isize);
    let held = t.as_ref().map_or(-1, |h| rc(sys::ipc::reply_delegate(NO_CALL, h.as_ref())));
    report(b"thread handle: the delegate takes it", held == -(sys::Status::NotOwner as isize), held);
    // This thread's task id, which is also its process's.
    let by_pid = match self_tid().max(0) {
        0 => -1,
        // SAFETY: not zero: a word no `Cap` holds, checked by the kernel like any other.
        p => rc(sys::ipc::reply_delegate(NO_CALL, unsafe { sys::CapRef::<sys::targets::Thread>::from_raw_unchecked(p as azos_abi::cap::HandleWord) })),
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
    let _ = sys::futex::wake(&X_GATE, 1);
    let _ = t_join(0);
}

/// What [`x_pi`] learned and saw: its PI name, then the answer of its trylock
/// of [`PI_HELD`] while the main thread holds it.
static PI_NAME: AtomicU32 = AtomicU32::new(0);

static PI_SEEN: AtomicU64 = AtomicU64::new(0);

static PI_HELD: sys::pi::PiLock = sys::pi::PiLock::new();

/// Taken by a thread that ends without letting it go.
static PI_LEFT: sys::pi::PiLock = sys::pi::PiLock::new();

/// A thread learns its PI name; with `arg` 2 it ends holding [`PI_LEFT`]; with `arg` 1 it tries [`PI_HELD`], which the
/// main thread holds, and tries to let it go.
extern "C" fn x_pi(_z: u64, _stack: u64, arg: u64) -> ! {
    let code = |r: Result<(), sys::Status>| r.map_or_else(|e| e as u64, |()| 0);
    match sys::pi::PiSelf::learn() {
        Ok(me) => {
            PI_NAME.store(me.name(), AO::Release);
            if arg == 2 {
                let _ = PI_LEFT.lock(me);
            }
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
/// slot was taken again, boosts nobody and its word is taken over with
/// `OWNER_DIED`; a forged one boosts nobody (`CapStale`); a dead owner's lock is a lock again
/// only once repaired; a foreign name is the caller's own.
///
/// Canary (gate row): `pi-name-no-generation-canary` takes the stale name as
/// the slot's new thread, which the trylock finds held (`Again`), so the stale
/// line fails.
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
    let (stale_rc, stale_word) = pi_trylock_word(other);
    X_GATE.store(1, AO::Release);
    let _ = sys::futex::wake(&X_GATE, 1);
    let _ = t_join(1);
    X_GATE.store(0, AO::Release);
    let stale_ok = stale_rc == 0 && stale_word == me.name() | sys::pi::OWNER_DIED;
    report(b"pi lock: a stale name boosts nobody (the ended owner's word is taken over, OWNER_DIED)", again_started && stale_ok, stale_rc);
    let (forged, _) = pi_trylock_word(0x3FFF_FFE1);
    report(b"pi lock: a forged name boosts nobody (CapStale)", forged == -(sys::Status::CapStale as isize), forged);

    let left_by_the_dead = || {
        T_CTID[1].store(u32::MAX, AO::Release);
        t_start(x_pi, 1, 2) > 0 && t_join(1) && PI_LEFT.lock(me).is_ok() && PI_LEFT.owner_died()
    };
    let repaired = left_by_the_dead() && PI_LEFT.mark_consistent(me).is_ok() && PI_LEFT.unlock(me).is_ok() && PI_LEFT.word() == 0;
    let closed = left_by_the_dead() && PI_LEFT.unlock(me).is_ok();
    let after = rc(PI_LEFT.lock(me));
    report(b"pi lock: a dead owner's lock opens again only when repaired (NotRecoverable)",
           repaired && closed && after == -(sys::Status::NotRecoverable as isize), after);

    let named = rc(azos_lx_sys::futex_pi_name(77));
    let fw = AtomicU32::new(0);
    // SAFETY: `fw` outlives the lock, which this thread takes and gives back here.
    let took = rc(unsafe { azos_lx_sys::futex_lock_pi_foreign_addr(fw.as_ptr() as usize, 0, true) });
    let seen = fw.load(AO::Acquire);
    // SAFETY: as above.
    let freed = rc(unsafe { azos_lx_sys::futex_unlock_pi_foreign_addr(fw.as_ptr() as usize) });
    let _ = azos_lx_sys::futex_pi_name(0);
    report(b"pi lock: a foreign name is the caller's own", named == 0 && took == 0 && seen == 77 && freed == 0, seen as isize);
}

/// `FUTEX_OP_PI_TRYLOCK` on a word that holds `name`: the answer and the word after.
fn pi_trylock_word(name: u32) -> (isize, u32) {
    let w = AtomicU32::new(name);
    let r = sys::call_error::word_of(sys::futex_trylock_pi(&w));
    (r, w.load(AO::Acquire))
}

/// The condition and PI words of the raw requeue, the plain requeue's two
/// words, and the threads' shared counts.
static CV_COND: AtomicU32 = AtomicU32::new(0);
static CV_PI: AtomicU32 = AtomicU32::new(0);
static RQ_A: AtomicU32 = AtomicU32::new(0);
static RQ_B: AtomicU32 = AtomicU32::new(0);
static CV_READY: AtomicU32 = AtomicU32::new(0);
static CV_DONE: AtomicU32 = AtomicU32::new(0);
static CV_FLAG: AtomicU32 = AtomicU32::new(0);

/// [`x_cv_raw`]'s answer and name: wait status << 32 | the PI word's owner as it returned.
static CV_SEEN: AtomicU64 = AtomicU64::new(0);
static CV_NAME: AtomicU32 = AtomicU32::new(0);

/// The first status a [`x_cv_waiter`] failed with, 0 for none.
static CV_ERR: AtomicU64 = AtomicU64::new(0);

/// What each [`x_rq`] thread's plain wait answered.
static RQ_RC: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

static CV_LOCK: sys::pi::PiLock = sys::pi::PiLock::new();
static CV: sys::pi::PiCondvar = sys::pi::PiCondvar::new();

const TWO_S: u64 = 2_000_000_000;

/// Poll `done` every millisecond for at most `ms`.
fn cv_until(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let mut deadline = Deadline::in_ms(ms);
    while !done() {
        if deadline.expired() {
            return false;
        }
        sys::sleep(1);
    }
    true
}

/// Waits on [`CV_COND`] to wake owning [`CV_PI`], then lets it go.
extern "C" fn x_cv_raw(_z: u64, _stack: u64, _arg: u64) -> ! {
    if let Ok(me) = sys::pi::PiSelf::learn() {
        CV_NAME.store(me.name(), AO::Release);
        CV_READY.store(1, AO::Release);
        let r = sys::futex_wait_requeue_pi(&CV_COND, 0, TWO_S, &CV_PI);
        let owner = CV_PI.load(AO::Acquire) & azos_abi::syscall_nr::FUTEX_PI_OWNER_MASK;
        let code = match r {
            Ok(true) => 0,
            Ok(false) => u64::from(u32::MAX),
            Err(e) => e as u64,
        };
        if r == Ok(true) {
            let _ = sys::futex_unlock_pi(&CV_PI);
        }
        CV_SEEN.store(code << 32 | u64::from(owner), AO::Release);
    }
    sys::thread_exit(0)
}

/// Waits on [`CV`] under [`CV_LOCK`] until [`CV_FLAG`] is set, then counts itself done.
extern "C" fn x_cv_waiter(_z: u64, _stack: u64, _arg: u64) -> ! {
    let r = sys::pi::PiSelf::learn().and_then(|me| {
        CV_LOCK.lock(me)?;
        CV_READY.fetch_add(1, AO::AcqRel);
        let mut r = Ok(());
        while r.is_ok() && CV_FLAG.load(AO::Acquire) == 0 {
            r = CV.wait(&CV_LOCK, me, TWO_S);
        }
        if r.is_ok() {
            CV_DONE.fetch_add(1, AO::AcqRel);
        }
        // A timed-out wait returns holding the lock, a refused one not.
        if CV_LOCK.word() & azos_abi::syscall_nr::FUTEX_PI_OWNER_MASK == me.name() {
            let _ = CV_LOCK.unlock(me);
        }
        r
    });
    if let Err(e) = r {
        CV_ERR.store(e as u64, AO::Release);
    }
    sys::thread_exit(0)
}

/// Plain wait on [`RQ_A`]; records its answer in `RQ_RC[arg]`.
extern "C" fn x_rq(_z: u64, _stack: u64, arg: u64) -> ! {
    CV_READY.fetch_add(1, AO::AcqRel);
    let rc = sys::call_error::word_of(sys::futex::wait(&RQ_A, 0, TWO_S));
    RQ_RC[arg as usize].store(rc as i64 as u64, AO::Release);
    sys::thread_exit(0)
}

/// The requeue calls from ring 3. A signal moves the waiter onto the PI word
/// the signaller holds, and its unlock hands the word over (`Ok(true)`, the
/// waiter named owner); PiCondvar's signal wakes one waiter and its broadcast
/// the other; `FUTEX_OP_REQUEUE` answers woken and moved, and `Again` on a
/// changed word. Canary row `native pi condvar: plain requeue canary` (runtime
/// canary `futex-requeue-pi-plain`) wakes the waiter plain: the first line fails.
fn check_pi_condvar() {
    use sys::pi::PiSelf;
    for w in [&CV_COND, &CV_PI, &RQ_A, &RQ_B, &CV_READY, &CV_DONE, &CV_FLAG] {
        w.store(0, AO::Release);
    }
    CV_SEEN.store(u64::MAX, AO::Release);
    CV_NAME.store(0, AO::Release);
    CV_ERR.store(0, AO::Release);

    let held = sys::call_error::word_of(sys::futex_trylock_pi(&CV_PI)) == 0;
    T_CTID[1].store(u32::MAX, AO::Release);
    let started = t_start(x_cv_raw, 1, 0) > 0;
    let ready = started && cv_until(2_000, || CV_READY.load(AO::Acquire) == 1);
    let mut moved = Ok(0);
    // `Ok(0)` until the waiter is queued; the word stays 0, so no wake is lost.
    let requeued = ready && cv_until(1_500, || {
        moved = sys::futex_cmp_requeue_pi(&CV_COND, 0, &CV_PI, 0);
        moved != Ok(0)
    });
    let freed = held && sys::call_error::word_of(sys::futex_unlock_pi(&CV_PI)) == 0;
    let joined = started && t_join(1);
    let seen = CV_SEEN.load(AO::Acquire);
    let name = CV_NAME.load(AO::Acquire);
    let handed = seen >> 32 == 0 && seen as u32 == name && name != 0 && CV_PI.load(AO::Acquire) == 0;
    report(b"pi condvar: a signal hands the lock to its waiter",
           requeued && matches!(moved, Ok(n) if n >= 1) && freed && joined && handed, (seen >> 32) as isize);

    CV_READY.store(0, AO::Release);
    let Ok(me) = PiSelf::learn() else {
        report(b"pi condvar: PiCondvar signal wakes one waiter and broadcast the rest", false, -1);
        return check_requeue();
    };
    let lock = || cv_until(2_000, || CV_LOCK.try_lock(me).is_ok());
    let under_lock = |f: &dyn Fn() -> bool| lock() && { let ok = f(); CV_LOCK.unlock(me).is_ok() && ok };
    T_CTID[1].store(u32::MAX, AO::Release);
    T_CTID[2].store(u32::MAX, AO::Release);
    let started = t_start(x_cv_waiter, 1, 0) > 0 && t_start(x_cv_waiter, 2, 0) > 0;
    let ready = started && cv_until(2_000, || under_lock(&|| CV_READY.load(AO::Acquire) == 2));
    // Both asleep in the kernel, so the signal is what wakes one.
    sys::sleep(100);
    let one = ready
        && under_lock(&|| { CV_FLAG.store(1, AO::Release); CV.signal(&CV_LOCK).is_ok() })
        && cv_until(1_000, || CV_DONE.load(AO::Acquire) >= 1)
        && { sys::sleep(50); CV_DONE.load(AO::Acquire) == 1 };
    let rest = one
        && under_lock(&|| CV.broadcast(&CV_LOCK).is_ok())
        && cv_until(1_000, || CV_DONE.load(AO::Acquire) == 2);
    let joined = t_join(1) & t_join(2);
    let err = CV_ERR.load(AO::Acquire);
    report(b"pi condvar: PiCondvar signal wakes one waiter and broadcast the rest",
           rest && joined && err == 0, if err != 0 { -(err as isize) } else { CV_DONE.load(AO::Acquire) as isize });
    check_requeue();
}

/// The `FUTEX_OP_REQUEUE` lines of [`check_pi_condvar`].
fn check_requeue() {
    CV_READY.store(0, AO::Release);
    for (i, rc) in RQ_RC.iter().enumerate() {
        rc.store(u64::MAX, AO::Release);
        T_CTID[i + 1].store(u32::MAX, AO::Release);
    }
    let started = t_start(x_rq, 1, 0) > 0 && t_start(x_rq, 2, 1) > 0;
    let ready = started && cv_until(2_000, || CV_READY.load(AO::Acquire) == 2);
    // Both asleep on A before the requeue counts them.
    sys::sleep(100);
    let r = sys::futex_requeue(&RQ_A, 1, &RQ_B, 1, 0);
    let on_b = sys::call_error::word_of(sys::futex::wake(&RQ_B, 2));
    let _ = sys::futex::wake(&RQ_A, 2);
    let joined = t_join(1) & t_join(2);
    let woke = RQ_RC.iter().all(|rc| rc.load(AO::Acquire) == 0);
    let rc = |r: Result<(u32, u32), sys::Status>| r.map_or_else(|e| -(e as isize), |(w, m)| w as isize | (m as isize) << 32);
    report(b"pi condvar: a requeue answers its woken and moved counts",
           ready && r == Ok((1, 1)) && on_b == 1 && joined && woke, rc(r));

    RQ_A.store(1, AO::Release);
    let r = sys::futex_requeue(&RQ_A, 1, &RQ_B, 1, 0);
    let kept = RQ_A.load(AO::Acquire) == 1;
    RQ_A.store(0, AO::Release);
    report(b"pi condvar: a requeue on a changed word is Again", r == Err(sys::Status::Again) && kept, rc(r));
}

/// The thread pointer [`check_thread_pointer`]'s first thread is given: 8 is
/// a user address on every ISA, and x86_64 tells it from 0 by [`TP_WORDS`].
const TP_A: u64 = 8;

/// x86_64 has no ring-3 read of the FS base (CR4.FSGSBASE is off): an
/// FS-relative load of `TP_WORDS[0]`'s address reads `TP_WORDS[0]` with
/// base 0 and `TP_WORDS[1]` with base [`TP_A`].
#[allow(dead_code, reason = "the other ISAs read their thread pointer register directly")]
static TP_WORDS: [u64; 2] = [0x7470_7a65_726f_0000, 0x7470_7a65_726f_0008];

/// Only the kernel writes the register: `DOMAIN_SET_THREAD_POINTER` is served.
const KERNEL_WRITES_TP: bool = cfg!(target_arch = "x86_64");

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

/// `DOMAIN_SET_THREAD_POINTER` on the thread that runs: x86_64 installs the base
/// and refuses one past the user half; elsewhere ring 3 writes the register, so
/// the op is `Unsupported` and moves nothing.
fn check_set_thread_pointer() {
    let word = |r: Result<(), sys::Status>| r.map_or_else(|e| e.to_syscall_ret() as isize, |()| 0);
    let was = thread_pointer();
    // SAFETY: here and below, this image keeps nothing behind the thread pointer (no `PT_TLS`).
    let set = unsafe { sys::set_thread_pointer(TP_A) };
    let now = thread_pointer();
    if KERNEL_WRITES_TP {
        // SAFETY: as above.
        let past = unsafe { sys::set_thread_pointer(1 << azos_abi::USER_VA_BITS) };
        let kept = thread_pointer();
        // SAFETY: as above.
        let back = unsafe { sys::set_thread_pointer(was) };
        report(b"tls: the main thread sets its own thread pointer",
               set.is_ok() && now == TP_A && back.is_ok() && thread_pointer() == was, now as i64 as isize);
        report(b"tls: a thread pointer past the user half is Invalid",
               past == Err(sys::Status::Invalid) && kept == TP_A, word(past));
    } else {
        report(b"tls: the thread pointer op is Unsupported where ring 3 writes it",
               set == Err(sys::Status::Unsupported) && now == was, word(set));
    }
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
    let t = t_create(x_tp_given, 1, 0, TP_A);
    let joined = t.is_ok() && t_join(1);
    let (a, b) = (TP_SEEN[0].load(AO::Acquire), TP_SEEN[1].load(AO::Acquire));
    report(b"tls: a thread made with tls = 8 starts with 8", joined && a == TP_A, a as i64 as isize);
    report(b"tls: a thread made with tls = 0 starts with 0, not its creator's", joined && b == 0, b as i64 as isize);
}

/// Where the reader of [`check_parked_walk`] takes its path from. 0: nowhere. [`WALK_STOP`]: it ends.
static WALK_FROM: AtomicU64 = AtomicU64::new(0);
/// The [`WALK_FROM`] the reader acts on, stored before it does.
static WALK_SEEN: AtomicU64 = AtomicU64::new(0);
const WALK_STOP: u64 = u64::MAX;
const WALK_PATH: &[u8] = b"/none/here\0";
/// Mappings [`check_parked_walk`] makes at most. A native mapping goes past every earlier one, and each 2 MiB walked keeps a leaf
/// table on the row's kernel-memory ledger until the process ends: this many take half of the autorun row's.
const WALK_MAPS: u32 = 64;

/// Has the kernel copy a path from the page [`WALK_FROM`] names, over and over.
extern "C" fn t_path_reader(_z: u64, _stack: u64, _arg: u64) -> ! {
    loop {
        let from = WALK_FROM.load(AO::Acquire);
        WALK_SEEN.store(from, AO::Release);
        match from {
            WALK_STOP => sys::thread_exit(0),
            0 => sys::yield_now(),
            _ => {
                // SAFETY: the parent writes the path before it names the page, and unmaps the page once this thread has seen 0.
                let path = unsafe { core::slice::from_raw_parts(from as *const u8, WALK_PATH.len()) };
                let _ = open_root(path, sys::OpenFlags::READ);
            }
        }
    }
}

/// One thread has the kernel copy from a page while another changes a page of the same 64 KiB run, which splits the run.
/// Without FEAT_BBM level 2 the split parks the run's words, and a copy that waited for one would hang both CPUs.
/// The run exists with `MM_ANON_RUNS` only; elsewhere this is two threads and an `mprotect`.
pub(crate) fn check_parked_walk() {
    let run = 16 * sys::page_size();
    let len = (512 * 1024).max(2 * run);
    outln(b"[ABITEST] parked walk: start");
    WALK_FROM.store(0, AO::Release);
    T_CTID[0].store(u32::MAX, AO::Release);
    let started = t_start(t_path_reader, 0, 0) > 0;
    let (mut splits, mut whole, mut maps) = (0u32, started, 0);
    let mut deadline = Deadline::in_ms(2_000);
    while whole && maps < WALK_MAPS && !deadline.expired() {
        maps += 1;
        let Ok(map) = sys::mem::map_anon(len, sys::Prot::READ_WRITE) else { whole = false; break };
        let end = map.as_ptr() as usize + len;
        let mut at = (map.as_ptr() as usize).next_multiple_of(run);
        while whole && at + run <= end {
            // SAFETY: inside the mapping above, which only the reader shares, and it does not read the page before the store below.
            unsafe { core::ptr::copy_nonoverlapping(WALK_PATH.as_ptr(), at as *mut u8, WALK_PATH.len()) };
            WALK_FROM.store(at as u64, AO::Release);
            whole = walk_seen(at as u64);
            let other = core::ptr::NonNull::new((at + run / 2) as *mut u8).expect("nonzero");
            // SAFETY: the second page belongs to this probe and is not written afterwards.
            whole &= unsafe { sys::mem::protect(other, sys::page_size(), sys::Prot::READ) }.is_ok();
            splits += u32::from(whole);
            at += run;
        }
        WALK_FROM.store(0, AO::Release);
        // SAFETY: the other thread acknowledged the end of its accesses.
        whole &= walk_seen(0) && unsafe { sys::mem::unmap_anon(map, len) }.is_ok();
    }
    WALK_FROM.store(WALK_STOP, AO::Release);
    let joined = started && t_join(0);
    report(b"parked walk: a page changes under a copy from its run", whole && joined && splits > 0, splits as isize);
}

/// Wait until the reader acts on `from`.
fn walk_seen(from: u64) -> bool {
    let mut deadline = Deadline::in_ms(5_000);
    while WALK_SEEN.load(AO::Acquire) != from {
        if deadline.expired() {
            return false;
        }
        sys::yield_now();
    }
    true
}
