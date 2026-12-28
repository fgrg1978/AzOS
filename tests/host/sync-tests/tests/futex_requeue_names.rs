// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native requeue-PI calls through the kernel's own files: futex.rs, futex_table.rs, pi_futex.rs, pi_names.rs and
//! waitgraph.rs over the one-hart scheduler of shims/sched. A kernel TID and a native owner name are both small numbers,
//! so the waiter's TID here is always the owner name of a live thread of its process that is not in the wait.

#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};

use azos_abi::error::Status;
use azos_sync_tests::pi_futex::{self as pf, word_owner, Names, PiCmd};
use azos_sync_tests::pi_names::NAMES;
use azos_sync_tests::waitgraph::{self, EdgeKind, PiWaiters, SchedPi, UnblockReason};
use sync_test_sched::{addr, boot, call, futex, futex_table, no_frames, page_out, page_out_again, run_woken, scheduler, turns, user_word, wake, Call, UserError, PI};

/// Slots of one process. `NAMED` takes no part: its owner name is `WAITER`'s TID.
const OWNER: usize = 1;
const NAMED: usize = 2;
const WAITER: usize = 3;
const FIRST: usize = 4;
const SECOND: usize = 5;
const PROCESS: u32 = 1000;
/// No sequence here needs more turns of the hart.
const TURNS: usize = 32;

/// A condition word and a PI lock, both of the process.
#[derive(Clone, Copy)]
struct Words {
    cond: &'static AtomicU32,
    lock: &'static AtomicU32,
}

struct Setup {
    w: Words,
    states: u32,
    _armed: azos_sync_tests::watchdog::Armed,
    _serial: MutexGuard<'static, ()>,
}

fn setup() -> Setup {
    static SERIAL: Mutex<()> = Mutex::new(());
    let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    azos_arch::set_hart(0);
    boot();
    NAMES.dissolve(0);
    for t in OWNER..=SECOND {
        NAMES.reset(t as u32);
        waitgraph::task_reset(t as u32);
    }
    NAMES.form(0, OWNER as u32);
    for (entry, t) in [NAMED, WAITER, FIRST, SECOND].into_iter().enumerate() {
        NAMES.join(0, entry, t as u32).expect("a member's name");
    }
    let name = NAMES.native_of(NAMED as u32).expect("a live thread's name").raw();
    for (t, tid) in [(OWNER, PROCESS), (NAMED, 1001), (WAITER, name), (FIRST, 1002), (SECOND, 1003)] {
        sync_test_sched::set_task(t, tid, PROCESS);
    }
    Setup {
        w: Words { cond: user_word(), lock: user_word() },
        states: pf::states_in_use(),
        _armed: azos_sync_tests::watchdog::arm(),
        _serial: serial,
    }
}

impl Setup {
    /// Nothing of the sequence is left.
    fn finish(self) {
        assert_eq!(self.w.lock.load(SeqCst), 0, "the lock is free");
        assert_eq!(futex_table::TABLE.lock_irqsave().in_use(), 0, "a row stayed in the table");
        assert_eq!(pf::states_in_use(), self.states, "a pi_state stayed");
        assert!((OWNER..=SECOND).all(|t| !queued(t)), "an edge stayed in the wait graph");
    }
}

fn pi(t: usize, w: Words, cmd: PiCmd) -> Call {
    call(t, move || pf::sys_futex_pi(addr(w.lock), cmd, Names::Native))
}

fn lock(t: usize, w: Words) -> Call {
    pi(t, w, PiCmd::Lock { deadline: None })
}

fn unlock(t: usize, w: Words) -> Option<i64> {
    pi(t, w, PiCmd::Unlock).answer()
}

/// The condition word, keyed as the calls key it.
fn look(w: Words) -> Option<(futex::Key, u32)> {
    Some((futex::private_key(addr(w.cond))?, w.cond.load(SeqCst)))
}

/// `WAITER` sleeps on the condition, bound for the lock.
fn wait(w: Words) -> Call {
    let seen = w.cond.load(SeqCst);
    let a = call(WAITER, move || futex::wait_requeue_pi_native(&|| look(w), &|| Err(UserError::Fault), addr(w.lock), seen, None));
    assert_eq!(a.answer(), None, "the waiter sleeps on the condition");
    a
}

/// `OWNER` changes the condition and signals one waiter.
fn signal(w: Words) -> Option<i64> {
    let now = w.cond.fetch_add(1, SeqCst) + 1;
    call(OWNER, move || futex::cmp_requeue_pi_native(&|| look(w), &|| Err(UserError::Fault), addr(w.lock), 0, now)).answer()
}

/// Is `t` on an object of the wait graph?
fn queued(t: usize) -> bool {
    PI.blocked_on(t as u32).is_some()
}

fn owns(t: usize, w: Words) -> bool {
    let o = word_owner(w.lock.load(SeqCst));
    o.is_some() && o == NAMES.native_of(t as u32)
}

/// The signal comes with the lock held: `(the waiter is queued on it, the named thread is, the waiter's call)`.
fn signal_while_held(w: Words) -> (bool, bool, Call) {
    assert_eq!(lock(OWNER, w).answer(), Some(0));
    let a = wait(w);
    assert_eq!(signal(w), Some(1), "one waiter taken");
    let on = (queued(WAITER), queued(NAMED));
    assert_eq!(unlock(OWNER, w), Some(0));
    run_woken(TURNS);
    (on.0, on.1, a)
}

/// The waiter, and no thread its TID happens to name, waits for the lock and gets it.
#[test]
fn signalled_waiter_gets_the_lock() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let (waiter, named, a) = signal_while_held(s.w);
    assert!(waiter && !named, "queued on the lock: the waiter {waiter}, the thread its TID names {named}");
    assert_eq!(a.answer(), Some(0), "the unlock left the waiter asleep");
    assert!(owns(WAITER, s.w), "the lock went to {:?}", word_owner(s.w.lock.load(SeqCst)));
    assert_eq!(unlock(WAITER, s.w), Some(0));
    s.finish();
}

/// A signal with the lock free gives it to the waiter, who can give it back.
#[test]
fn signal_onto_a_free_lock() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let a = wait(s.w);
    assert_eq!(signal(s.w), Some(1));
    run_woken(TURNS);
    assert_eq!(a.answer(), Some(0));
    assert!(owns(WAITER, s.w), "the word names {:?}", word_owner(s.w.lock.load(SeqCst)));
    assert_eq!(unlock(WAITER, s.w), Some(0), "the owner's own unlock");
    assert_eq!(lock(OWNER, s.w).answer(), Some(0), "the next locker");
    assert_eq!(unlock(OWNER, s.w), Some(0));
    s.finish();
}

/// Two threads wait for the lock, a third is requeued behind them, and the thread its TID names locks too. Queued in the
/// waiter's place, that thread would be linked twice into a heap of two others and the repair would not end.
#[test]
fn named_thread_locks_after_requeue() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let (from, steps) = (turns(), waitgraph::stats().steps);
    assert_eq!(lock(OWNER, s.w).answer(), Some(0));
    let (first, second) = (lock(FIRST, s.w), lock(SECOND, s.w));
    let a = wait(s.w);
    assert_eq!(signal(s.w), Some(1));
    let named = lock(NAMED, s.w);
    assert_eq!(named.answer(), None, "it waits as any other locker");
    assert!([FIRST, SECOND, WAITER, NAMED].into_iter().all(queued));

    let mut holder = OWNER;
    for (t, c) in [(FIRST, &first), (SECOND, &second), (WAITER, &a), (NAMED, &named)] {
        assert_eq!(c.answer(), None, "slot {t} was let in before its turn");
        assert_eq!(unlock(holder, s.w), Some(0));
        run_woken(TURNS);
        assert_eq!(c.answer(), Some(0), "slot {t} never got the lock");
        assert!(owns(t, s.w));
        holder = t;
    }
    assert_eq!(unlock(holder, s.w), Some(0));
    assert!(turns() - from <= TURNS, "{} turns of the hart", turns() - from);
    let steps = waitgraph::stats().steps - steps;
    assert!(steps <= TURNS as u64, "{steps} steps of the wait graph");
    s.finish();
}

/// Runtime canary `futex-requeue-pi-tid-name`, the three sequences above: the TID is read as a name.
#[test]
fn canary_tid_read_as_name() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w;
    let not_owner = Some(Status::NotOwner.to_syscall_ret());
    futex::canary_requeue_pi_tid_name(true);

    let (waiter, named, a) = signal_while_held(w);
    assert!(!waiter && named, "the canary still queued the waiter");
    assert_eq!(a.answer(), None, "the canary still woke the waiter");
    assert!(owns(NAMED, w), "the lock went to a thread that asked for nothing");
    assert_eq!(unlock(NAMED, w), Some(0));
    // A wake that carries nothing lets the lost waiter lock by itself.
    wake(WAITER);
    run_woken(TURNS);
    assert_eq!((a.answer(), unlock(WAITER, w)), (Some(0), Some(0)));

    let a = wait(w);
    assert_eq!(signal(w), Some(1));
    run_woken(TURNS);
    assert_eq!((a.answer(), unlock(WAITER, w)), (Some(0), not_owner), "the waiter owns a word it cannot unlock");
    assert_eq!(unlock(NAMED, w), Some(0));

    // The second wait of the named thread is refused, not linked.
    assert_eq!(lock(OWNER, w).answer(), Some(0));
    let (first, second) = (lock(FIRST, w), lock(SECOND, w));
    let a = wait(w);
    assert_eq!(signal(w), Some(1));
    assert_eq!(lock(NAMED, w).answer(), Some(Status::Invalid.to_syscall_ret()), "queued twice");
    for (holder, next) in [(OWNER, FIRST), (FIRST, SECOND), (SECOND, NAMED)] {
        assert_eq!(unlock(holder, w), Some(0));
        run_woken(TURNS);
        assert!(owns(next, w));
    }
    assert_eq!((first.answer(), second.answer()), (Some(0), Some(0)));
    assert_eq!(unlock(NAMED, w), Some(0));
    wake(WAITER);
    run_woken(TURNS);
    assert_eq!((a.answer(), unlock(WAITER, w)), (Some(0), Some(0)));

    futex::canary_requeue_pi_tid_name(false);
    s.finish();
}

/// A locker wakes and finds the page of its word out: it leaves the graph before the fault-in, which may itself wait for
/// a kernel mutex, and queues again after it.
#[test]
fn fault_in_waits_off_graph() {
    static MUTEX: PiWaiters = PiWaiters::new(EdgeKind::Mutex);
    static WAITED: AtomicBool = AtomicBool::new(false);
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    MUTEX.set_owner(Some(FIRST as u32));
    assert_eq!(lock(OWNER, s.w).answer(), Some(0));
    let a = lock(WAITER, s.w);
    assert_eq!(a.answer(), None);
    page_out(s.w.lock, || {
        let me = scheduler::current_slot().expect("the locker faults") as u32;
        WAITED.store(!queued(me as usize) && waitgraph::block_on(me, &MUTEX).is_ok(), SeqCst);
        waitgraph::unblock(me, &MUTEX, UnblockReason::Acquired);
    });
    wake(WAITER);
    run_woken(TURNS);
    assert!(WAITED.load(SeqCst), "the fault-in ran with its task queued on the PI word");
    assert!(a.answer().is_none() && queued(WAITER), "it waits for the lock again");
    assert_eq!(unlock(OWNER, s.w), Some(0));
    run_woken(TURNS);
    assert_eq!(a.answer(), Some(0));
    assert_eq!(unlock(WAITER, s.w), Some(0));
    MUTEX.set_owner(None);
    s.finish();
}

/// A word whose page has no frame to come back to is not a bad address: the lock and the woken waiter answer `NoMemory`.
///
/// Mutants: `futex-word-all-fault`, `futex-wake-all-fault`.
#[test]
fn no_frame_is_no_fault() {
    let no_memory = Some(Status::NoMemory.to_syscall_ret());
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    assert_eq!(lock(OWNER, s.w).answer(), Some(0));
    let a = lock(WAITER, s.w);
    assert_eq!(a.answer(), None);
    page_out(s.w.lock, || {});
    no_frames(true);
    let refused = lock(NAMED, s.w).answer();
    wake(WAITER);
    run_woken(TURNS);
    let woken = a.answer();
    no_frames(false);
    assert_eq!((refused, woken), (no_memory, no_memory));
    assert!(!queued(WAITER), "it left the graph");
    assert_eq!(unlock(OWNER, s.w), Some(0));
    s.finish();
}

/// A leader exits before its threads, and one of them waits for a PI lock it holds. The robust walk hands the word over
/// although its page goes out again after the fault-in: the graph ends the leader's edges only once its threads are gone,
/// so a waiter the walk leaves asleep keeps the process for good.
///
/// Canary `robust-pi-one-try-canary`: the walk tries once and leaves the word, and the waiter sleeps on.
#[test]
fn owner_death_survives_page_out() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w.lock;
    let linux = |t: usize, cmd: PiCmd| call(t, move || pf::sys_futex_pi(addr(w), cmd, Names::LinuxTid));
    assert_eq!(linux(OWNER, PiCmd::Lock { deadline: None }).answer(), Some(0));
    let a = linux(WAITER, PiCmd::Lock { deadline: None });
    assert_eq!(a.answer(), None, "the waiter sleeps on the lock");
    page_out_again(w, 2);
    let walk = call(OWNER, move || match pf::robust_owner_died(PROCESS, addr(w), OWNER as u32) {
        Some(woke) => i64::from(woke),
        None => -1,
    });
    assert_eq!(walk.answer(), Some(1), "the walk left the word and its waiter");
    run_woken(TURNS);
    assert_eq!(a.answer(), Some(0), "the waiter never got the lock");
    let word = w.load(SeqCst);
    assert_eq!(word_owner(word).map(|o| o.raw()), scheduler::tid_for_idx(WAITER), "the word names the waiter");
    assert_ne!(word & pf::FUTEX_OWNER_DIED, 0, "the waiter is not told that the owner died");
    assert_eq!(linux(WAITER, PiCmd::Unlock).answer(), Some(0));
    s.finish();
}

/// A lock of the Linux personality whose word has no frame to come back to. `WAITER` sleeps on it, then `FIRST` when `two`.
fn held_and_out_of_reach(w: &'static AtomicU32, two: bool) -> Vec<Call> {
    let linux = |t: usize| call(t, move || pf::sys_futex_pi(addr(w), PiCmd::Lock { deadline: None }, Names::LinuxTid));
    assert_eq!(linux(OWNER).answer(), Some(0));
    let waiters: Vec<Call> = [WAITER, FIRST][..1 + usize::from(two)].iter().map(|&t| linux(t)).collect();
    assert!(waiters.iter().all(|a| a.answer().is_none()), "the waiters sleep on the lock");
    page_out(w, || {});
    no_frames(true);
    waiters
}

/// The walk of the dying owner.
fn robust_walk(w: &'static AtomicU32) -> Option<i64> {
    call(OWNER, move || pf::robust_owner_died(PROCESS, addr(w), OWNER as u32).map_or(-1, i64::from)).answer()
}

/// The owner dies while its word cannot be written: the state alone hands the lock over, and the heir writes the word once
/// it can, with the mark the walk owed it. Mutants `robust-pi-word-only`, `robust-pi-mark-lost`.
#[test]
fn owner_death_needs_no_page() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w.lock;
    let a = held_and_out_of_reach(w, false);
    let woke = robust_walk(w);
    no_frames(false);
    assert_eq!(woke, Some(1), "the walk left the waiter asleep");
    run_woken(TURNS);
    assert_eq!(a[0].answer(), Some(0), "the waiter never got the lock");
    let word = w.load(SeqCst);
    assert_eq!(word_owner(word).map(|o| o.raw()), scheduler::tid_for_idx(WAITER), "the word names the waiter");
    assert_ne!(word & pf::FUTEX_OWNER_DIED, 0, "the waiter is not told that the owner died");
    assert_eq!(call(WAITER, move || pf::sys_futex_pi(addr(w), PiCmd::Unlock, Names::LinuxTid)).answer(), Some(0));
    s.finish();
}

/// An heir that cannot reach the word either answers `NoMemory`, and does not keep the lock from who waits behind it.
/// Mutant `pi-heir-keeps-lock`.
#[test]
fn pageless_heir_hands_on() {
    let no_memory = Some(Status::NoMemory.to_syscall_ret());
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w.lock;
    let a = held_and_out_of_reach(w, true);
    let woke = robust_walk(w);
    run_woken(TURNS);
    no_frames(false);
    assert_eq!(woke, Some(1));
    assert_eq!((a[0].answer(), a[1].answer()), (no_memory, no_memory), "the second waiter sleeps behind an heir that gave up");
    assert_eq!(call(OWNER, move || pf::sys_futex_pi(addr(w), PiCmd::Unlock, Names::LinuxTid)).answer(), Some(0));
    s.finish();
}

/// 0: no switch yet. Else 1, plus 1 if the heir had its wake by then.
static AT_SWITCH: AtomicU32 = AtomicU32::new(0);

fn switched_out() {
    AT_SWITCH.store(1 + u32::from(sync_test_sched::has_wake(WAITER)), SeqCst);
}

/// An owner that gives a lock up loses its waiter's urgency, and a tick takes the CPU from it right then. The heir has its wake
/// already: a former owner that gets no turn, held back by its Domain's ceiling, keeps nobody asleep.
/// Mutants `futex-unlock-late-wake`, `futex-walk-late-wake`, `futex-exec-late-wake`.
#[test]
fn heir_woken_before_switch() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w.lock;
    let linux = |t: usize, cmd: PiCmd| call(t, move || pf::sys_futex_pi(addr(w), cmd, Names::LinuxTid));
    azos_sync_tests::preempt::set_resched_callback(switched_out);
    PI.set_rt(WAITER, 5);
    let ways: [(&str, fn(u64) -> i64); 3] = [
        ("unlock", |a| pf::sys_futex_pi(a, PiCmd::Unlock, Names::LinuxTid)),
        ("robust walk", |a| pf::robust_owner_died(PROCESS, a, OWNER as u32).map_or(-1, |_| 0)),
        ("exec", |_| {
            waitgraph::release_owned(OWNER as u32, EdgeKind::FutexPi, false);
            0
        }),
    ];
    for (name, give_up) in ways {
        assert_eq!(linux(OWNER, PiCmd::Lock { deadline: None }).answer(), Some(0));
        let a = linux(WAITER, PiCmd::Lock { deadline: None });
        assert_eq!((a.answer(), PI.runs_at(OWNER)), (None, 5), "{name}: the owner runs for its waiter");
        AT_SWITCH.store(0, SeqCst);
        sync_test_sched::tick_at_unboost();
        assert_eq!(call(OWNER, move || give_up(addr(w))).answer(), Some(0), "{name}");
        assert_eq!(AT_SWITCH.load(SeqCst), 2, "{name}: 1 is a switch with the heir asleep, 0 no switch at all");
        run_woken(TURNS);
        assert_eq!(a.answer(), Some(0), "{name}");
        assert_eq!(linux(WAITER, PiCmd::Unlock).answer(), Some(0), "{name}");
    }
    PI.set_rt(WAITER, 0);
    s.finish();
}

/// The heir of a dead owner lets the lock go without repairing what it guards: who sleeps on the lock, who sleeps on a
/// condition bound for it and who comes later all get `NotRecoverable`, and nobody is left asleep.
/// Mutants `pi-broken-lock-one-told`, `pi-broken-heir-takes`.
#[test]
fn broken_lock_tells_every_waiter() {
    let broken = Some(Status::NotRecoverable.to_syscall_ret());
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w.lock;
    let ends = || call(OWNER, || { waitgraph::release_owned(OWNER as u32, EdgeKind::FutexPi, true); 0 }).answer();
    let on_condition = wait(s.w);
    assert_eq!(lock(OWNER, s.w).answer(), Some(0));
    assert_eq!(signal(s.w), Some(1));
    assert_eq!(ends(), Some(0));
    let (first, second) = (lock(FIRST, s.w), lock(SECOND, s.w));
    run_woken(TURNS);
    assert_eq!((on_condition.answer(), first.answer(), second.answer()), (Some(0), None, None));
    assert!(owns(WAITER, s.w) && w.load(SeqCst) & pf::FUTEX_OWNER_DIED != 0, "the heir is told that the owner died");

    let on_condition = call(NAMED, {
        let (words, seen) = (s.w, s.w.cond.load(SeqCst));
        move || futex::wait_requeue_pi_native(&|| look(words), &|| Err(UserError::Fault), addr(words.lock), seen, None)
    });
    let now = s.w.cond.fetch_add(1, SeqCst) + 1;
    let words = s.w;
    let moved = call(WAITER, move || futex::cmp_requeue_pi_native(&|| look(words), &|| Err(UserError::Fault), addr(words.lock), 0, now));
    assert_eq!(moved.answer(), Some(1));

    assert_eq!(unlock(WAITER, s.w), Some(0));
    run_woken(TURNS);
    assert_eq!((first.answer(), second.answer(), on_condition.answer()), (broken, broken, broken));
    assert_eq!((lock(SECOND, s.w).answer(), pi(FIRST, s.w, PiCmd::TryLock).answer()), (broken, broken));
    assert_eq!(w.swap(0, SeqCst), pf::NOT_RECOVERABLE_WORD);
    waitgraph::back(OWNER as u32);
    s.finish();
}

/// A process's first thread ends holding a lock nobody waits for, and waits for its threads. One that locks it AFTER that gets it at
/// once, with the mark of a dead owner: asleep it would keep the process, which waits for it, for good. In Linux words, whose
/// lock no list named, the answer is Linux's, `NoTask`. Mutants `pi-gone-unset`, `pi-gone-name-not-ended`.
#[test]
fn late_locker_of_ended_leader() {
    host_needs!(pf::ENABLED, "CONFIG_FUTEX_PI=y");
    let s = setup();
    let w = s.w.lock;
    let linux = |t: usize, cmd: PiCmd| call(t, move || pf::sys_futex_pi(addr(w), cmd, Names::LinuxTid));
    let ends = || call(OWNER, || { waitgraph::release_owned(OWNER as u32, EdgeKind::FutexPi, true); 0 }).answer();

    assert_eq!(lock(OWNER, s.w).answer(), Some(0));
    assert_eq!(ends(), Some(0));
    assert_eq!(lock(WAITER, s.w).answer(), Some(0), "the thread sleeps behind the leader that waits for it");
    assert!(owns(WAITER, s.w) && w.load(SeqCst) & pf::FUTEX_OWNER_DIED != 0, "it is not told that the owner died");
    w.fetch_and(!pf::FUTEX_OWNER_DIED, SeqCst);
    assert_eq!(unlock(WAITER, s.w), Some(0));

    waitgraph::back(OWNER as u32);
    assert_eq!(linux(OWNER, PiCmd::Lock { deadline: None }).answer(), Some(0));
    assert_eq!(ends(), Some(0));
    assert_eq!(linux(WAITER, PiCmd::Lock { deadline: None }).answer(), Some(Status::NoTask.to_syscall_ret()));
    waitgraph::back(OWNER as u32);
    assert_eq!(linux(OWNER, PiCmd::Unlock).answer(), Some(0));
    s.finish();
}
