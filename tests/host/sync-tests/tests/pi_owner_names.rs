// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A name is looked up in the caller's process only. The graph and the state pool are process globals.

#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

use azos_sync_tests::pi_futex::{block_commit, *};
use azos_sync_tests::pi_names::*;
use azos_sync_tests::waitgraph::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const SLOTS: usize = azos_limits::MAX_TASKS;

struct Sched {
    on: [AtomicUsize; SLOTS],
}

/// Task 1 is the urgent one; every other task is fair.
const URGENT: TaskId = 1;

impl SchedPi for Sched {
    fn base_attr(&self, t: TaskId) -> PiAttr {
        if t == URGENT { PiAttr::Rt { prio: 4 } } else { PiAttr::Fair { prio: 20 } }
    }
    fn boost(&self, _t: TaskId, _to: PiAttr) {}
    fn unboost(&self, _t: TaskId, _to: PiAttr) {}
    fn set_blocked_on(&self, t: TaskId, on: Option<WaitObj>) {
        self.on[t as usize].store(on.map_or(0, WaitObj::addr), Ordering::Relaxed);
    }
    fn blocked_on(&self, t: TaskId) -> Option<WaitObj> {
        WaitObj::from_addr(self.on[t as usize].load(Ordering::Relaxed))
    }
    fn on_cpu(&self, _t: TaskId) -> bool { false }
}

static S: Sched = Sched { on: [const { AtomicUsize::new(0) }; SLOTS] };
static SERIAL: Mutex<()> = Mutex::new(());

/// Kconfig `FUTEX_PI` of the cell: off, every table is empty and only
/// [`with_futex_pi_off_no_name_gives_a_thread`] has anything to check.
const ON: bool = ENABLED;

fn setup() -> (azos_sync_tests::watchdog::Armed, std::sync::MutexGuard<'static, ()>) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ONCE.call_once(|| register_sched(&S));
    for t in 1..10 {
        task_reset(t);
    }
    (azos_sync_tests::watchdog::arm(), g)
}

#[derive(Clone, Copy)]
enum Words {
    Native,
    Foreign,
}

/// One word, looked at by the task `me`, its owner names in `words`.
struct Word<'a> {
    names: &'a ThreadNames,
    words: Words,
    me: TaskId,
    word: u32,
    slot: u32,
}

impl PiBucket for Word<'_> {
    fn pi_slot(&mut self) -> &mut u32 { &mut self.slot }
    fn read_word(&self) -> Result<u32, UserFault> { Ok(self.word) }
    fn cmpxchg_word(&mut self, expected: u32, new: u32) -> Result<u32, UserFault> {
        let seen = self.word;
        if seen == expected {
            self.word = new;
        }
        Ok(seen)
    }
    fn owner_task(&self, name: PiName) -> Option<TaskId> {
        match self.words {
            Words::Native => self.names.resolve_native(self.me, name),
            Words::Foreign => self.names.resolve_foreign(self.me, name),
        }
    }
    fn name_of(&self, t: TaskId) -> Option<PiName> {
        match self.words {
            Words::Native => self.names.native_of(t),
            Words::Foreign => self.names.foreign_of(t),
        }
    }
    fn robust(&self) -> bool {
        matches!(self.words, Words::Native)
    }
    fn owner_ended(&self, name: PiName) -> bool {
        self.robust() && self.names.ended(self.me, name)
    }
    fn no_owner(&self) -> i32 {
        match self.words {
            Words::Native => Names::Native.no_owner(),
            Words::Foreign => Names::Foreign.no_owner(),
        }
    }
}

impl Word<'_> {
    fn by(&mut self, me: TaskId) -> &mut Self {
        self.me = me;
        self
    }
}

/// `t` runs at its own (fair) attribute: never boosted, or unboosted.
fn at_base(t: TaskId) -> bool {
    matches!(effective(t), None | Some(PiAttr::Fair { prio: 20 }))
}

fn word(names: &ThreadNames, words: Words, w: u32) -> Word<'_> {
    Word { names, words, me: 0, word: w, slot: 0 }
}

/// A name as the program writes it.
fn written(raw: u32) -> PiName {
    PiName::new(raw).expect("a name fits the owner field")
}

/// Process A: first thread 1 (urgent), members 2 and 3 in entries 0 and 1.
/// Process B: first thread 4, members 5, 6 and 7 in entries 0..=2.
fn two_processes() -> ThreadNames {
    let n = ThreadNames::new();
    n.form(0, 1);
    n.join(0, 0, 2);
    n.join(0, 1, 3);
    n.form(1, 4);
    n.join(1, 0, 5);
    n.join(1, 1, 6);
    n.join(1, 2, 7);
    n
}

/// A word written with a thread of another process's name: process A has no
/// thread in that slot, so the name gives nobody, the call is refused as a
/// stale name and no task is boosted. With the kernel task id in the word any
/// task could be named.
///
/// **Canary.** `pi-name-any-process-canary` (the name looked up in every
/// process): B's thread is taken as the owner and boosted.
#[test]
fn a_forged_name_of_another_process_boosts_nothing() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    let foreign = n.native_of(7).expect("B's third member has a name").raw();
    let mut w = word(&n, Words::Native, foreign);
    let step = PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false);
    if let LockPiStep::Block(p) = step {
        let _ = block_commit(p);
        panic!("A's locker blocked on B's thread: effective {:?}", effective(7));
    }
    assert!(matches!(step, LockPiStep::Err(e) if e == -NAME_STALE), "a name of no thread of A is a stale name");
    assert!(at_base(7), "B's thread was boosted");
    assert_eq!(w.word, foreign, "the word is left as it was");
    assert_eq!(w.slot, 0, "no state stays for it");
}

/// A slot whose thread left and that another thread took since: the old name
/// gives nobody, so the new thread in the slot is not boosted. The old name
/// was issued, so its word is an ended owner's ([`ended_owner_word_is_marked`]);
/// a name never issued is stale.
///
/// **Canary.** `pi-name-no-generation-canary` (the generation not checked):
/// the slot's new thread is taken as the owner and boosted.
#[test]
fn a_stale_slot_boosts_nothing() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    let old = n.native_of(2).expect("a member's name");
    n.leave(0, 0);
    assert_eq!(n.native_of(2), None, "a member that left writes no name");
    let new = n.join(0, 0, 8).expect("the slot is taken again");
    assert_ne!(old, new, "the same slot, another generation");
    let mut w = word(&n, Words::Native, old.raw());
    assert!(matches!(PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false), LockPiStep::Acquired));
    assert!(at_base(8), "the slot's new thread was boosted");
    for name in [0x1F, 0x3FFF_FFFF] {
        let mut w = word(&n, Words::Native, name);
        let step = PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false);
        if let LockPiStep::Block(p) = step {
            let _ = block_commit(p);
            panic!("a stale name {name:#x} gave an owner: effective {:?}", effective(8));
        }
        assert!(matches!(step, LockPiStep::Err(e) if e == -NAME_STALE), "{name:#x}");
        assert!(at_base(8));
        assert_eq!(w.slot, 0);
    }
}

/// A name the caller's process never issued is stale, whatever its slot or
/// generation says: `(gen 2, slot 1)` when slot 1 had one occupant, a slot no
/// member took, and a live thread of another process. A name it issued whose
/// thread left is an ended owner's.
///
/// **Canary.** `ThreadNames::ended` reading the generation against a counter
/// of all slots: the first two names read as an ended owner's and the locker
/// is handed the word with `FUTEX_OWNER_DIED`.
#[test]
fn never_issued_name_is_stale() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    let b_third = n.native_of(7).expect("B's third member");
    let issued = n.native_of(2).expect("A's first member");
    n.leave(0, 0);
    for name in [native_name(1, 2), native_name(2, 2), native_name(3, 1), native_name(15, 1), Some(b_third)] {
        let name = name.expect("a well-formed name").raw();
        let mut w = word(&n, Words::Native, name);
        let step = PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false);
        assert!(matches!(step, LockPiStep::Err(e) if e == -NAME_STALE), "{name:#x} was never issued to process A");
        assert_eq!(w.word, name, "the word is left as it was");
    }
    let mut w = word(&n, Words::Native, issued.raw());
    assert!(matches!(PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false), LockPiStep::Acquired), "issued, and its thread left");
    assert_eq!(w.word, FIRST.raw() | FUTEX_OWNER_DIED);
}

/// What process A learns about a name does not depend on what process B's
/// threads do: B's thread holding the name, or leaving, changes no answer.
///
/// **Canary.** `ThreadNames::ended` walking every process's rows: B's live
/// thread makes an ended name of A read as held, and B's leaving makes a name
/// A never issued read as ended.
#[test]
fn ended_ignores_other_processes() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let n = two_processes();
    let a_second = n.native_of(3).expect("A's second member");
    assert_eq!(n.native_of(6), Some(a_second), "B's second member has the same name");
    let b_third = n.native_of(7).expect("B's third member");
    n.leave(0, 1);
    assert!(n.ended(1, a_second), "A's member left and B's thread of the same name is live");
    assert!(!n.ended(1, b_third), "a name of B's live thread");
    n.leave(1, 2);
    assert!(!n.ended(1, b_third), "B's thread left: A still never issued the name");
    assert!(n.ended(4, b_third), "B issued it and it ended");
    assert!(!n.ended(2, n.native_of(2).unwrap()), "a live thread of A holds its name");
}

/// A process that went back to one thread still knows every name it issued,
/// and a new group of it issues the next generations; the next process in the
/// task slot knows none.
///
/// **Canary.** `ThreadNames::dissolve` clearing the issued generations: the
/// ended member's word answers stale once its process is alone.
#[test]
fn lone_process_keeps_names() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let n = ThreadNames::new();
    n.form(0, 1);
    let first = n.join(0, 0, 2).expect("a name");
    n.leave(0, 0);
    n.dissolve(0);
    assert!(n.ended(1, first), "the member's word, with its process alone");
    assert!(!n.ended(1, native_name(1, 2).unwrap()), "a name no thread of the process had");
    n.form(3, 1);
    let again = n.join(3, 0, 5).expect("a name");
    assert_eq!(Some(again), native_name(1, 2), "the slot's next generation");
    assert!(n.ended(1, first), "the old name is still an ended owner's");
    assert!(!n.ended(1, again), "a live thread holds it");
    assert_eq!(n.resolve_native(1, again), Some(5));
    n.dissolve(3);
    n.reset(1);
    assert!(!n.ended(1, first), "a new process in the task slot has no history");
}

/// A native owner that ended without unlocking: no list was registered, the
/// name alone says it ended. The next locker takes the word with
/// `FUTEX_OWNER_DIED` set (`FUTEX_WAITERS` kept), where a Linux word of a plain
/// task that ended is refused.
///
/// **Canary.** `PiBucket::owner_ended` false: the locker gets `CapStale`.
#[test]
fn ended_owner_word_is_marked() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    let mut w = word(&n, Words::Native, 0);
    assert!(matches!(PI_FUTEX.lock_pi_prepare(w.by(3), 3, false), LockPiStep::Acquired));
    n.leave(0, 1);
    let step = PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, true);
    assert!(matches!(step, LockPiStep::Acquired), "the locker did not get the dead owner's word");
    assert_eq!(w.word, FIRST.raw() | FUTEX_OWNER_DIED, "the word does not say its owner died");
    assert_eq!(w.slot, 0);
    let mut w = word(&n, Words::Native, n.native_of(2).unwrap().raw() | FUTEX_WAITERS);
    n.leave(0, 0);
    assert!(matches!(PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false), LockPiStep::Acquired));
    assert_eq!(w.word, FIRST.raw() | FUTEX_OWNER_DIED | FUTEX_WAITERS, "the waiters bit is lost");
    w.word &= !FUTEX_OWNER_DIED;
    assert_eq!(PI_FUTEX.unlock_pi(w.by(URGENT), URGENT), Ok(None));
    assert_eq!(w.word, 0, "a repaired lock is free again");
}

/// An unlock that leaves the mark closes a native word for good: no lock takes it, no task owns it. A Linux word is free
/// after it, for its user space keeps that state itself.
///
/// Mutants `pi-broken-lock-reopens`, `pi-broken-lock-taken`.
#[test]
fn unrepaired_lock_is_closed() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    n.set_foreign(3, PiName::new(502));
    let mut w = word(&n, Words::Native, n.native_of(3).unwrap().raw() | FUTEX_OWNER_DIED);
    assert_eq!(PI_FUTEX.unlock_pi(w.by(3), 3), Ok(None));
    assert_eq!((w.word, w.slot), (NOT_RECOVERABLE_WORD, 0));
    for (t, try_only) in [(3, false), (2, true), (URGENT, false)] {
        let step = PI_FUTEX.lock_pi_prepare(w.by(t), t, try_only);
        assert!(matches!(step, LockPiStep::Err(e) if e == -NOT_RECOVERABLE), "task {t}");
        assert_eq!(PI_FUTEX.unlock_pi(w.by(t), t), Err(-NOT_OWNER), "task {t}");
    }
    assert_eq!((w.word, w.slot), (NOT_RECOVERABLE_WORD, 0));

    let mut w = word(&n, Words::Foreign, 502 | FUTEX_OWNER_DIED);
    assert_eq!(PI_FUTEX.unlock_pi(w.by(3), 3), Ok(None));
    assert_eq!(w.word, 0);
}

/// The generation of a closed word's name is never issued. Mutant `pi-closed-name-issued`.
#[test]
fn closed_word_names_nobody() {
    let top = word_owner(NOT_RECOVERABLE_WORD).unwrap().raw() >> SLOT_BITS;
    assert_eq!(native_name(1, top), None);
    assert!(native_name(1, top - 1).is_some());
}

/// The owner exits while a waiter sleeps on its word: the waiter gets the word
/// with `FUTEX_OWNER_DIED` in native words, plain in Linux ones.
///
/// **Canary.** `PiBucket::robust` false: the native heir gets the word unmarked.
#[test]
fn ended_owner_heir_is_told() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    for words in [Words::Native, Words::Foreign] {
        let _g = setup();
        let n = two_processes();
        n.set_foreign(3, PiName::new(502));
        n.set_foreign(1, PiName::new(500));
        let (owner_name, heir_name) = match words {
            Words::Native => (n.native_of(3), n.native_of(1)),
            Words::Foreign => (PiName::new(502), PiName::new(500)),
        };
        let mut w = word(&n, words, owner_name.unwrap().raw());
        let p = match PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false) {
            LockPiStep::Block(p) => p,
            _ => panic!("the urgent thread did not block on the owner"),
        };
        assert!(block_commit(p).is_ok());
        task_exit(3);
        n.leave(0, 1);
        let ps = state_by_id(PiStateId::from_raw(w.slot).expect("a state"));
        assert_eq!(exit_handover(&mut w, ps.waiters()), Some(URGENT));
        assert_eq!(PI_FUTEX.lock_pi_finish(w.by(URGENT), URGENT, false), 0);
        let died = if matches!(words, Words::Native) { FUTEX_OWNER_DIED } else { 0 };
        assert_eq!(w.word, heir_name.unwrap().raw() | FUTEX_WAITERS | died);
    }
}

/// The owner a word names is boosted while the urgent thread waits and back at
/// its base after its unlock hands the word over, which then holds the
/// waiter's own name.
///
/// **Canary.** `pi-name-first-for-all-canary` (every thread writes the first
/// thread's name): the waiter finds its own name in the word, `Deadlock`.
#[test]
fn a_real_owner_is_boosted_and_unboosted() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    let mut w = word(&n, Words::Native, 0);
    assert!(matches!(PI_FUTEX.lock_pi_prepare(w.by(3), 3, false), LockPiStep::Acquired));
    assert_eq!(word_owner(w.word), n.native_of(3), "the owner's own name is in the word");
    let p = match PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false) {
        LockPiStep::Block(p) => p,
        LockPiStep::Err(e) => panic!("the urgent thread did not block on the owner: {e}"),
        _ => panic!("the urgent thread did not block on the owner"),
    };
    assert!(block_commit(p).is_ok());
    assert_eq!(effective(3), Some(PiAttr::Rt { prio: 4 }), "the owner runs at the waiter's attribute");
    assert_eq!(PI_FUTEX.unlock_pi(w.by(3), 3), Ok(Some(URGENT)), "the word goes to the waiter");
    assert!(at_base(3), "the owner is back at its base");
    assert_eq!(w.word, FIRST.raw() | FUTEX_WAITERS, "the waiter's own name, handed over");
    assert_eq!(PI_FUTEX.lock_pi_finish(w.by(URGENT), URGENT, false), 0);
    assert_eq!(PI_FUTEX.unlock_pi(w.by(URGENT), URGENT), Ok(None));
    assert_eq!((w.word, w.slot), (0, 0));
}

/// The hosted Linux runtime names every thread by the id its `gettid`
/// answers (here pid 500, a clone's 501 + slot); the program writes that id
/// into its word itself. The urgent first thread's lock boosts the thread
/// that called itself so in ITS process, not B's thread of the same id.
///
/// **Canary.** `pi-foreign-as-native-canary` (a foreign name read as a native
/// one): the id gives nobody and the urgent thread is refused.
#[test]
fn a_hosted_linux_lock_boosts_the_thread_its_id_names() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let _g = setup();
    let n = two_processes();
    for (t, id) in [(1, 500), (2, 501), (3, 502), (4, 600), (5, 502)] {
        n.set_foreign(t, PiName::new(id));
    }
    let mut w = word(&n, Words::Foreign, 502);
    let p = match PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false) {
        LockPiStep::Block(p) => p,
        LockPiStep::Err(e) => panic!("the urgent thread did not block on thread 502: {e}"),
        _ => panic!("the urgent thread did not block on thread 502"),
    };
    assert!(block_commit(p).is_ok());
    assert_eq!(effective(3), Some(PiAttr::Rt { prio: 4 }), "A's thread 502 runs at the waiter's attribute");
    assert!(at_base(5), "B's thread of the same id is left alone");
    assert_eq!(PI_FUTEX.unlock_pi(w.by(3), 3), Ok(Some(URGENT)));
    assert_eq!(w.word, 500 | FUTEX_WAITERS, "the waiter's Linux id, as its program reads it");
    assert!(at_base(3));
    assert_eq!(PI_FUTEX.lock_pi_finish(w.by(URGENT), URGENT, false), 0);
    assert_eq!(PI_FUTEX.unlock_pi(w.by(URGENT), URGENT), Ok(None));
    assert_eq!(n.resolve_foreign(1, written(600)), None, "B's first thread is not A's");
    let mut w = word(&n, Words::Foreign, 600);
    assert!(
        matches!(PI_FUTEX.lock_pi_prepare(w.by(URGENT), URGENT, false), LockPiStep::Err(e) if e == -NO_TASK),
        "an id of no thread of A is ESRCH to the program"
    );
}

/// The in-kernel Linux personality's TID words: a TID gives a task only when
/// that task is of the caller's process.
///
/// **Canary.** `pi-tid-any-process-canary`: a TID of another process is taken.
#[test]
fn a_linux_tid_of_another_process_names_nobody() {
    assert_eq!(of_process(9, 100, 100), Some(9));
    assert_eq!(of_process(9, 200, 100), None, "a task of another process");
}

/// The first thread of a process with no other thread has the first name;
/// a group's first thread keeps it; a slot's names stay below the owner field.
#[test]
fn names_fit_the_word() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let n = ThreadNames::new();
    assert_eq!(n.native_of(1), Some(FIRST));
    assert_eq!(n.resolve_native(1, FIRST), Some(1), "a process's only thread");
    assert_eq!(n.resolve_native(1, written(FIRST.raw() | 1)), None, "no group: no member slot");
    n.form(0, 1);
    let m = n.join(0, 0, 2).expect("a name");
    assert_eq!(n.resolve_native(2, FIRST), Some(1), "a member finds its first thread");
    assert_eq!(n.resolve_native(1, m), Some(2));
    assert!(m.raw() <= FUTEX_TID_MASK);
    assert_eq!(native_name(0, 2), None, "slot 0 has one generation");
    assert_eq!(native_name(1, FUTEX_TID_MASK), None, "past the owner field");
    n.dissolve(0);
    assert_eq!(n.resolve_native(1, m), None, "a dissolved group's member");
    assert_eq!(n.resolve_native(1, FIRST), Some(1));
}

/// Kconfig `FUTEX_PI` n: the thread table has no room, so no task has a name
/// and no name gives a task (the PI calls answer `Unsupported` before any
/// lookup: `nothing_registered_is_enosys`).
#[test]
fn with_futex_pi_off_no_name_gives_a_thread() {
    host_needs!(!ON, "CONFIG_FUTEX_PI=n");
    let n = ThreadNames::new();
    n.form(0, 1);
    assert_eq!(n.join(0, 0, 2), None);
    n.set_foreign(1, PiName::new(500));
    assert_eq!((n.native_of(1), n.foreign_of(1)), (None, None));
    assert_eq!((n.resolve_native(1, FIRST), n.resolve_foreign(1, written(500))), (None, None));
    assert_eq!(POOL_LEN, 0);
}

/// A thread that is not the first one execs: it ends, and the first thread runs the image, with the name it always had.
#[test]
fn exec_by_member_keeps_first() {
    host_needs!(ON, "CONFIG_FUTEX_PI=y");
    let n = ThreadNames::new();
    n.form(0, 1);
    let m = n.join(0, 0, 2).expect("a name");
    n.leave(0, 0);
    n.dissolve(0);
    assert_eq!((n.native_of(1), n.resolve_native(1, FIRST)), (Some(FIRST), Some(1)));
    assert_eq!((n.native_of(2), n.resolve_native(1, m)), (None, None), "the thread that ended has a name");
    assert!(n.ended(1, m), "the process kept the names it issued");
}
