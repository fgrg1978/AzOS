// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A syscall return reads one word that every CPU's tasks share. A quiet word costs nothing more; while a task has work every return runs the hooks, and none of them takes another task's.

use crate::fakes::*;
use crate::trap::syscall;
use crate::work_word::{WorkWord, EXEC, FREEZE, RETURN_WORK};
use azos_abi::syscall_nr::SYS_CAP_INFO;

fn call() -> u64 {
    let mut f = rv_call(SYS_CAP_INFO, [0, 0]);
    syscall::enter::<Fake, _, false>(&mut f)
}

fn slow() -> u32 {
    with(|s| s.slow)
}

fn word() -> u32 {
    with(|s| s.word.load())
}

#[test]
fn quiet_word_takes_no_hooks() {
    reset();
    call();
    call();
    assert_eq!(slow(), 0);
    assert!(!saw("freeze_point") && !saw("exec_enter"), "{:?}", logged());
}

#[test]
fn freeze_bit_stays_while_freezing() {
    reset();
    freezing(true);
    for n in 1..=3 {
        call();
        assert_eq!(slow(), n);
        assert_eq!(word(), FREEZE, "the bit was lost while the freeze goes on");
    }
    assert_eq!(logged().iter().filter(|l| *l == "freeze_point").count(), 3);
}

/// Mutant `work-word-sticky`.
#[test]
fn freeze_bit_clears_when_thawed() {
    reset();
    freezing(true);
    call();
    freezing(false);
    call();
    assert_eq!((word(), slow()), (0, 1), "a quiet source kept the return slow");
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn return_work_leaves_when_taken() {
    reset();
    add_work();
    call();
    call();
    assert_eq!((word(), slow()), (0, 1));
}

#[test]
fn exec_leaves_when_taken() {
    reset();
    publish_exec(0x77);
    assert_eq!(call(), 0x77);
    call();
    assert_eq!((word(), slow()), (0, 1), "the hand-off was taken and stayed in the word");
}

/// Another CPU's task has an exec, a signal and a freeze pending. Returns on this one, with and without work of their own, leave
/// all of it in the word at every step: what that task reads is never 0. Mutant `work-word-taken-for-all`.
#[test]
fn pending_exec_stays_visible() {
    reset();
    with(|s| s.word.up(EXEC));
    call();
    assert!(EXEC.any(word()), "a return with no work took another task's exec");
    publish_exec(0x77);
    assert_eq!(call(), 0x77);
    assert!(EXEC.any(word()), "a task that took its own exec took another's with it");

    let w = WorkWord::new();
    for c in [EXEC, RETURN_WORK] {
        w.up(c);
        w.up(c);
        w.down(c);
        assert!(c.any(w.load()), "two pending and one taken");
    }
    w.freeze(true);
    w.freeze(false);
    assert!(EXEC.any(w.load()) && RETURN_WORK.any(w.load()), "a thaw took other work");
    w.down(EXEC);
    assert!(!EXEC.any(w.load()) && RETURN_WORK.any(w.load()), "the counts share bits");
    w.down(RETURN_WORK);
    assert_eq!(w.load(), 0);
}

/// Full counts stay in their own bits.
#[test]
fn full_counts_do_not_mix() {
    let w = WorkWord::new();
    (0..EXEC.max()).for_each(|_| w.up(EXEC));
    assert!(EXEC.any(w.load()) && !RETURN_WORK.any(w.load()) && w.load() & FREEZE == 0);
    (0..RETURN_WORK.max()).for_each(|_| w.up(RETURN_WORK));
    (0..EXEC.max()).for_each(|_| w.down(EXEC));
    assert!(!EXEC.any(w.load()) && RETURN_WORK.any(w.load()) && w.load() & FREEZE == 0);
}
