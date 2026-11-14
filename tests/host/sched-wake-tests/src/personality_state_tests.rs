// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The scheduler stores a task's personality state and never reads it
//! (`crates/core/sched/src/task.rs`, `Task::personality_state`): the
//! personality it dispatches on is the task's `abi` byte whatever the state
//! word holds. Canary: `personality-state-read-by-sched` (`Task::personality`
//! reads the state word) turns `the_personality_is_the_abi_byte_whatever_the_state`
//! red.
//!
//! A call the kernel refuses before the personality runs (the Domain's
//! pledge mask) answers in the words of the personality the trap came from
//! (`Task::refusal_personality`): a hosted task's program in its
//! personality's, its runtime (whose calls are native) in the native one.
//! Canary: `hosted-refusal-native-word-canary` turns
//! `a_hosted_program_is_refused_in_its_personality_words` red.

use crate::task::{Task, ABI_HOSTED, ABI_LINUX, ABI_NATIVE};
use azos_abi::personality::PersonalityId;

fn task(abi: u8, state: u64) -> Box<Task> {
    // SAFETY: an all-zero `Task` is the empty slot the scheduler starts from.
    let t: Box<Task> = Box::new(unsafe { core::mem::zeroed() });
    let mut t = t;
    t.abi = abi;
    t.personality_state.set(state);
    t
}

#[test]
fn the_personality_is_the_abi_byte_whatever_the_state() {
    for state in [0, 1, 0x80, 0xff, u64::MAX, 0x5a5a_5a5a_5a5a_5a5a] {
        assert_eq!(task(ABI_LINUX, state).personality(), PersonalityId::LINUX, "state {state:#x}");
        assert_eq!(task(ABI_NATIVE, state).personality(), PersonalityId::NATIVE, "state {state:#x}");
    }
}

/// With a stateful personality built the slot keeps one word as given;
/// without, it has none (zero bytes) and reads 0.
#[test]
fn the_state_word_is_stored_as_given() {
    let t = task(ABI_LINUX, 0);
    assert_eq!(t.personality_state.get(), 0, "a fresh slot's state is zero");
    t.personality_state.set(0x1234_5678_9abc_def0);
    if cfg!(feature = "personality-state") {
        assert_eq!(t.personality_state.get(), 0x1234_5678_9abc_def0);
        assert_eq!(core::mem::size_of::<crate::task::PersonalityState>(), 8);
    } else {
        assert_eq!(t.personality_state.get(), 0);
        assert_eq!(core::mem::size_of::<crate::task::PersonalityState>(), 0);
    }
}

#[test]
fn a_hosted_program_is_refused_in_its_personality_words() {
    let hosted = task(ABI_LINUX | ABI_HOSTED, 0);
    assert!(hosted.hosted());
    assert_eq!(hosted.personality(), PersonalityId::LINUX, "a hosted Linux task is a Linux task");
    assert_eq!(hosted.refusal_personality(true), PersonalityId::LINUX, "its program, in foreign mode");
    assert_eq!(hosted.refusal_personality(false), PersonalityId::NATIVE, "its runtime, whose calls are native");
    let in_kernel = task(ABI_LINUX, 0);
    assert!(!in_kernel.hosted());
    assert_eq!(in_kernel.refusal_personality(true), PersonalityId::LINUX);
    let native = task(ABI_NATIVE, 0);
    assert_eq!(native.refusal_personality(false), PersonalityId::NATIVE);
    assert_eq!(native.refusal_personality(true), PersonalityId::NATIVE, "a native program hosting an ABI of its own");
}
