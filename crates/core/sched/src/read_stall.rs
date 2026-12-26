// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Test builds only: a task stops between finding the slot of a TID and reading the Domain kept there, so that a test can end the TID
//! and give its slot away in that window. One stop is armed at a time, by the task that will make it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use crate::domain::{Key, NONE};
use crate::scheduler::{current_task_tid, read_slot_of, task_domain};

const OFF: u8 = 0;
const ARMED: u8 = 1;
const STOPPED: u8 = 2;
const LET_GO: u8 = 3;
/// The look-up was made under a lock or with interrupts off: a stop there would hold the machine.
const NO_STOP: u8 = 4;

static STATE: AtomicU8 = AtomicU8::new(OFF);
static READER: AtomicU32 = AtomicU32::new(0);
static OWNER: AtomicU32 = AtomicU32::new(0);
/// Look-ups of [`OWNER`] left before the stop.
static BEFORE: AtomicU32 = AtomicU32::new(0);
static TRUSTED: AtomicBool = AtomicBool::new(false);

/// The stop ends by itself after so many milliseconds asleep: a test that forgot it costs time, not the machine.
const LONGEST_MS: u32 = 60_000;

/// How the reads of an armed task went.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Went {
    /// It made fewer look-ups than the stop asked for.
    Through,
    Stopped,
    /// It could not be stopped there.
    Unstoppable,
}

/// The running task stops at its `nth` look-up of `owner` from here on (0 the first). `trusted`: what it reads after the stop is
/// taken without asking whose slot it was, the rule the test is for turned off.
pub fn arm(owner: u32, nth: u32, trusted: bool) {
    READER.store(current_task_tid(), Ordering::Relaxed);
    OWNER.store(owner, Ordering::Relaxed);
    BEFORE.store(nth, Ordering::Relaxed);
    TRUSTED.store(trusted, Ordering::Relaxed);
    STATE.store(ARMED, Ordering::Release);
}

/// The armed task is past the reads under test.
pub fn disarm() -> Went {
    match STATE.swap(OFF, Ordering::AcqRel) {
        ARMED | OFF => Went::Through,
        NO_STOP => Went::Unstoppable,
        _ => Went::Stopped,
    }
}

pub fn stopped() -> bool {
    STATE.load(Ordering::Acquire) == STOPPED
}

/// The stopped task goes on.
pub fn let_go() {
    let _ = STATE.compare_exchange(STOPPED, LET_GO, Ordering::AcqRel, Ordering::Relaxed);
}

/// Whether this look-up is the one that stopped.
fn stop(owner: u32) -> bool {
    if STATE.load(Ordering::Acquire) != ARMED || OWNER.load(Ordering::Relaxed) != owner || READER.load(Ordering::Relaxed) != current_task_tid() {
        return false;
    }
    let left = BEFORE.load(Ordering::Relaxed);
    if left != 0 {
        BEFORE.store(left - 1, Ordering::Relaxed);
        return false;
    }
    if azos_sync::preempt::depth() != 0 || !azos_sync::preempt::irqs_enabled() {
        STATE.store(NO_STOP, Ordering::Release);
        return false;
    }
    STATE.store(STOPPED, Ordering::Release);
    for _ in 0..LONGEST_MS {
        if !stopped() {
            break;
        }
        crate::task_block(crate::WaitReason::Timer(azos_time::now() + azos_time::freq() / 1_000));
    }
    true
}

/// `scheduler::domain_of_tid`, with the stop between its look-up and its read.
pub(crate) fn domain_of(tid: u32) -> Key {
    let (mut found, mut trusted) = (NONE, false);
    let confirmed = read_slot_of(tid, |idx| {
        trusted = stop(tid) && TRUSTED.load(Ordering::Relaxed);
        found = task_domain(idx);
        found
    });
    if trusted {
        return found;
    }
    confirmed.unwrap_or(NONE)
}
