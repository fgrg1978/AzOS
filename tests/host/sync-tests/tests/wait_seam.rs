// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/core/sync/src/wait_seam.rs` against a deterministic fake: one
//! installer routes every call, nothing installed is the poll path, and a wake
//! that comes before the block is not lost.
//!
//! The seam is process-wide, so every test holds `ONE` and starts from a
//! cleared seam.

use azos_sync_tests::wait_seam::{self, WaitSeam};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

static ONE: Mutex<()> = Mutex::new(());

/// The fake's world: a counter, the task that is "running", the stamps left
/// by a wake before its block, and what each call did.
static NOW: AtomicU64 = AtomicU64::new(0);
static ME: AtomicU32 = AtomicU32::new(7);
static CAN_BLOCK: AtomicU32 = AtomicU32::new(1);
static BLOCKS: AtomicU32 = AtomicU32::new(0);
static KILLABLE_BLOCKS: AtomicU32 = AtomicU32::new(0);
static KICKS: AtomicU32 = AtomicU32::new(0);
static STAMPS: Mutex<Option<HashMap<u32, u32>>> = Mutex::new(None);

struct Fake;

impl WaitSeam for Fake {
    fn current() -> u32 {
        ME.load(Ordering::SeqCst)
    }
    fn block_until(deadline: u64) -> bool {
        if CAN_BLOCK.load(Ordering::SeqCst) == 0 {
            return false;
        }
        BLOCKS.fetch_add(1, Ordering::SeqCst);
        let me = Self::current();
        let stamped = STAMPS.lock().unwrap().get_or_insert_with(HashMap::new).remove(&me).is_some();
        if !stamped {
            NOW.fetch_max(deadline, Ordering::SeqCst);
        }
        true
    }
    fn block_until_killable(deadline: u64) -> bool {
        KILLABLE_BLOCKS.fetch_add(1, Ordering::SeqCst);
        Self::block_until(deadline)
    }
    fn wake(tid: u32) {
        STAMPS.lock().unwrap().get_or_insert_with(HashMap::new).insert(tid, 1);
    }
    fn kick() {
        KICKS.fetch_add(1, Ordering::SeqCst);
    }
}

fn begin() -> MutexGuard<'static, ()> {
    let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    wait_seam::clear_for_tests();
    for a in [&NOW as &AtomicU64] {
        a.store(0, Ordering::SeqCst);
    }
    ME.store(7, Ordering::SeqCst);
    CAN_BLOCK.store(1, Ordering::SeqCst);
    for a in [&BLOCKS, &KILLABLE_BLOCKS, &KICKS] {
        a.store(0, Ordering::SeqCst);
    }
    *STAMPS.lock().unwrap() = None;
    g
}

/// Before the scheduler installs anything, a sleeper is told it cannot block
/// and the wakers do nothing: the poll path of every driver.
#[test]
fn nothing_installed_is_the_poll_path() {
    let _g = begin();
    assert!(!wait_seam::installed());
    assert!(!wait_seam::block_until(100));
    assert!(!wait_seam::block_until_killable(100));
    assert_eq!(wait_seam::current(), 0);
    wait_seam::wake(7);
    wait_seam::kick();
    assert_eq!((BLOCKS.load(Ordering::SeqCst), KICKS.load(Ordering::SeqCst)), (0, 0));
    assert!(STAMPS.lock().unwrap().is_none());
}

/// **Discriminates.** One installer routes all five operations, the plain and
/// the killable block apart. Canary `wait-seam-wake-canary`: `wake` drops the
/// call, so the stamp is missing and the sleeper runs to its deadline.
#[test]
fn one_installer_routes_every_call() {
    let _g = begin();
    wait_seam::install::<Fake>();
    assert!(wait_seam::installed());
    assert_eq!(wait_seam::current(), 7);
    wait_seam::wake(7);
    assert!(STAMPS.lock().unwrap().as_ref().is_some_and(|m| m.contains_key(&7)), "the wake was not delivered");
    wait_seam::kick();
    assert_eq!(KICKS.load(Ordering::SeqCst), 1);
    assert!(wait_seam::block_until(500));
    assert!(wait_seam::block_until_killable(900));
    assert_eq!((BLOCKS.load(Ordering::SeqCst), KILLABLE_BLOCKS.load(Ordering::SeqCst)), (2, 1));
}

/// A wake that lands between a sleeper's last look and its block leaves a
/// stamp: the block then returns at once and the counter does not run to the
/// deadline. Without the wake it does.
#[test]
fn a_wake_before_the_block_is_not_lost() {
    let _g = begin();
    wait_seam::install::<Fake>();
    wait_seam::wake(wait_seam::current());
    assert!(wait_seam::block_until(1_000));
    assert_eq!(NOW.load(Ordering::SeqCst), 0, "the sleeper ran to its deadline despite the wake");
    assert!(wait_seam::block_until(1_000));
    assert_eq!(NOW.load(Ordering::SeqCst), 1_000);
}

/// A caller that cannot block (interrupts off, no task) is told `false` and
/// keeps its fallback; the refusal is the seam's answer, not an error.
#[test]
fn a_refused_block_is_false() {
    let _g = begin();
    wait_seam::install::<Fake>();
    CAN_BLOCK.store(0, Ordering::SeqCst);
    assert!(!wait_seam::block_until(10));
    assert!(!wait_seam::block_until_killable(10));
    assert_eq!(BLOCKS.load(Ordering::SeqCst), 0);
}
