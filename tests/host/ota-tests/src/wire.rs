// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Hardware floor (`OTA_FLOOR_TPM_NV`) beside BOOTMETA: a counter with scripted raise outcomes.

use crate::{floor, key_floor};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;

/// `floor` state is static, so one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// Counter the fake hardware holds.
static HELD: AtomicU32 = AtomicU32::new(0);
static RAISES: AtomicU32 = AtomicU32::new(0);
/// Non-zero: the next raises fail (that many).
static FAIL: AtomicU32 = AtomicU32::new(0);

fn raise(to: u32) -> Option<u32> {
    RAISES.fetch_add(1, Ordering::SeqCst);
    if FAIL.load(Ordering::SeqCst) > 0 {
        FAIL.fetch_sub(1, Ordering::SeqCst);
        return None;
    }
    let now = HELD.fetch_max(to, Ordering::SeqCst).max(to);
    Some(now)
}

static BACKEND: floor::Backend = floor::Backend { raise };

fn setup(held: u32) {
    HELD.store(held, Ordering::SeqCst);
    RAISES.store(0, Ordering::SeqCst);
    FAIL.store(0, Ordering::SeqCst);
    floor::install(&BACKEND, held);
}

#[test]
fn the_floor_in_force_is_the_higher_of_bootmeta_and_the_backend() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(7);
    assert!(floor::active());
    // Rolled-back or deleted BOOTMETA (0) does not lower the backend.
    for stored in [0, 1, 6] {
        assert_eq!(floor::lift(stored), 7, "stored {stored}");
    }
    assert_eq!(floor::lift(7), 7);
    assert_eq!(floor::lift(9), 9);
    // Reading the floor never reaches the hardware.
    assert_eq!(RAISES.load(Ordering::SeqCst), 0);
}

#[test]
fn a_failed_raise_leaves_the_floor_where_it_was_and_the_next_confirmation_retries() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(4);
    let fails = floor::raise_failures();
    FAIL.store(1, Ordering::SeqCst);
    floor::commit(6);
    assert_eq!(floor::raise_failures(), fails + 1);
    assert_eq!(HELD.load(Ordering::SeqCst), 4, "the hardware did not move");
    // Known floor unchanged: lift is still max(stored, 4).
    assert_eq!(floor::lift(0), 4);
    assert_eq!(floor::lift(6), 6);
    floor::commit(6);
    assert_eq!(HELD.load(Ordering::SeqCst), 6);
    assert_eq!(floor::raise_failures(), fails + 1);
    assert_eq!(floor::lift(0), 6);
}

#[test]
fn a_backend_that_is_ahead_is_never_lowered_by_a_stale_cache() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    setup(5);
    // Something else raised the hardware to 12 after the boot read 5.
    HELD.store(12, Ordering::SeqCst);
    floor::commit(8);
    assert_eq!(HELD.load(Ordering::SeqCst), 12);
    // The cache learned the real value from the answer.
    assert_eq!(floor::lift(0), 12);
}

static KEY_HELD: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// The backend's indexes are gone.
static KEY_GONE: AtomicBool = AtomicBool::new(false);

fn key_raise(i: usize, to: u32) -> Option<u32> {
    if KEY_GONE.load(Ordering::SeqCst) {
        return None;
    }
    RAISES.fetch_add(1, Ordering::SeqCst);
    Some(KEY_HELD[i].fetch_max(to, Ordering::SeqCst).max(to))
}

static KEYS: key_floor::KeyBackend = key_floor::KeyBackend { raise: key_raise, max: 64 };

/// Only an index that rises is sent; a value past the backend max does not fit. What a backend that is gone did not take is
/// sent once it is back. **Mutant** `key-floor-not-raised-again`: red.
#[test]
fn key_floors_rise_within_backend() {
    let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    RAISES.store(0, Ordering::SeqCst);
    for (k, v) in KEY_HELD.iter().zip([3, 1, 2]) {
        k.store(v, Ordering::SeqCst);
    }
    key_floor::install_keys(&KEYS, [3, 1, 2]);
    assert_eq!(key_floor::keys(), [3, 1, 2]);
    key_floor::commit_keys([2, 4, 2]);
    assert_eq!((key_floor::keys(), RAISES.load(Ordering::SeqCst)), ([3, 4, 2], 1), "only the module floor was sent");
    assert_eq!(KEY_HELD[1].load(Ordering::SeqCst), 4);
    assert!(key_floor::keys_fit([64, 64, 64]) && !key_floor::keys_fit([3, 65, 2]));
    KEY_GONE.store(true, Ordering::SeqCst);
    key_floor::commit_keys([5, 4, 6]);
    assert_eq!(key_floor::keys(), [3, 4, 2]);
    KEY_GONE.store(false, Ordering::SeqCst);
    key_floor::commit_keys_again();
    assert_eq!(key_floor::keys(), [5, 4, 6]);
}
