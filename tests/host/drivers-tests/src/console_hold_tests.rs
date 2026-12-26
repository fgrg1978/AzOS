// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The UART lock, and who stops waiting for it after a panic.

use crate::console_hold::{take, wait};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};

/// One hart or many: a trap inside a hold sees the lock taken, and the release frees it.
#[test]
fn trap_inside_a_hold_finds_it_taken() {
    for shared in [false, true] {
        let lock = AtomicBool::new(false);
        assert!(take(&lock, shared));
        assert!(!take(&lock, shared), "shared: {shared}");
        lock.store(false, Ordering::Release);
        assert!(take(&lock, shared));
    }
}

/// The code a panic interrupted never releases: one try, and no turn, which stops the kernel while one hart runs.
#[test]
fn no_wait_after_a_panic() {
    for shared in [false, true] {
        let lock = AtomicBool::new(true);
        assert!(!wait(|| take(&lock, shared), || true, || panic!("waited for the interrupted holder")));
        lock.store(false, Ordering::Release);
        assert!(wait(|| take(&lock, shared), || true, || panic!("waited for a free lock")));
    }
}

/// Without a panic the holder is waited for, and a panic during the wait ends it.
#[test]
fn live_holder_is_waited_for() {
    let lock = AtomicBool::new(true);
    let turns = Cell::new(0);
    let release_at_3 = || {
        turns.set(turns.get() + 1);
        if turns.get() == 3 {
            lock.store(false, Ordering::Release);
        }
    };
    assert!(wait(|| take(&lock, true), || false, release_at_3));
    assert_eq!(turns.get(), 3);

    turns.set(0);
    assert!(!wait(|| take(&lock, true), || turns.get() == 2, || turns.set(turns.get() + 1)));
}

/// `uart.rs` needs the device, so its two paths a panic reaches are checked in the source.
#[test]
fn panic_paths_never_acquire() {
    for (src, from, to) in [
        (include_str!("../../../../crates/drivers/console/src/uart_console.rs"), "        wait_panic_owner();", "\n    }\n"),
        (include_str!("../../../../crates/drivers/console/src/uart.rs"), "pub fn console_flush_for_reboot() {", "\n}\n"),
    ] {
        assert_eq!(src.matches(from).count(), 1, "{from}");
        let body = src.split_once(from).and_then(|(_, rest)| rest.split_once(to)).expect(from).0;
        assert!(body.contains("= acquire_unless_panicked();"), "{from}");
        assert!(!body.contains(" acquire()") && !body.contains("(acquire()"), "{from}");
    }
}
