// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The cell of the one AHCI controller: a controller is published only once its bind took it, and a refused one is dropped by
//! its own bind, so no interrupt arm ever holds a controller that is dropped.

use super::ahci::{bind_published, published, Slot};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};

static DROPS: AtomicUsize = AtomicUsize::new(0);

struct Rows(u32);

impl Drop for Rows {
    fn drop(&mut self) {
        DROPS.fetch_add(1, SeqCst);
    }
}

/// The order of an attach whose bind fails while an interrupt arm reads the cell, then an attach that binds. The arm, run inside
/// the bind as an MSI on another CPU would, finds nothing while the bind may still refuse; the refused controller is torn down
/// and dropped before its attach answers; the next one goes into the empty cell and is the one the arm reads. Canary
/// `ahci-up-before-bind-canary`: published before the bind, the arm holds the first controller when its bind drops it.
#[test]
fn a_refused_controller_is_never_seen_by_the_interrupt_arm_and_is_dropped_by_its_bind() {
    static CELL: Slot<Rows> = Slot::new();
    static UP: AtomicBool = AtomicBool::new(false);
    let held_by_arm = AtomicU32::new(0);
    let torn = AtomicU32::new(0);
    let arm = || {
        if let Some(r) = published(&CELL, &UP) {
            held_by_arm.store(r.0, SeqCst);
        }
    };
    let teardown = |r: &Rows| torn.store(r.0, SeqCst);

    // SAFETY: this test is the only writer, and the refusing bind keeps nothing.
    let first = unsafe {
        bind_published(&CELL, &UP, Rows(1), |_| {
            arm();
            false
        }, teardown)
    };
    let after_first = (DROPS.load(SeqCst), torn.load(SeqCst), UP.load(SeqCst));
    assert!(!first, "a refused bind answered that it was taken");
    assert_eq!(held_by_arm.load(SeqCst), 0, "the interrupt arm held a controller its bind refused and dropped");
    assert_eq!(after_first, (1, 1, false), "the refused controller was not torn down and dropped before its attach answered");

    // SAFETY: as above; this bind takes the reference.
    let second = unsafe { bind_published(&CELL, &UP, Rows(2), |_| true, teardown) };
    arm();
    assert!(second, "the next attach found the cell taken");
    let read = (held_by_arm.load(SeqCst), DROPS.load(SeqCst), torn.load(SeqCst));
    assert_eq!(read, (2, 1, 1), "the bound controller is not the one read, or was dropped");

    // SAFETY: as above.
    let third = unsafe { bind_published(&CELL, &UP, Rows(3), |_| true, teardown) };
    assert!(!third, "a published controller was written over");
    assert_eq!((DROPS.load(SeqCst), torn.load(SeqCst)), (2, 3), "a controller refused by a full cell was not torn down and dropped");
    assert_eq!(published(&CELL, &UP).map(|r| r.0), Some(2), "the controller in force changed");
}
