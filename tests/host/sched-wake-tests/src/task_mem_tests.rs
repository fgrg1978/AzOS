// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::task::TaskMem;
use core::sync::atomic::Ordering::Relaxed;

#[test]
fn build_frames_drain_once() {
    let mem = TaskMem::new();
    mem.account_pt_frame(true);
    assert_eq!(mem.take_pt_build(), 0);

    mem.account_pt_frame(false);
    mem.account_pt_frame(false);
    mem.account_pt_frame(true);
    assert_eq!(mem.take_pt_build(), 1);
    assert_eq!(mem.take_pt_build(), 0);

    mem.pt_build.store(u32::MAX, Relaxed);
    mem.account_pt_frame(false);
    assert_eq!(mem.take_pt_build(), u32::MAX);
}

#[test]
fn fault_saturation_and_slot_reuse() {
    let mem = TaskMem::new();
    mem.record_fault();
    assert_eq!(mem.faults.load(Relaxed), 1);
    mem.faults.store(u32::MAX, Relaxed);
    mem.record_fault();
    assert_eq!(mem.faults.load(Relaxed), u32::MAX);

    mem.account_pt_frame(false);
    mem.row.store(7, Relaxed);
    mem.reset();
    assert_eq!(mem.faults.load(Relaxed), 0);
    assert_eq!(mem.take_pt_build(), 0);
    assert_eq!(mem.row.load(Relaxed), 0);
}
