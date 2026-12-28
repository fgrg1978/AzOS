// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How `ipc_fastpath_switches_directly_beside_a_reservation` judges a busy machine.

#[path = "../../../../kernel/src/smokes/hand_offs.rs"]
mod hand_offs;

use hand_offs::HandOffs;

const LEAST: u32 = 16;

fn judged(switched: u32, reserved: u32, queued: u32) -> Option<bool> {
    HandOffs { switched, reserved, queued }.verdict(LEAST).map(|v| v.is_ok())
}

#[test]
fn busy_hart_is_no_refusal() {
    assert_eq!(judged(31, 0, 0), Some(true));
    assert_eq!(judged(1, 0, 30), Some(true), "a waiting task was taken for a refusal");
    assert_eq!(judged(0, 0, 31), None, "an exchange that never found the hart free gave a verdict");
}

#[test]
fn reservation_refusal_is_told() {
    assert_eq!(judged(30, 1, 0), Some(false));
    assert_eq!(judged(0, 31, 0), Some(false));
}

#[test]
fn unexplained_fallback_is_told() {
    assert_eq!(judged(8, 0, 7), Some(false), "hand-offs refused for no known cause passed");
    assert_eq!(judged(0, 0, 0), Some(false));
}

#[test]
fn exchange_prefers_idle_hart() {
    let pick = |harts: &[(usize, bool)]| hand_offs::exchange_cpu(harts.iter().copied());
    assert_eq!(pick(&[(0, false), (2, true), (3, false)]), 2);
    assert_eq!(pick(&[(0, true), (2, false)]), 0);
    assert_eq!(pick(&[(0, true), (2, true)]), 2);
    assert_eq!(pick(&[(0, false)]), 0);
}
