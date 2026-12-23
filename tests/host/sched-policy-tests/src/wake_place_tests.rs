// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::wake_place::{fair_wake, Look};

const ONE: Look = Look::Fair(1024);

/// Places on `cpus` near `prev` (all of them), and says how many were looked at.
fn place(prev: usize, scan: usize, cpus: &[Look]) -> (Option<usize>, usize) {
    let mut looks = 0;
    let to = fair_wake(prev, cpus.len(), scan, |_| true, |c| {
        looks += 1;
        cpus[c]
    });
    (to, looks)
}

#[test]
fn idle_previous_wins() {
    assert_eq!(place(2, 8, &[Look::Idle; 4]), (Some(2), 1), "one look settles it");
}

#[test]
fn idle_search_starts_after_previous() {
    let cpus = [Look::Idle, ONE, ONE, Look::Idle];
    assert_eq!(place(1, 8, &cpus).0, Some(3), "CPU 0 is idle too, but farther on");
    assert_eq!(place(3, 8, &[Look::Idle, Look::Idle, ONE, ONE]).0, Some(0));
}

#[test]
fn busy_neighbours_keep_the_previous() {
    assert_eq!(place(2, 8, &[ONE; 4]).0, Some(2));
    assert_eq!(place(2, 8, &[ONE, ONE, Look::Fair(2048), ONE]).0, Some(3));
}

#[test]
fn looks_stop_at_the_bound() {
    let mut cpus = [ONE; 64];
    cpus[40] = Look::Idle;
    assert_eq!(place(0, 8, &cpus), (Some(0), 8));
    assert_eq!(place(36, 8, &cpus).0, Some(40));
    assert_eq!(place(0, 1, &cpus), (Some(0), 1));
}

#[test]
fn far_cpus_are_not_read() {
    let near = |c: usize| c / 4 == 1;
    let to = fair_wake(6, 16, 16, near, |c| {
        assert!(near(c), "CPU {c} shares no cache with the previous one");
        if c == 4 { Look::Idle } else { ONE }
    });
    assert_eq!(to, Some(4));
}

#[test]
fn real_time_cpus_are_refused() {
    assert_eq!(place(0, 4, &[Look::Band; 4]).0, None);
    assert_eq!(place(0, 4, &[Look::Band, Look::Band, Look::Fair(9000), Look::Band]).0, Some(2));
    assert_eq!(place(0, 2, &[Look::Band, Look::Band, Look::Idle, Look::Idle]).0, None, "the bound holds; the caller asks every CPU");
}

#[test]
fn offline_previous_is_replaced() {
    assert_eq!(place(7, 4, &[Look::Idle; 4]).0, Some(3));
    assert_eq!(place(0, 0, &[Look::Idle]).0, None);
    assert_eq!(place(0, 4, &[]).0, None);
}
