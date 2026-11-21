// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Task::ready_site` names the site that made a task ready and the hart it
//! ran on, for every hart below `NR_CPUS` (the field used to hold a hart in
//! four bits, so hart 16 read as hart 0).

use crate::task::{ready_site, Task};
use core::sync::atomic::Ordering;

const LAST: usize = azos_limits::NR_CPUS - 1;

#[test]
fn every_hart_survives_the_tag() {
    for hart in (0..=LAST).filter(|h| *h < 20 || *h >= LAST - 2) {
        let tag = ready_site::at(ready_site::WAKE, hart);
        assert_eq!(ready_site::hart(tag), hart);
        assert_eq!(ready_site::name(tag), "wake");
    }
}

#[test]
fn the_task_keeps_the_whole_tag() {
    // SAFETY: an all-zero `Task` is the empty slot the scheduler starts from.
    let t: Box<Task> = Box::new(unsafe { core::mem::zeroed() });
    t.ready_site.store(ready_site::at(ready_site::REBALANCE, LAST), Ordering::Relaxed);
    let tag = t.ready_site.load(Ordering::Relaxed);
    assert_eq!(ready_site::hart(tag), LAST);
    assert_eq!(ready_site::name(tag), "rebalance");
}
