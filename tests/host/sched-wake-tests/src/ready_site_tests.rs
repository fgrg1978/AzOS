// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A hart in four bits read hart 16 as hart 0. The tag holds every hart below `NR_CPUS`.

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

fn empty_task() -> Box<Task> {
    // SAFETY: an all-zero `Task` is the empty slot the scheduler starts from.
    Box::new(unsafe { core::mem::zeroed() })
}

#[test]
fn task_keeps_whole_tag() {
    let t = empty_task();
    t.ready_site.store(ready_site::at(ready_site::REBALANCE, LAST), Ordering::Relaxed);
    let tag = t.ready_site.load(Ordering::Relaxed);
    assert_eq!(ready_site::hart(tag), LAST);
    assert_eq!(ready_site::name(tag), "rebalance");
}

#[test]
fn placement_survives_context_save() {
    let mut task = empty_task();
    for cpu in 0..=LAST {
        task.set_last_cpu(cpu);
        assert_eq!(task.context.tp, cpu as crate::task::CtxReg);
        task.context.tp = u64::MAX;
        assert_eq!(task.last_cpu(), cpu);
    }
}
