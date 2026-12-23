// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Tasks of one Domain sleep and wake, then exit: once they are gone the count of ready or running tasks of the Domain is zero, and it and a walk of the pool agree
// on every slot. Canary `runnable-lost-leave`: a task that stops
// competing stays counted, so the walk and the count part.

use azos_sched::domain;
use azos_sched::scheduler::{domain_runnable, domain_runnable_drift};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

const TASKS: u32 = 3;
const NAPS: u32 = 4;

static GONE: AtomicU32 = AtomicU32::new(0);
static LEFT: AtomicUsize = AtomicUsize::new(usize::MAX);
static OK: AtomicU32 = AtomicU32::new(0);

fn napper(_: usize) {
    for _ in 0..NAPS {
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ / 1000));
    }
    GONE.fetch_add(1, Ordering::AcqRel);
    azos_sched::task_exit();
}

fn runner(cpu: usize) {
    let Some(key) = domain::create() else { return };
    for _ in 0..TASKS {
        let init = azos_sched::filter::TaskInit { domain: Some(key), ..Default::default() };
        if azos_sched::try_task_create_init("dom-nap", napper, 0, azos_sched::DEFAULT_PRIORITY, cpu as i8, init).is_none() {
            domain::leave(key);
            return;
        }
    }
    if crate::ktest::wait("the nappers never finished", || GONE.load(Ordering::Acquire) == TASKS).is_err() {
        domain::leave(key);
        return;
    }
    let settled = crate::ktest::wait("the count and a walk of the pool disagree", || {
        domain_runnable(key) == 0 && domain_runnable_drift() == 0
    });
    LEFT.store(domain_runnable(key) as usize, Ordering::Release);
    domain::leave(key);
    if settled.is_ok() {
        OK.store(1, Ordering::Release);
    }
}

azos_ktest::ktest_late! {
    fn domain_runnable_follows_the_pool() {
        for c in [&GONE, &OK] {
            c.store(0, Ordering::Release);
        }
        LEFT.store(usize::MAX, Ordering::Release);
        let cpu = {
            let _g = azos_sync::critical_section();
            azos_arch::Cpu::hart_id(&azos_arch::ARCH) as usize
        };
        crate::ktest::probe("dom-run", runner, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
        let left = LEFT.load(Ordering::Acquire);
        azos_records::kprintln!("# domain_runnable_follows_the_pool: hart {}: counted after the exits {}", cpu, left as isize);
        if left == usize::MAX {
            return Err("the Domain was not made, or a task was not created");
        }
        if OK.load(Ordering::Acquire) == 0 {
            return Err("the count and a walk of the pool still disagree after every task of the Domain exited");
        }
        Ok(())
    }
}
