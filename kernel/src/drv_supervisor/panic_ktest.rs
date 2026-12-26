// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The supervisor task panics and the panic is contained: another supervisor is made, and it starts a driver that fails after that.
//! The driver is a host task of the test's own. Its entry leaves the table before it ends, so nothing starts it again.
//! Canary (runtime): `canary=supervisor-end-unseen`, the supervisor's end is not known for its own, and nobody takes its place.

use super::{poke, start_kernel_host, STARTED, SUP_TID};
use azos_abi::exit_note::code::FAULT_KERNEL;
use azos_common::panic_policy::{contained_count, last_contained_tid};
use azos_sched::supervisor::{sup_find_image, sup_retire};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const DRIVER: &str = "ktest-driver";

static PANIC: AtomicBool = AtomicBool::new(false);
/// The driver's task, the last one that started.
static SERVING: AtomicU32 = AtomicU32::new(0);
/// The driver's task that is to fail.
static FAIL: AtomicU32 = AtomicU32::new(0);
static STOP: AtomicBool = AtomicBool::new(false);

/// Called by the supervisor task before it looks for work: panics if the test asked for it, once.
pub(super) fn panic_if_asked() {
    if PANIC.swap(false, Ordering::AcqRel) {
        if canary!("supervisor-end-unseen") {
            SUP_TID.store(0, Ordering::Release);
        }
        panic!("asked for by supervisor_panic_restarts_driver");
    }
}

fn driver(_: usize) {
    let me = azos_sched::current_task_tid();
    SERVING.store(me, Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        if FAIL.load(Ordering::Acquire) == me {
            azos_sched::task_exit_with_code(FAULT_KERNEL);
        }
        azos_syscall::sleep::sleep_ms(10);
    }
}

fn gone(tid: u32) -> bool {
    azos_sched::idx_for_tid(tid).is_none()
}

/// The driver of the table entry: the entry forgets it. `false` while a restart is due.
fn retired() -> bool {
    match sup_find_image(DRIVER.as_bytes()) {
        None => true,
        Some((_, e)) => e.tid != 0 && sup_retire(e.tid),
    }
}

/// The machine has a supervisor and no driver of the test's, whichever way the test ends.
struct Clean;

impl Drop for Clean {
    fn drop(&mut self) {
        PANIC.store(false, Ordering::Release);
        if SUP_TID.load(Ordering::Acquire) == 0 {
            STARTED.store(false, Ordering::Release);
            super::start();
        }
        crate::ktest::until(retired);
        STOP.store(true, Ordering::Release);
        crate::ktest::until(|| gone(SERVING.load(Ordering::Acquire)));
    }
}

azos_ktest::ktest_late! {
    fn supervisor_panic_restarts_driver() {
        if !azos_limits::PANIC_POLICY_CONTAIN {
            return azos_ktest::skip!("needs PANIC_POLICY_CONTAIN: the `ktest supervisor panic` rows");
        }
        let first = start_kernel_host(DRIVER, driver, azos_sched::DEFAULT_PRIORITY).ok_or("no room for the driver")?;
        let _clean = Clean;
        crate::ktest::wait("the driver never ran", || SERVING.load(Ordering::Acquire) == first)?;
        if sup_find_image(DRIVER.as_bytes()).is_none() {
            return Err("the driver is not supervised");
        }
        crate::ktest::wait("there is no supervisor task", || SUP_TID.load(Ordering::Acquire) != 0)?;
        let dead = SUP_TID.load(Ordering::Acquire);
        let before = contained_count();

        PANIC.store(true, Ordering::Release);
        poke();
        crate::ktest::wait("the supervisor's panic was not contained", || contained_count() != before && last_contained_tid() == dead)?;
        crate::ktest::wait("the supervisor that panicked never ended", || gone(dead))?;
        crate::ktest::wait("no other supervisor was made", || ![0, dead].contains(&SUP_TID.load(Ordering::Acquire)))?;

        FAIL.store(first, Ordering::Release);
        crate::ktest::wait("the driver that failed never ended", || gone(first))?;
        crate::ktest::wait("the new supervisor did not start the driver again", || {
            let now = SERVING.load(Ordering::Acquire);
            now != first && sup_find_image(DRIVER.as_bytes()).is_some_and(|(_, e)| (e.tid, e.restarts) == (now, 1))
        })
    }
}
