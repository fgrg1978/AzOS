// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// Every CPU id this build can run keeps a record of its comparator, or a timed
// sleeper and an RT enforcement instant never move it there. Only a row of more
// than 16 CPUs (`ktest 17 cpus`) reaches the old limit. Late. Canary
// `timer-record-16` in that row: `not ok`.

use core::sync::atomic::{AtomicU32, Ordering};

const NOT_RUN: u32 = 0;
const RECORDED: u32 = 1;
const NO_RECORD: u32 = 2;
static GOT: AtomicU32 = AtomicU32::new(NOT_RUN);

fn on_last_cpu(_: usize) {
    let armed = azos_drv_sys::timebase::programmed() != azos_drv_sys::timer_arm::NOT_ARMED;
    GOT.store(if armed { RECORDED } else { NO_RECORD }, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn timer_record_on_the_last_cpu() {
        let last = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("timer-rec", on_last_cpu, 0, 16, last as i8);
        crate::ktest::wait("the task on the last CPU never ran", || GOT.load(Ordering::Acquire) != NOT_RUN)?;
        if GOT.load(Ordering::Acquire) != RECORDED {
            return Err("the last CPU's comparator is not recorded");
        }
        Ok(())
    }
}
