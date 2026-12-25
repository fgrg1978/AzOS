// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The I2C controllers' service task, on a robot board whose controller is polled.

use crate::*;

/// Polls DesignWare and K1 until the controller interrupt is wired. It sleeps, so it stays out of the real-time band.
pub(crate) fn i2c_service_task(_: usize) {
    use azos_time::{freq, now};
    I2C_SVC_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    kprintln!("[I2C] service task started (board validation pending)");
    loop {
        let t = now();
        let mut busy = false;
        for bus in 0..azos_drv_bus::i2c::I2C_BUS_COUNT as u8 {
            busy |= azos_drv_bus::i2c::i2c_service(bus, t);
        }
        let wait = if busy {
            freq() * azos_limits::I2C_SERVICE_POLL_US as u64 / 1_000_000
        } else {
            freq() // a missed wake waits no longer than this
        };
        azos_sched::task_block(azos_sched::WaitReason::Timer(now() + wait.max(1)));
    }
}

static I2C_SVC_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Set once. A submit calls it. Installed when `i2c-svc` is created, before the seal.
pub(crate) fn install_i2c_service_kick() {
    azos_drv_bus::i2c::set_service_kick(i2c_service_kick);
}

fn i2c_service_kick() {
    let tid = I2C_SVC_TID.load(Ordering::Acquire);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(
            tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}
