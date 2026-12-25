// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! In-kernel host for the INA219 (`INADRV.ELF`, `place = "kernel"`).
//! One sample per `1 / INA219_POLL_HZ`, locked to the clock. The configuration is sent again every period until the chip accepts it.

pub(crate) fn ina219_host_task(_: usize) {
    use crate::kprintln;
    use azos_drv_sensor::ina219::kernel_host::{KernelHost, SAMPLE_PERIOD_TICKS};
    use azos_time::now;
    let tid = azos_sched::current_task_tid();
    let Some((at, cal)) = crate::boot::sensors::power_monitor() else {
        kprintln!("[INA219] kernel host tid={}: no usable [sensor.NAME] row, not started", tid);
        return;
    };
    let mut host = KernelHost::new(at, cal);
    // Source marker the chip-logic lint checks (`tools/lint/chip_source_check.py`).
    kprintln!("[INA219] kernel host tid={}: {}", tid,
              core::str::from_utf8(azos_drv_sensor::ina219::SOURCE_MARKER).unwrap_or("?"));
    if host.sample(now(), tid) {
        kprintln!("[INA219] kernel host tid={}: chip configured, sampling", tid);
    } else {
        kprintln!("[INA219] kernel host tid={}: chip did not accept its configuration, retrying", tid);
    }
    let mut next = now() + SAMPLE_PERIOD_TICKS;
    loop {
        // A stale wake stamp can end the block early. Wait out the rest.
        while now() < next {
            azos_sched::task_block(azos_sched::WaitReason::Timer(next));
        }
        let t = now();
        host.sample(t, tid);
        next += SAMPLE_PERIOD_TICKS;
        // A long preemption leaves us behind. Catch the clock, and do not burst samples.
        if next <= t {
            next = t + SAMPLE_PERIOD_TICKS;
        }
    }
}
