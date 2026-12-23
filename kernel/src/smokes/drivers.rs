// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The e-stop GPIO smoke.

use crate::*;

/// Active-low, and a simulated pin reads 0. Drive it high before storing the number, or the e-stop latches at arm.
#[cfg(feature = "estop-gpio-smoke")]
pub(crate) fn estop_gpio_smoke_task(_arg: usize) {
    use azos_drv_gpio::gpio::{gpio_inject, gpio_set_direction, GpioDir};
    const PIN: u32 = 30; // 0-3 are the two H-bridges, 13-15 the sensor-bus flags, 22 and 0 the ring-3 GPIO caps.

    gpio_set_direction(PIN, GpioDir::Input);
    gpio_inject(PIN, true);
    azos_config::CFG_ESTOP_GPIO_PIN.store(PIN, Ordering::Relaxed);
    kprintln!("[ESTOPGPIO] kill switch armed on pin {} (released)", PIN);

    // Timer ticks follow the guest clock. The press still happens at the 40 s ceiling if the wheels never turn.
    use azos_time::{now, TIMER_FREQ};
    let ceiling = now() + 40 * TIMER_FREQ;
    let mut driving_since: Option<u64> = None;
    loop {
        azos_sched::task_yield();
        let t = now();
        let cmd = azos_robot::motor_cmd_read();
        let fresh = azos_robot::motor_cmd_age_ticks() < TIMER_FREQ / 2;
        if fresh && (cmd.speed_l != 0 || cmd.speed_r != 0) {
            let since = *driving_since.get_or_insert(t);
            if t.saturating_sub(since) >= 2 * TIMER_FREQ { break; }
        } else {
            driving_since = None;
        }
        if t >= ceiling { break; }
    }

    kprintln!("[ESTOPGPIO] pressing the kill switch");
    gpio_inject(PIN, false);

    // Stay up so the latch record can reach the disk and the scenario can see whether anything drives afterwards.
    let end = now() + 8 * TIMER_FREQ;
    while now() < end { azos_sched::task_yield(); }
    let (durable, lost, pending) = azos_actuation::logger::logger_latch_stats();
    let a = azos_actuation::logger::logger_analytics();
    kprintln!("[ESTOPGPIO] recorder: latch durable={} lost={} pending={} flusher passes={} dropped={} flush_errors={}",
        durable, lost, pending, azos_actuation::logger::logger_flusher_passes(),
        a.events_dropped, a.flush_errors);
    kprintln!("[ESTOPGPIO] DONE");
}
