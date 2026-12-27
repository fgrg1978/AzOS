// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A ktest that needs a wheel to move, in a boot whose own guards stopped it: a start with a disk that mounts no volume is latched and is a skip the gate takes only from a row that put that disk there; a host that takes a CPU away for longer than a bound is a skip whose evidence the gate looks for in the log, a loop or an op that was late on its own is a failure.

use azos_actuation::{estop, held, held_on_stopped_cpu, kind::KIND_MOTOR};

/// With one CPU, or under `-icount`, the clock is the emulator's own: no host takes time from it.
fn host_can_stop_a_cpu() -> bool {
    !canary!("wake-ipi-virtual-time") && (0..azos_percpu::nr_cpu_ids()).filter(|&c| azos_percpu::cpu_online(c)).count() > 1
}

/// The e-stop is not one that the liveness guard took, nor the one a start without its volume begins with. A latch from any other source is the caller's to judge.
pub(crate) fn machine_is_free() -> Result<(), &'static str> {
    if !estop::estop_is_active() {
        return Ok(());
    }
    match estop::last_stall().filter(|s| s.latched) {
        Some(s) if s.cpu_stood_still() && host_can_stop_a_cpu() => azos_ktest::skip!("the host stopped a CPU: the liveness guard latched past ESTOP_STALL_GROUND_MS"),
        Some(_) => Err("the liveness guard stopped the machine, and no host stopped a CPU (the [SAFETY] line above)"),
        None if crate::boot::latched_for_no_volume() => azos_ktest::skip!("the start is latched: its disk mounts no volume"),
        None => Ok(()),
    }
}

/// [`machine_is_free`], and no missed deadline holds `wheel`.
pub(crate) fn wheel_is_free(wheel: u32) -> Result<(), &'static str> {
    machine_is_free()?;
    if !held(KIND_MOTOR, wheel) {
        return Ok(());
    }
    if held_on_stopped_cpu(KIND_MOTOR, wheel) && host_can_stop_a_cpu() {
        return azos_ktest::skip!("the host stopped a CPU: an op missed its deadline and the wheel is held");
    }
    Err("the wheel is held: an op missed its deadline, and no host stopped its CPU (the [SAFETY] line above)")
}
