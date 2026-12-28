// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Edges latch the e-stop from the task, not the handler: stop hooks take locks an interrupt must not wait on.
//! The re-check covers a press already down at arm, a pin with no routed line, and a pin named after boot. The debounce window only filters a bouncing release.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_actuation::logger;
use azos_actuation::estop::Held;
use azos_drv_gpio::debounce::Switch;
use azos_drv_gpio::gpio::{self, EdgeMode};
use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};
use azos_ext_api::{BootHook, EnableLine, Manifest, API_LEVEL};

/// No effect of its own. A press latches the e-stop, which stops every provider.
pub static KILL_SWITCH: Manifest = Manifest {
    name: "kill-switch",
    api_level: API_LEVEL,
    providers: &[],
    hooks: &[BootHook::ConfigLoaded(report_config), BootHook::Tasks(create_task)],
};

/// Pin the task to this CPU when the GPIO line routes here, so the edge wake is local. Otherwise it is placed like any task (`gpio_inject` in simulation).
fn create_task(enable_line: EnableLine) {
    gpio::set_edge_waker(edge_wake);
    let line = gpio::gpio_irq_route(enable_line);
    let hart = match line {
        Some(_) => azos_sched::smp::current_cpu_id() as i8,
        None => -1,
    };
    let idx = azos_sched::task_create_affinity(
        "kill-switch", kill_switch_task, 0,
        azos_limits::KILL_SWITCH_PRIORITY as u32, hart);
    // In the safety path: exempt from the RT band budget, as the watchdog.
    azos_sched::rt::exempt_from_band_cap(idx);
    match line {
        Some(l) => kprintln!("[SCHED] Created kill-switch task (prio {}, GPIO edges on line {}) [CPU {}]",
            azos_limits::KILL_SWITCH_PRIORITY, l, hart),
        None => kprintln!("[SCHED] Created kill-switch task (prio {}, no GPIO interrupt line)",
            azos_limits::KILL_SWITCH_PRIORITY),
    }
}

fn report_config() {
    // 255 is the "no switch" sentinel. Any other out-of-range pin is recorded: a boot line scrolls away.
    let p = azos_config::CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed);
    if p < 64 {
        kprintln!("[SAFETY] kill switch armed on GPIO {}", p);
    } else if p == 255 {
        azos_records::kwarn!("[SAFETY] kill switch NOT armed — no estop_gpio_pin configured");
    } else {
        azos_records::kwarn!("[SAFETY] kill switch NOT armed — estop_gpio_pin={} is out of range (0-63)", p);
        logger::log_safety_violation(
            logger::SAFETY_ESTOP_PIN_INVALID,
            0, p);
    }
}

/// The task's id, for [`edge_wake`]; 0 until it runs.
static TID: AtomicU32 = AtomicU32::new(0);

/// Interrupt context: wake the task's timer sleep. False until the task has published its tid, so an edge before the first sleep is not lost.
fn edge_wake() -> bool {
    match TID.load(Ordering::Acquire) {
        0 => false,
        tid => azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_))),
    }
}

struct Armed {
    pin: u32,
    mode: EdgeMode,
    switch: Switch,
}

fn arm(pin: u32) -> Option<Armed> {
    if pin as usize >= gpio::GPIO_MAX_PINS {
        return None;
    }
    let key = gpio::gpio_key(pin);
    let (active_low, debounce_ms) = match key {
        Some(k) => (k.active_low, k.debounce_ms),
        None => (true, gpio::GPIO_KEYS_DEBOUNCE_MS_DEFAULT),
    };
    let Some(mode) = gpio::gpio_edge_arm(pin) else {
        azos_records::kerr!("[KILLSW] GPIO {} cannot be armed (no controller, or not an input): the kill switch is NOT read", pin);
        return None;
    };
    kprintln!("[KILLSW] armed on GPIO {}: active-{}, debounce {} ms ({}), edges {}",
        pin, if active_low { "low" } else { "high" }, debounce_ms,
        if key.is_some() { "device tree" } else { "no tree description: defaults" },
        match mode {
            EdgeMode::Interrupt => "by interrupt",
            EdgeMode::Polled => "NOT by interrupt (the controller's line is not routed): polled",
        });
    Some(Armed {
        pin,
        mode,
        switch: Switch::new(active_low, debounce_ms as u64 * (TIMER_FREQ / 1000)),
    })
}

const _: () = assert!(azos_config::ESTOP_GPIO_PIN_MAX as usize == gpio::GPIO_MAX_PINS - 1, "CONFIG.INI admits a stop pin the board does not have");

/// A stop button that was set and that nothing reads is not the same as none: the machine does not move until an operator releases it knowing so.
fn stop_for_unread_pin(pin: u32) {
    use azos_actuation::{estop, fault_stop};
    let fault = fault_stop::Fault { source: estop::ESTOP_ACTION_STOP_SETTING, detail: estop::STOP_SETTING_PIN_UNREAD, durable: true };
    if fault_stop::stop(fault).is_new() {
        azos_records::kerr!("[KILLSW] estop_gpio_pin={} is set and nothing reads it: E-STOP LATCHED", pin);
    }
}

fn kill_switch_task(_: usize) {
    TID.store(azos_sync::waitqueue::caller_tid(), Ordering::Release);
    let recheck = TIMER_FREQ * azos_limits::KILL_SWITCH_RECHECK_MS as u64 / 1000;
    let mut armed: Option<Armed> = None;
    // Last pin asked for, armed or refused. A refusal is not retried until config names another.
    let mut asked: Option<u32> = None;
    let mut kept: Option<u32> = None;
    let mut edges_seen = gpio::gpio_edge_stamp().1;
    loop {
        azos_sched::rt::stop_turn();
        let pin = azos_actuation::estop_pin::wanted(
            azos_config::CFG_ESTOP_GPIO_PIN.load(Ordering::Relaxed), kept, azos_actuation::fault_stop::live());
        if asked != Some(pin) {
            if let Some(old) = armed.take() {
                gpio::gpio_edge_disarm(old.pin);
            }
            armed = arm(pin);
            azos_actuation::estop::set_stop_pin_read(armed.is_some());
            kept = armed.as_ref().map(|a| a.pin).or(kept);
            asked = Some(pin);
            if armed.is_none() && pin != azos_actuation::estop_pin::NO_PIN {
                stop_for_unread_pin(pin);
            }
        }
        let mut deadline = now().saturating_add(recheck);
        if let Some(a) = armed.as_mut() {
            let level = gpio::gpio_read(a.pin);
            let t = now();
            let _ = a.switch.sample(t, level);
            // Not cleared when the pin is released: an operator decides when it is safe. A press, or a release while it is still down, arms the latch again.
            if let Some(fresh) = Held::KillSwitch.stop(a.switch.pressed(), a.pin) {
                let latched = now();
                azos_records::kwarn!("[KILLSW] GPIO ESTOP (pin {}) — motors stopped, envelope latched", a.pin);
                // Latency from the controller's interrupt to the latch, when this pass was woken by an edge (the 1 ms target).
                let (stamp, n) = gpio::gpio_edge_stamp();
                if n != edges_seen && stamp <= t {
                    kprintln!("[KILLSW] edge to latch {} us (pin {})",
                        latched.saturating_sub(stamp) * 1_000_000 / TIMER_FREQ, a.pin);
                }
                // Source 2 is the physical switch. Durable, and written after the stop.
                if fresh {
                    let _ = logger::log_safety_violation_durable(
                        logger::SAFETY_ESTOP, Held::KillSwitch.action(), a.pin);
                }
            }
            edges_seen = gpio::gpio_edge_stamp().1;
            if let Some(d) = a.switch.deadline() {
                deadline = deadline.min(d);
            }
            // One edge armed per pass, so a chattering line cannot storm the handler.
            if a.mode == EdgeMode::Interrupt {
                gpio::gpio_edge_rearm(a.pin);
            }
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(deadline));
    }
}
