// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `rt-panic-canary`: a non-safety task panics on hart 0, where rt-motor and flight-ctrl run.
//! Built for a drone, the one type that arms. Under contain, the observer checks one isolation and both loops, then a landing with the motors on. Otherwise every hart halts and the rows read the handler's line.
//! `rt-panic-canary-safety`: rt-motor panics holding no lock. The policy never contains it. With the latch kept the motor write is refused (`rc=-1 applied=none`) and the ESC stays disarmed.
//! `rt-panic-canary-spin`: the culprit panics holding a `SpinLock` taken with `lock()`, not `lock_irqsave()`.
//! `lock_irqsave()` would also fail the interrupts-on check, so removing the depth check would not change the outcome and the row would stop being that check's canary.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};

/// The control hart: rt-motor and flight-ctrl are pinned here.
const CULPRIT_HART: i8 = 0;
const OBSERVER_HART: i8 = 1;
const SETTLE_MS: u64 = 2000;
const WINDOW_MS: u64 = 500;
const CONTAIN_WAIT_MS: u64 = 2000;
/// How long the landing is watched: nothing may cut the motors.
const LAND_WATCH_MS: u64 = 2000;
/// Heartbeat still longer than this fails. rt-motor's period is 1 ms, the slack is TCG jitter, and a halted hart 0 is still for the whole window.
const HB_STILL_MAX_US: u64 = 50_000;

/// `rt-panic-canary-safety`: how long the observer waits for the latch.
#[cfg(feature = "rt-panic-canary-safety")]
const LATCH_WAIT_MS: u64 = 2000;
/// `rt-panic-canary-safety`: time for the handler's banner and trace dump before the observer's line.
#[cfg(feature = "rt-panic-canary-safety")]
const LATCH_SETTLE_MS: u64 = 1000;

static CULPRIT_TID: AtomicU32 = AtomicU32::new(0);

static SPIN: azos_sync::SpinLock<u32> = azos_sync::SpinLock::new(0);

fn ms(n: u64) -> u64 {
    n * (TIMER_FREQ / 1000)
}

fn sleep_until(deadline: u64) {
    while now() < deadline {
        azos_sched::task_block(azos_sched::WaitReason::Timer(deadline));
    }
}

pub fn spawn() {
    azos_sched::task_create_affinity("rt7-observer", observer_task, 0,
        azos_sched::DEFAULT_PRIORITY, OBSERVER_HART);
    kprintln!("[RT7-SMOKE] observer created on hart {}; policy={}", OBSERVER_HART,
        if azos_limits::PANIC_POLICY_CONTAIN { "contain" } else { "reset" });
}

fn culprit_task(_: usize) {
    CULPRIT_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    #[cfg(feature = "rt-panic-canary-spin")]
    {
        let g = SPIN.lock();
        kprintln!("[RT7-SMOKE] culprit tid={} panicking with a SpinLock held",
            azos_sched::current_task_tid());
        if *g == 0 {
            panic!("rt-panic-canary: deliberate panic with a SpinLock held");
        }
    }
    #[cfg(not(feature = "rt-panic-canary-spin"))]
    {
        let _ = &SPIN;
        kprintln!("[RT7-SMOKE] culprit tid={} panicking (no lock held)",
            azos_sched::current_task_tid());
        panic!("rt-panic-canary: deliberate panic in a non-safety kernel task");
    }
}

/// `(heartbeat, flight ticks, elapsed ms)`. Elapsed is measured: a late wake against the nominal window looks like the loops ran too fast, then lost their period.
fn window(start: u64) -> (u32, u32, u64) {
    let hb0 = azos_actuation::watchdog::control_heartbeat();
    let ft0 = azos_safety_core::flight_ctrl::flight_ticks();
    let t0 = now();
    sleep_until(start + ms(WINDOW_MS));
    let hb = azos_actuation::watchdog::control_heartbeat().wrapping_sub(hb0);
    let ft = azos_safety_core::flight_ctrl::flight_ticks().wrapping_sub(ft0);
    (hb, ft, ((now() - t0) / ms(1)).max(1))
}

/// Raise the throttle stick. On the ground a contained panic disarms the drone instead of landing it.
fn take_off() -> bool {
    let Some((mut channels, _)) = azos_robot_drivers::rc::rc_read() else { return false };
    channels[azos_flight::RC_CH_THROTTLE] = 1500;
    azos_robot_drivers::rc::rc_set_channels(&channels);
    let end = now() + ms(1000);
    while !azos_flight::is_airborne() && now() < end {
        sleep_until(now() + ms(5));
    }
    azos_flight::is_airborne()
}

fn observer_task(_: usize) {
    sleep_until(now() + ms(SETTLE_MS));
    // No receiver here (the image may not carry the RC input): the simulated one is this smoke's own way to a link that arms.
    #[cfg(not(any(feature = "starfive", feature = "spacemit", feature = "rpi5")))]
    azos_robot_drivers::rc::rc_init(azos_robot_drivers::rc::RcMode::Simulated);
    // ESCs before the controller: its next tick treats an unarmed ESC's refusal as the Disarm failsafe.
    let armed = match super::wire_the_stop_pin().and_then(|()| super::wheels_off_the_esc_channels()) {
        Ok(()) => {
            azos_robot_drivers::esc::esc_arm() && azos_flight::flight_arm() && take_off()
        }
        Err(why) => {
            kprintln!("[RT7-SMOKE] setup: {}", why);
            false
        }
    };
    kprintln!("[RT7-SMOKE] flight controller armed: {}", armed);

    let (hb_before, ft_before, el_before) = window(now());
    kprintln!("[RT7-SMOKE] before: heartbeat +{} flight ticks +{} in {} ms",
        hb_before, ft_before, el_before);

    #[cfg(feature = "rt-panic-canary-safety")]
    latch_check();

    let contained0 = azos_common::panic_policy::contained_count();
    #[cfg(feature = "lat-trace")]
    azos_arch::lat_hook::lat::reset();
    azos_sched::task_create_affinity("rt7-culprit", culprit_task, 0,
        azos_sched::DEFAULT_PRIORITY, CULPRIT_HART);

    // From the culprit's exit, not its spawn. The handler parks it only after the CRASH.LOG append, which shares the UART and the hart, and a window from spawn closed before a stall at the end of that path.
    let t_spawn = now();
    let mut last_hb = azos_actuation::watchdog::control_heartbeat();
    let mut last_adv = t_spawn;
    let mut still_max = 0u64;
    let end = t_spawn + ms(CONTAIN_WAIT_MS);
    let mut gone_at: Option<u64> = None;
    let mut tid = 0;
    // A stand-still that lines up with the observer's own late wake stopped both harts, not hart 0 alone.
    let (mut still_at, mut late_max, mut late_at) = (0u64, 0u64, 0u64);
    loop {
        let target = now() + ms(1);
        sleep_until(target);
        let t = now();
        if t - target > late_max {
            late_max = t - target;
            late_at = t - t_spawn;
        }
        let hb = azos_actuation::watchdog::control_heartbeat();
        if hb != last_hb {
            last_hb = hb;
            last_adv = t;
        }
        if t - last_adv > still_max {
            still_max = t - last_adv;
            still_at = t - t_spawn;
        }
        if tid == 0 {
            tid = CULPRIT_TID.load(Ordering::Acquire);
        }
        if gone_at.is_none() && tid != 0 && azos_sched::idx_for_tid(tid).is_none() {
            gone_at = Some(t);
        }
        match gone_at {
            Some(g) if t.wrapping_sub(g) >= ms(WINDOW_MS) => break,
            None if t >= end => break,
            _ => {}
        }
    }
    let still_us = still_max * 1_000_000 / TIMER_FREQ;
    let isolations = azos_common::panic_policy::contained_count().wrapping_sub(contained0);
    let culprit_gone = tid != 0 && azos_sched::idx_for_tid(tid).is_none();
    let panicked = azos_common::is_panicked();
    kprintln!("[RT7-SMOKE] isolations={} culprit tid={} gone={} global_panic={} \
               heartbeat still max {} us", isolations, tid, culprit_gone, panicked, still_us);
    // Print only (VW): did a remote wake take the deferred path?
    let (deferred, drained, stale) = azos_sched::scheduler::remote_wake_counts();
    kprintln!("[RT7-SMOKE] remote wakes deferred={} drained={} stale={} (defer={})",
        deferred, drained, stale, azos_limits::SCHED_REMOTE_WAKE_DEFER);
    kprintln!("[RT7-SMOKE] still max ends at +{} ms; observer late max {} us at +{} ms; culprit gone at +{} ms",
        still_at / ms(1), late_max * 1_000_000 / TIMER_FREQ, late_at / ms(1),
        gone_at.map(|g| (g - t_spawn) / ms(1)).unwrap_or(u64::MAX));

    #[cfg(feature = "lat-trace")]
    crate::lat_trace::print_summary("rt7", 6);
    let (hb_after, ft_after, el_after) = window(now());
    kprintln!("[RT7-SMOKE] after: heartbeat +{} flight ticks +{} in {} ms",
        hb_after, ft_after, el_after);

    let land_end = now() + ms(LAND_WATCH_MS);
    let mut landing_seen = false;
    while now() < land_end {
        landing_seen |= azos_flight::flight_mode() == azos_flight::FlightMode::Land;
        sleep_until(now() + ms(10));
    }
    let motors_on = azos_flight::is_armed() && azos_robot_drivers::esc::esc_is_armed();
    kprintln!("[RT7-SMOKE] flight: Land seen={} motors on={}", landing_seen, motors_on);

    // Half the pre-panic rate, over measured elapsed time: the loops keep their period, not merely that they advance.
    let slower = |a: u32, ea: u64, b: u32, eb: u64| (a as u64) * eb * 2 < (b as u64) * ea;
    let why = if isolations != 1 {
        "isolations != 1"
    } else if !culprit_gone {
        "culprit still has a slot"
    } else if panicked {
        "global panic flag set"
    } else if still_us > HB_STILL_MAX_US {
        "heartbeat stood still too long"
    } else if slower(hb_after, el_after, hb_before, el_before) || hb_after == 0 {
        "rt-motor lost its period"
    } else if slower(ft_after, el_after, ft_before, el_before) || ft_after == 0 {
        "flight-ctrl lost its period"
    } else if !armed || !landing_seen || !motors_on {
        "no landing with the motors on"
    } else {
        ""
    };
    if why.is_empty() {
        kprintln!("[RT7-SMOKE] PASS");
    } else {
        kprintln!("[RT7-SMOKE] FAIL {}", why);
    }
}

/// `rt-panic-canary-safety`: read the latch the reset path leaves. Never returns. Typed `()` so the contain path after the call stays reachable in this build.
#[cfg(feature = "rt-panic-canary-safety")]
fn latch_check() {
    use azos_arch::Interrupts;
    kprintln!("[RT7-SMOKE] culprit rt-motor panicking (a safety task)");
    // Masked from before the request: this hart's next tick would park it (`halt_if_panicked`) before it reads anything.
    let irqs = azos_arch::ARCH.disable_all();
    azos_safety_core::rt_motor::request_canary_panic();
    let t0 = now();
    while !azos_common::is_panicked() && now().wrapping_sub(t0) < ms(LATCH_WAIT_MS) {
        core::hint::spin_loop();
    }
    let t1 = now();
    while now().wrapping_sub(t1) < ms(LATCH_SETTLE_MS) {
        core::hint::spin_loop();
    }
    let panicked = azos_common::is_panicked();
    let (rc, applied) = azos_robot::motor_set_reporting(0, azos_robot::MotorDir::Forward, 50);
    let esc_armed = azos_robot_drivers::esc::esc_is_armed();
    match applied {
        Some(d) => kprintln!("[RT7-SMOKE] latch: panicked={} motor_set rc={} applied={} esc_armed={}",
            panicked, rc, d, esc_armed),
        None => kprintln!("[RT7-SMOKE] latch: panicked={} motor_set rc={} applied=none esc_armed={}",
            panicked, rc, esc_armed),
    }
    // Park as the timer handler would. Without a latch, say so and go on.
    azos_actuation::watchdog::halt_if_panicked();
    kprintln!("[RT7-SMOKE] FAIL no panic latch {} ms after the request", LATCH_WAIT_MS);
    azos_arch::ARCH.restore(irqs);
    loop {
        sleep_until(now() + ms(1000));
    }
}
