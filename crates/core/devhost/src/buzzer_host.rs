// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Piezo buzzer, the kernel host. Two hosts (this and `buzz_drv`) are always
//! built: a `stateless` row can move between them. [`KernelBuzzer`] runs the
//! chip logic in the caller and wakes the host task for the timed steps. The
//! host lock is never held across a block. Not a safety input, so ring 3 may
//! place it.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use azos_buzzer::{Driver, Pwm, BUZZER_PWM_CHANNEL};
use azos_devif::{outcome, Buzzer, Out};
use azos_topology::placement::PlaceSpec;

use azos_drv_actuator::pwm;
use azos_time::{now, TIMER_FREQ};

use azos_sync::SpinLock;

use crate::buzzer::{BuzzerHost, Played};
use crate::host::{DeviceHost, HostLock};

/// C4 (middle C), Hz.
pub const TONE_C4: u16 = azos_buzzer::TONE_C4;
/// A4 (concert pitch), Hz.
pub const TONE_A4: u16 = 440;
/// Acknowledgment tone, Hz.
pub const TONE_OK: u16 = azos_buzzer::TONE_OK;
/// Alert tone, Hz.
pub const TONE_ALERT: u16 = azos_buzzer::TONE_ALERT;
/// The PWM channel both hosts drive.
pub use azos_buzzer::BUZZER_PWM_CHANNEL as PWM_CHANNEL;

/// The buzzer's channel through the kernel's PWM driver.
pub struct KernelPwm;

impl Pwm for KernelPwm {
    fn set_period_ns(&mut self, period_ns: u32) -> bool {
        pwm::pwm_set_period(BUZZER_PWM_CHANNEL, period_ns) >= 0
    }
    fn set_duty_pct(&mut self, pct: u32) -> bool {
        pwm::pwm_set_duty_pct(BUZZER_PWM_CHANNEL, pct) >= 0
    }
    fn enable(&mut self) -> bool {
        pwm::pwm_enable(BUZZER_PWM_CHANNEL) >= 0
    }
    fn disable(&mut self) -> bool {
        pwm::pwm_disable(BUZZER_PWM_CHANNEL) >= 0
    }
}

/// The host's state behind the kernel's spin lock.
pub struct KernelLock(SpinLock<Played<KernelPwm>>);

impl HostLock<Played<KernelPwm>> for KernelLock {
    #[inline]
    fn with<R>(&self, f: impl FnOnce(&mut Played<KernelPwm>) -> R) -> R {
        f(&mut self.0.lock())
    }
}

static HOST: BuzzerHost<KernelPwm, KernelLock> = BuzzerHost::new(KernelLock(SpinLock::new(Played::new(KernelPwm))));

/// The host task's TID, 0 while no host is serving.
static HOST_TID: AtomicU32 = AtomicU32::new(0);

/// How a call wakes the host task (`fn(tid)`), registered by the task: this
/// crate sits below the scheduler and cannot name its wake.
static WAKE: AtomicUsize = AtomicUsize::new(0);

fn clock_ms() -> u64 {
    azos_abi::time::ticks_to_ns(now(), TIMER_FREQ) / 1_000_000
}

/// Advance `h` to now before the request, so a sound that continues is not stretched. Out of line.
#[inline(never)]
fn catch_up(h: &mut Played<KernelPwm>) {
    let t = clock_ms();
    let e = t.saturating_sub(h.last_ms).min(u32::MAX as u64) as u32;
    h.last_ms = t;
    h.drv.elapse(e);
}

/// The host task's step. The first call binds the host and stores `wake`. How long it may park, or 0.
pub fn host_step(tid: u32, wake: fn(u32), place: &PlaceSpec) -> u32 {
    WAKE.store(wake as usize, Ordering::Release);
    let first = HOST_TID.load(Ordering::Relaxed) == 0;
    if first {
        // Silent before serving, as the ring-3 host starts.
        let _ = HOST.bind(None, place);
    }
    let park = HOST.with(|h| {
        if first {
            h.last_ms = clock_ms();
        }
        catch_up(h);
        h.drv.player.park_ms()
    });
    HOST_TID.store(tid, Ordering::Release);
    park
}

/// The host is gone: nothing is served or remembered until a new host registers.
/// The channel is left; the next host silences it first.
pub fn host_gone() {
    HOST.with(|_| HOST_TID.store(0, Ordering::Release));
    let _ = HOST.quiesce();
    HOST.unbind();
}

/// Worst ns of `rounds` of the silent register writes a sound starts with.
/// Measured at boot; a move into the kernel is admitted against it. 0 if refused.
pub fn calibrate(rounds: u32) -> u64 {
    let mut pwm = KernelPwm;
    let mut worst = 0;
    for _ in 0..rounds {
        let t0 = now();
        let ok = pwm.set_period_ns(1_000_000) && pwm.set_duty_pct(0) && pwm.disable();
        let dt = now().saturating_sub(t0);
        if !ok {
            return 0;
        }
        worst = worst.max(azos_abi::time::ticks_to_ns(dt, TIMER_FREQ));
    }
    worst
}

/// The host task, once started.
pub fn host_tid() -> Option<u32> {
    match HOST_TID.load(Ordering::Acquire) {
        0 => None,
        t => Some(t),
    }
}

/// The kernel host as the `Buzzer` interface. `NOT_READY` when no host task is serving.
#[derive(Clone, Copy, Default)]
pub struct KernelBuzzer;

fn call(f: impl FnOnce(&mut Driver<KernelPwm>) -> Out<()>) -> Out<()> {
    let host = HOST_TID.load(Ordering::Acquire);
    if host == 0 {
        return Out::err(outcome::NOT_READY);
    }
    let out = HOST.with(|h| {
        catch_up(h);
        f(&mut h.drv)
    });
    // The host task re-reads the park: a new sound may be due sooner.
    let w = WAKE.load(Ordering::Acquire);
    if w != 0 {
        // SAFETY: only ever stored from a `fn(u32)` in `host_step`.
        let f: fn(u32) = unsafe { core::mem::transmute(w) };
        f(host);
    }
    out
}

impl Buzzer for KernelBuzzer {
    fn tone(&mut self, freq_hz: u32, ms: u32) -> Out<()> { call(|d| d.tone(freq_hz, ms)) }
    fn on(&mut self, freq_hz: u32) -> Out<()> { call(|d| d.on(freq_hz)) }
    fn off(&mut self) -> Out<()> { call(|d| d.off()) }
    fn beep(&mut self) -> Out<()> { call(|d| d.beep()) }
    fn alert(&mut self) -> Out<()> { call(|d| d.alert()) }
    fn startup(&mut self) -> Out<()> { call(|d| d.startup()) }
}

/// The chip-logic source this host runs (`tools/lint/chip_source_check.py`).
pub const SOURCE_MARKER: &[u8] = &azos_buzzer::SOURCE_MARKER;
