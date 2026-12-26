// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SpacemiT K1 PWM (`spacemit,k1-pwm`, fallback `marvell,pxa910-pwm`) over
//! one register window.
//!
//! The K1 has 20 PWM controllers, each one output. Windows are `pwm@d401a000`
//! + `n * 0x400` for `n` in 0..8, and `pwm@d4020000` + `(n - 8) * 0x400` for
//! 8..20 (`k1.dtsi`, `reg` is 0x10 long). The block is the PXA PWM. Every
//! register and bit below is from Linux v7.3.10 `drivers/pwm/pwm-pxa.c`
//! (binding `marvell,pxa-pwm.yaml`).
//!
//! | register | offset | fields |
//! |----------|--------|--------|
//! | `PWMCR`  | 0x00 | prescale `[5:0]` (`prescale | PWMCR_SD` is what `pxa_pwm_config` writes), `PWMCR_SD` bit 6 |
//! | `PWMDCR` | 0x04 | duty count `dc`; `PWMDCR_FD` bit 10 = full duty (output always active) |
//! | `PWMPCR` | 0x08 | period count `pv` |
//!
//! ```text
//! period_ns = 10^9 * (prescale + 1) * (pv + 1) / clk
//! duty_ns   = 10^9 * (prescale + 1) * dc       / clk
//! ```
//!
//! There is no enable bit. The output runs while the function clock runs.
//! Linux disables a PWM by writing duty 0 (`duty_cycle = state->enabled ?
//! duty_cycle : 0`) and then gating the clock. This driver has no clock to
//! gate, so a disabled channel is `PWMDCR` = 0 and the output stays inactive.
//!
//! PWM `n`'s function clock is `CLK_PWMn` on the APBC (`ccu-k1.c`:
//! `CCU_MUX_GATE_DEFINE(pwmN_clk, pwm_parents, APBC_PWMN_CLK_RST, 4, 3,
//! BIT(1), 0)`). Bits `[6:4]` of `APBC_PWMn_CLK_RST` are a 3-bit mux
//! (`APBC_PWM0_CLK_RST` is 0x0c in the APBC block at 0xd4015000, one word per
//! PWM). Parents are `{ pll1_d192_12p8, osc }`, 12.8 MHz or 32.768 kHz, gate
//! bit 1. The bus clock gate is bit 0 (`pwmN_bus_clk`). AzOS has no APBC
//! provider (the SoC frameworks model the APMU, the PLLs and the MPMU), so
//! the hardware bus leaves these clocks and resets as the firmware left them.
//! [`FUNC_CLK_HZ`] is the mux's reset selection, 12.8 MHz. A channel whose
//! mux or gate the firmware left somewhere else does not have the periods
//! this constant names.
//!
//! `prescale` is 6 bits and `pv` is 10, so at 12.8 MHz the longest period is
//! `64 * 1024` cycles, 5.12 ms (a 195 Hz floor), and the shortest is 78 ns.
//! The motor loop (1 ms) and the buzzer tones fit. A 50 Hz servo or ESC
//! period (20 ms) does not, and [`timing_for`] refuses it. `pwm_set_period`
//! answers -1, as `pxa_pwm_config` answers Invalid for `prescale > 63`.
//!
//! The registers are one controller's `azos_drvkit::Mmio` window, so the host
//! suite (`tests/host/drivers-tests`, `pwm_k1_tests`) runs the driver against
//! a register-level model of the part.

use azos_drvkit::Mmio;

/// `PWMCR`, `PWMDCR`, `PWMPCR` from `pwm-pxa.c`.
mod reg {
    pub const PWMCR: usize = 0x00;
    pub const PWMDCR: usize = 0x04;
    pub const PWMPCR: usize = 0x08;
    /// `PWMCR_SD`. `pxa_pwm_config` sets it together with the prescale.
    pub const CR_SD: u32 = 1 << 6;
    /// Prescale field of `PWMCR`. `prescale > 63` is refused.
    pub const CR_PRESCALE_MASK: u32 = 0x3f;
    /// `PWMDCR_FD`, full duty.
    pub const DCR_FD: u32 = 1 << 10;
}

/// Function clock at the mux reset parent (`pll1_d192_12p8`), in Hz.
/// The APBC mux and gate are not programmed here. A board whose firmware
/// left another parent will not match these periods.
pub const FUNC_CLK_HZ: u64 = 12_800_000;

/// `pwm0`'s window, and the step between `pwm0`..`pwm7`. Those eight are
/// contiguous. `pwm8` starts a second block at 0xd4020000, which this driver
/// does not drive. `k1.dtsi`.
pub const PWM0_BASE: usize = 0xD401_A000;
pub const PWM_STRIDE: usize = 0x400;
/// Controllers in the `pwm0`..`pwm7` block. `pwm8` starts a second window.
pub const BLOCK_CHANNELS: usize = 8;

/// Hardware PWM number whose window starts at `base`, if it is in the
/// contiguous block. The kernel's channel numbers are the hardware numbers,
/// so a channel keeps its number whichever nodes the tree enables.
pub const fn channel_of(base: usize) -> Option<usize> {
    if base < PWM0_BASE {
        return None;
    }
    let off = base - PWM0_BASE;
    if off % PWM_STRIDE != 0 || off / PWM_STRIDE >= BLOCK_CHANNELS {
        return None;
    }
    Some(off / PWM_STRIDE)
}

/// The two counters that make a period. `period = (prescale + 1) * (pv + 1)`
/// function-clock cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub prescale: u32,
    pub pv: u32,
}

/// `pxa_pwm_config`'s period split for `period_ns` at [`FUNC_CLK_HZ`].
/// `None` when `period_ns` is 0 or the split needs `prescale > 63`.
pub fn timing_for(period_ns: u32) -> Option<Timing> {
    if period_ns == 0 {
        return None;
    }
    let cycles = (FUNC_CLK_HZ * period_ns as u64 / 1_000_000_000).max(1);
    let prescale = (cycles - 1) / 1024;
    if prescale > reg::CR_PRESCALE_MASK as u64 {
        return None;
    }
    let pv = cycles / (prescale + 1) - 1;
    Some(Timing { prescale: prescale as u32, pv: pv as u32 })
}

/// `PWMDCR` for `duty_ns` of a period built from `t`. `PWMDCR_FD` at full
/// duty or beyond, otherwise `(pv + 1) * duty / period` counts.
pub fn duty_count(t: Timing, duty_ns: u32, period_ns: u32) -> u32 {
    if period_ns == 0 || duty_ns >= period_ns {
        return reg::DCR_FD;
    }
    ((t.pv as u64 + 1) * duty_ns as u64 / period_ns as u64) as u32
}

/// Duty percent (0..=100, rounded) a `PWMDCR`/`PWMPCR` pair describes,
/// decoded with the part's own definition.
pub fn duty_pct_of(dcr: u32, pcr: u32) -> u32 {
    if dcr & reg::DCR_FD != 0 {
        return 100;
    }
    let pv = pcr as u64;
    ((dcr as u64 * 100 + (pv + 1) / 2) / (pv + 1)).min(100) as u32
}

/// One output, one register window.
pub struct PxaPwm<B> {
    bus: B,
}

impl<B: Mmio> PxaPwm<B> {
    /// Wrap the bus. Nothing is written.
    pub const fn new(bus: B) -> Self {
        Self { bus }
    }

    /// Program the controller in `pxa_pwm_config`'s order: `PWMCR` (prescale
    /// and `PWMCR_SD`), then `PWMDCR`, then `PWMPCR`. `dcr` is the raw duty
    /// register ([`duty_count`], or 0 to hold the output inactive).
    pub fn configure(&self, t: Timing, dcr: u32) {
        self.bus.write32(reg::PWMCR, t.prescale | reg::CR_SD);
        self.bus.write32(reg::PWMDCR, dcr);
        self.bus.write32(reg::PWMPCR, t.pv);
    }

    /// One store to `PWMDCR`. Stop and disable use it, and leave `PWMCR` and `PWMPCR` alone.
    pub fn set_duty_reg(&self, dcr: u32) {
        self.bus.write32(reg::PWMDCR, dcr);
    }

    /// Duty percent the registers describe, via [`duty_pct_of`].
    pub fn duty_pct(&self) -> u32 {
        let dcr = self.bus.read32(reg::PWMDCR);
        let pcr = self.bus.read32(reg::PWMPCR);
        duty_pct_of(dcr, pcr)
    }
}

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use azos_common::order::device_mb;

/// `ChanState::stop_pct` while nothing is holding the channel.
const NO_STOP: u32 = u32::MAX;

/// Last command for one channel. The kernel keeps one beside each controller
/// window (`pwm.rs`, `k1`).
///
/// The fields are atomics so [`stop_to`](ChanState::stop_to) can read the
/// period and the enable flag without a lock. The caller serializes
/// [`enable`](ChanState::enable), [`set_period`](ChanState::set_period),
/// [`set_duty`](ChanState::set_duty) and
/// [`set_duty_pct`](ChanState::set_duty_pct), per channel.
///
/// The stop itself is one lock-free store to `PWMDCR`. A configuration is
/// three stores (`PWMCR`, `PWMDCR`, `PWMPCR`) computed from this cache first,
/// so a writer already inside [`PxaPwm::configure`], or one that sampled the
/// duty before the stop, would store a stale duty afterwards. A later
/// `enable` or `set_period` would put that pre-stop duty back too.
/// `stop_pct` is published before the register write, same order as the GPIO
/// hold (`azos_drv_gpio::hold`). The cached duty becomes the stop duty, and
/// every configuration writes it again after its own stores, still under the
/// caller's lock. A duty command that would change the held value is refused
/// ([`set_duty`](ChanState::set_duty), [`set_duty_pct`](ChanState::set_duty_pct)).
/// One at the stop duty is allowed. `enable`, `disable` and `set_period` keep
/// the stop. [`release`](ChanState::release), the operator's signed release,
/// is what lifts it.
pub struct ChanState {
    enabled: AtomicBool,
    period_ns: AtomicU32,
    duty_ns: AtomicU32,
    /// Duty percent the stop holds, or [`NO_STOP`].
    stop_pct: AtomicU32,
}

impl ChanState {
    /// Disabled, the motors' 1 ms period, duty 0. Enabling before any duty
    /// command leaves the output low.
    pub const fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            period_ns: AtomicU32::new(1_000_000),
            duty_ns: AtomicU32::new(0),
            stop_pct: AtomicU32::new(NO_STOP),
        }
    }

    /// `(enabled, period_ns, duty_ns)` as last commanded.
    pub fn snapshot(&self) -> (bool, u32, u32) {
        (self.enabled.load(Ordering::Acquire), self.period_ns.load(Ordering::Acquire), self.duty_ns.load(Ordering::Acquire))
    }

    /// Counters and the `PWMDCR` the part should hold. Duty while enabled, 0
    /// while disabled. `None` when the period is outside the clock.
    fn programmed(&self) -> Option<(Timing, u32)> {
        let (enabled, period_ns, duty_ns) = self.snapshot();
        let t = timing_for(period_ns)?;
        Some((t, if enabled { duty_count(t, duty_ns, period_ns) } else { 0 }))
    }

    /// `PWMDCR` for a stop at `pct` percent. Duty while enabled. 0 while
    /// disabled, or when the period is outside the clock, so a stop cannot
    /// start an output.
    fn stop_dcr(&self, pct: u32) -> u32 {
        let (enabled, period_ns, _) = self.snapshot();
        match timing_for(period_ns) {
            Some(t) if enabled => duty_count(t, (period_ns as u64 * pct.min(100) as u64 / 100) as u32, period_ns),
            _ => 0,
        }
    }

    /// Write the configuration, then put a pending stop back. A stop that
    /// landed between the computation and these stores would otherwise be
    /// overwritten with the stale duty. -1 when the period is out of range.
    fn apply<B: Mmio>(&self, pwm: &PxaPwm<B>) -> i32 {
        match self.programmed() {
            Some((t, dcr)) => {
                pwm.configure(t, dcr);
                device_mb();
                let pct = self.stop_pct.load(Ordering::Acquire);
                if pct != NO_STOP {
                    // A refused duty can still have reached the cache if it
                    // raced the stop. The cache belongs to the stop again.
                    let period_ns = self.period_ns.load(Ordering::Acquire);
                    self.duty_ns.store((period_ns as u64 * pct as u64 / 100) as u32, Ordering::Release);
                    pwm.set_duty_reg(self.stop_dcr(pct));
                }
                0
            }
            None => -1,
        }
    }

    /// Duty percent the stop is holding. `None` when the channel is free.
    pub fn held(&self) -> Option<u32> {
        match self.stop_pct.load(Ordering::SeqCst) {
            NO_STOP => None,
            pct => Some(pct),
        }
    }

    /// Lift the hold [`stop_to`](ChanState::stop_to) took. The output keeps
    /// the stop duty until a new command.
    pub fn release(&self) {
        self.stop_pct.store(NO_STOP, Ordering::SeqCst);
    }

    fn refuses(&self, pct: u32) -> bool {
        matches!(self.held(), Some(h) if h != pct.min(100))
    }

    /// A channel that was never given a duty stays low.
    pub fn enable<B: Mmio>(&self, pwm: &PxaPwm<B>) -> i32 {
        self.enabled.store(true, Ordering::Release);
        self.apply(pwm)
    }

    /// [`enable`](ChanState::enable) while the channel stands at this duty and
    /// period, else `MOVED` and no change. Caller holds the channel lock.
    pub fn enable_at<B: Mmio>(&self, pwm: &PxaPwm<B>, duty_ns: u32, period_ns: u32) -> i32 {
        let (_, period, duty) = self.snapshot();
        if (duty, period) != (duty_ns, period_ns) {
            return crate::pwm_range::MOVED;
        }
        self.enable(pwm)
    }

    /// One store, `PWMDCR` = 0, so the output sits inactive. Period and duty
    /// are kept for the next [`enable`](ChanState::enable).
    pub fn disable<B: Mmio>(&self, pwm: &PxaPwm<B>) -> i32 {
        self.enabled.store(false, Ordering::Release);
        pwm.set_duty_reg(0);
        0
    }

    /// -1, and no change, when [`timing_for`] refuses the period.
    /// `OUT_OF_RANGE` if the period is shorter than the duty. Clamping the
    /// duty down to fit would be full duty. Unheld duty keeps its nanoseconds.
    /// A held channel keeps its percentage. Caller holds the channel lock.
    pub fn set_period<B: Mmio>(&self, pwm: &PxaPwm<B>, period_ns: u32) -> i32 {
        if timing_for(period_ns).is_none() {
            return -1;
        }
        // A held channel carries its percentage into the new period, so the
        // old nanosecond duty must not fail the range check.
        let duty_ns = if self.held().is_some() { 0 } else { self.duty_ns.load(Ordering::Acquire) };
        if !crate::pwm_range::period_fits(period_ns, duty_ns) {
            return crate::pwm_range::OUT_OF_RANGE;
        }
        self.period_ns.store(period_ns, Ordering::Release);
        self.apply(pwm)
    }

    /// `OUT_OF_RANGE` past the period. -1 on a held channel unless this is
    /// the duty the stop holds. Caller holds the channel lock.
    pub fn set_duty<B: Mmio>(&self, pwm: &PxaPwm<B>, duty_ns: u32) -> i32 {
        if !crate::pwm_range::duty_fits(duty_ns, self.period_ns.load(Ordering::Acquire)) {
            return crate::pwm_range::OUT_OF_RANGE;
        }
        let changes = |s: &Self| s.held().is_some() && duty_ns != s.duty_ns.load(Ordering::Acquire);
        if changes(self) {
            return -1;
        }
        self.duty_ns.store(duty_ns, Ordering::Release);
        let rc = self.apply(pwm);
        if changes(self) { -1 } else { rc }
    }

    /// Duty as a percentage of the period, clamped to 100.
    pub fn set_duty_pct<B: Mmio>(&self, pwm: &PxaPwm<B>, pct: u32) -> i32 {
        match self.write_pct(pwm, pct) {
            Some((_, true)) => 0,
            _ => -1,
        }
    }

    /// [`set_duty_pct`](ChanState::set_duty_pct), plus the percent
    /// [`PxaPwm::duty_pct`] reads back. A write that did not land, or a
    /// disabled channel, comes back as a different number. `None` when the
    /// period is out of range. A held channel refuses a change and reports
    /// the stop's duty.
    pub fn set_duty_pct_reporting<B: Mmio>(&self, pwm: &PxaPwm<B>, pct: u32) -> Option<u32> {
        self.write_pct(pwm, pct).map(|(applied, _)| applied)
    }

    /// Applied percent, and whether the hold let the command stand.
    /// The hold is checked before the store and again after.
    fn write_pct<B: Mmio>(&self, pwm: &PxaPwm<B>, pct: u32) -> Option<(u32, bool)> {
        if let Some(h) = self.held().filter(|&h| h != pct.min(100)) {
            return Some((h, false));
        }
        let period_ns = self.period_ns.load(Ordering::Acquire);
        self.duty_ns.store((period_ns as u64 * pct.min(100) as u64 / 100) as u32, Ordering::Release);
        if self.apply(pwm) != 0 {
            return None;
        }
        Some((pwm.duty_pct(), !self.refuses(pct)))
    }

    /// Panic and safe-state duty. No lock: one store to `PWMDCR` after the
    /// stop is recorded. The cached duty becomes the stop duty, and a writer
    /// inside [`PxaPwm::configure`] puts that duty back when it finishes.
    /// Stays until [`release`](ChanState::release). A disabled channel, or one
    /// whose period is out of range, is recorded as a stop to 0 whatever
    /// `pct` asks, so this path cannot start an output, even on a later
    /// `enable`.
    pub fn stop_to<B: Mmio>(&self, pwm: &PxaPwm<B>, pct: u32) {
        let (enabled, period_ns, _) = self.snapshot();
        let pct = if enabled { pct.min(100) } else { 0 };
        // Publish the hold, fence, then the cache and the register. A writer
        // that missed the hold has its cache store ordered before this one.
        self.stop_pct.store(pct, Ordering::SeqCst);
        device_mb();
        self.duty_ns.store((period_ns as u64 * pct as u64 / 100) as u32, Ordering::Release);
        pwm.set_duty_reg(self.stop_dcr(pct));
        // A `disable` between the `enabled` snapshot and this store already
        // wrote 0. Do not leave that channel driven.
        if enabled && !self.enabled.load(Ordering::Acquire) {
            pwm.set_duty_reg(0);
        }
    }
}
