// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The board's fans (Kconfig FAN): the thermal framework's `FanActuator`.
//!
//! Each fan the framework kept from a `pwm-fan` node is wired to what the
//! kernel drives: its PWM channel when `pwms` names the controller the bus
//! bound (the JH7110's one controller by its window, a K1 channel by its
//! node's window), its supply switch when `fan-supply` names a
//! `regulator-fixed` whose `gpio` is on the board's controller, and its
//! tachometer when its interrupt parent is that controller (the line's
//! edges counted in the controller's handler, `gpio_count_arm`).
//!
//! Every channel and pin wired is CLAIMED for the framework
//! (`azos_drv_actuator::pwm_claim`, `azos_drv_gpio::claim`): no `Pwm` or
//! `Gpio` endpoint reaches it, whatever capability its holder has. A part
//! that does not resolve, or is claimed already, is left unwired and said
//! so on the console; the framework then gets a refusal for what it cannot
//! do (a duty with no channel, a supply cut with no switch), never a silent
//! success, and a fan with no counted tachometer is never read as stalled.

// The QEMU gate row wires its fan by hand (`BoardFans::with`): the tree's
// path is not taken there.
#![cfg_attr(feature = "thermal-smoke", allow(dead_code))]

use azos_drv_sys::kprintln;
use azos_energy::fan::{FanOut, DUTY_FULL, MAX_FANS};
use azos_energy::opp::ActuateError;
use azos_thermal::runtime::FanActuator;
use core::sync::atomic::{AtomicU64, Ordering};

/// The window of the PWM controller the bus bound (the JH7110's one).
static PWM_BASE: AtomicU64 = AtomicU64::new(0);
/// The window of the board's GPIO controller (controller 0); 0 on the
/// simulation, whose pins no tree names.
static GPIO_BASE: AtomicU64 = AtomicU64::new(0);

/// The bus bound the PWM controller at `base` (its first `reg` window).
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub(crate) fn note_pwm(base: u64) {
    PWM_BASE.store(base, Ordering::Release);
}

/// The bus bound the board's GPIO controller at `base`.
#[cfg(any(feature = "starfive", feature = "spacemit"))]
pub(crate) fn note_gpio(base: u64) {
    GPIO_BASE.store(base, Ordering::Release);
}

/// What one fan is wired to.
#[derive(Clone, Copy)]
pub(crate) struct Wired {
    /// Its PWM channel, claimed.
    pub(crate) ch: u32,
    /// Its supply switch: the pin, claimed, and whether high is on.
    pub(crate) supply: Option<(u32, bool)>,
    /// Its tachometer's pin, claimed and counted.
    pub(crate) tach: Option<u32>,
}

/// The board's fans, by the framework's fan index.
pub(crate) struct BoardFans {
    fans: [Option<Wired>; MAX_FANS],
}

impl BoardFans {
    /// No fan.
    pub(crate) const NONE: Self = Self { fans: [None; MAX_FANS] };

    /// Fans wired by hand (the QEMU gate row's simulated channel and pins),
    /// claimed as the tree's are.
    #[cfg_attr(not(feature = "thermal-smoke"), allow(dead_code))]
    pub(crate) fn with(wired: &[Wired]) -> Self {
        let mut b = Self::NONE;
        for (slot, w) in b.fans.iter_mut().zip(wired) {
            *slot = claim(*w, 0);
            if let Some(w) = slot {
                start(w);
            }
        }
        b
    }

    /// The fans of the tree `dt` the framework kept (`report`), wired to the
    /// controllers the bus bound.
    pub(crate) fn of_tree(dt: &azos_dtb::DtThermal, report: &azos_thermal::runtime::Report) -> Self {
        let mut b = Self::NONE;
        for k in 0..report.fans as usize {
            let Some(node) = dt.fans().get(report.fan_nodes[k] as usize) else { continue };
            let Some(ch) = pwm_channel(node) else {
                kprintln!("[THERMAL] fan {}: its PWM controller is not one the kernel drives: not driven", k);
                continue;
            };
            let w = Wired { ch, supply: node.supply_gpio.and_then(|l| line_pin(&l).map(|p| (p, l.active_high))), tach: node.tach_gpio.and_then(|l| tach_pin(&l)) };
            b.fans[k] = claim(w, k);
            if let Some(w) = &b.fans[k] {
                if node.period_ns != 0 && azos_drv_actuator::pwm::pwm_set_period(w.ch, node.period_ns) != 0 {
                    kprintln!("[THERMAL] fan {}: PWM channel {} refused the period {} ns", k, w.ch, node.period_ns);
                }
                start(w);
                kprintln!(
                    "[THERMAL] fan {}: PWM channel {}, supply {}, tachometer {}",
                    k, w.ch, if w.supply.is_some() { "switched" } else { "fixed" },
                    if w.tach.is_some() { "counted" } else { "none" },
                );
            }
        }
        b
    }
}

/// Claim `w`'s channel and pins; a pin that cannot be claimed (or, for the
/// tachometer, counted) is dropped from it. `None` when the channel cannot.
fn claim(mut w: Wired, k: usize) -> Option<Wired> {
    if !azos_drv_actuator::pwm_claim::claim(w.ch) {
        kprintln!("[THERMAL] fan {}: PWM channel {} is claimed already: not driven", k, w.ch);
        return None;
    }
    if let Some((pin, _)) = w.supply {
        if !azos_drv_gpio::claim::claim(pin) {
            kprintln!("[THERMAL] fan {}: supply pin {} is claimed already: not switched", k, pin);
            w.supply = None;
        }
    }
    if !cfg!(feature = "fan-tach") {
        w.tach = None;
    }
    if let Some(pin) = w.tach {
        let counted = azos_drv_gpio::claim::claim(pin) && {
            let _ = azos_drv_gpio::gpio::gpio_irq_route(super::blk_irq::enable_line);
            azos_drv_gpio::gpio::gpio_count_arm(pin)
        };
        if !counted {
            kprintln!("[THERMAL] fan {}: tachometer pin {} cannot be counted: no stall detection", k, pin);
            w.tach = None;
        }
    }
    Some(w)
}

/// Supply on and the output enabled, at full duty until the framework's
/// first command: a fan the kernel took over runs while the heat is unknown.
fn start(w: &Wired) {
    if let Some((pin, high)) = w.supply {
        let _ = azos_drv_gpio::gpio::gpio_set_direction(pin, azos_drv_gpio::gpio::GpioDir::Output);
        let _ = azos_drv_gpio::gpio::gpio_write(pin, high as u32);
    }
    let _ = azos_drv_actuator::pwm::pwm_set_duty_pct(w.ch, 100);
    let _ = azos_drv_actuator::pwm::pwm_enable(w.ch);
}

/// The kernel's channel for `pwms`.
#[cfg(feature = "starfive")]
fn pwm_channel(f: &azos_dtb::DtFan) -> Option<u32> {
    let bound = PWM_BASE.load(Ordering::Acquire);
    (f.pwm_base != 0 && f.pwm_base == bound).then_some(f.pwm_channel)
}

/// The kernel's channel for `pwms`: the K1 has one controller per channel,
/// numbered by its window.
#[cfg(feature = "spacemit")]
fn pwm_channel(f: &azos_dtb::DtFan) -> Option<u32> {
    let _ = &PWM_BASE;
    azos_drv_actuator::pwm_k1::channel_of(usize::try_from(f.pwm_base).ok()?).map(|c| c as u32)
}

/// The simulation has no tree node for its channels.
#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
fn pwm_channel(_f: &azos_dtb::DtFan) -> Option<u32> {
    let _ = &PWM_BASE;
    None
}

/// The board controller's pin a line names, by the driver's own decoding of
/// its specifier.
fn line_pin(l: &azos_dtb::DtGpioLine) -> Option<u32> {
    let bound = GPIO_BASE.load(Ordering::Acquire);
    if l.ctrl_base == 0 || l.ctrl_base != bound {
        return None;
    }
    azos_drv_gpio::gpio::gpio_specifier(l.cells()).map(|(pin, _)| pin)
}

/// The board controller's pin an interrupt specifier names: its first cell
/// (the GPIO interrupt controllers' binding).
fn tach_pin(l: &azos_dtb::DtGpioLine) -> Option<u32> {
    let bound = GPIO_BASE.load(Ordering::Acquire);
    let pin = *l.cells().first()?;
    (l.ctrl_base != 0 && l.ctrl_base == bound && (pin as usize) < azos_drv_gpio::gpio::GPIO_MAX_PINS).then_some(pin)
}

/// A duty of the 0..=255 scale as the driver's percentage, rounded up so a
/// fan asked to turn is never told 0 %.
fn duty_pct(duty: u8) -> u32 {
    (duty as u32 * 100).div_ceil(DUTY_FULL as u32)
}

impl FanActuator for BoardFans {
    fn set_fan(&mut self, fan: u8, out: FanOut) -> Result<(), ActuateError> {
        let w = self.fans.get(fan as usize).copied().flatten().ok_or(ActuateError::Unsupported)?;
        let supply = |on: bool| {
            if let Some((pin, high)) = w.supply {
                let _ = azos_drv_gpio::gpio::gpio_write(pin, (on == high) as u32);
            }
        };
        if out.power {
            supply(true);
        }
        if azos_drv_actuator::pwm::pwm_set_duty_pct(w.ch, duty_pct(out.duty)) != 0 {
            return Err(ActuateError::Refused);
        }
        if !out.power {
            if w.supply.is_none() {
                return Err(ActuateError::Unsupported);
            }
            supply(false);
        }
        Ok(())
    }

    #[cfg(feature = "fan-tach")]
    fn tach_pulses(&mut self, fan: u8) -> Option<u32> {
        let pin = self.fans.get(fan as usize).copied().flatten()?.tach?;
        let pulses = azos_drv_gpio::gpio::gpio_count_take(pin)?;
        // Runtime canary `fan-spin`: a fan that never stops turning.
        if canary!("fan-spin") {
            return Some(pulses.max(100));
        }
        Some(pulses)
    }
}
