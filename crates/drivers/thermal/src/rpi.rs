// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Raspberry Pi SoC temperature and ARM clock, both through the VideoCore mailbox.
//!
//! Firmware owns the sensor and the ARM PLL, so one object is the sensor bank
//! and the actuator. Sensor 0 is the SoC. Domain 0 is the whole cluster: every
//! Pi shares this clock.
//!
//! The clock moves only after [`RpiFirmware::probe_clock`] finds a range that
//! can move (rate, minimum, maximum). Firmware that does not implement the
//! tags, and QEMU's `raspi` machines (constants, or no answer), leave no
//! actuator. `set_opp` then returns [`ActuateError::Unsupported`], as
//! [`NoActuator`] does, and the runtime raises the degrade level.
//!
//! A rate outside `[min, max]` is refused before it is posted. The firmware
//! answers with the rate the PLL settled on. Below the request is under the
//! floor `Thermal::limit` already raised, so the clock is restored and the
//! request refused. Above the request is kept only when it is still a step
//! down. A lowering request that leaves the clock unmoved is refused: the
//! heat was not answered.

use azos_energy::model::{EnergyModel, ModelFault, Opp, MAX_MODEL_CPUS};
use azos_energy::opp::{ActuateError, NoActuator, OppActuator};
use azos_firmware::{Mailbox, MailboxError, MailboxPort};

use crate::sensor::{SensorBank, SensorError};

/// ARM clock limits, as the firmware reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmClock {
    /// Lowest rate the firmware accepts, Hz.
    pub min_hz: u32,
    /// Highest rate the firmware accepts, Hz.
    pub max_hz: u32,
}

/// OPP spacing, kHz, when the firmware gives a range instead of a rate list.
///
/// The PLL accepts any rate in range and rounds. Probing the landings would
/// move the live clock while cores are still coming up. 100 MHz splits the
/// Pi 5's 1.5 to 2.4 GHz range into ten OPPs, which is what
/// `tests/host/thermal-tests` models. No board has shown the exact landings.
/// If the PLL rounds under the request, `set_opp` restores the clock and refuses.
pub const MODEL_STEP_KHZ: u32 = 100_000;

impl ArmClock {
    /// One domain over `num_cpus` CPUs. Every Pi shares this clock.
    ///
    /// OPPs run from min to max in steps of [`MODEL_STEP_KHZ`]. The power
    /// numbers are placeholders. A range that still cannot make a table is refused.
    pub fn energy_model(&self, num_cpus: usize) -> Result<EnergyModel, ModelFault> {
        let n = num_cpus.min(MAX_MODEL_CPUS);
        let cpus = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
        EnergyModel::from_clock_range(cpus, self.min_hz / 1000, self.max_hz / 1000, MODEL_STEP_KHZ)
    }
}

/// Why [`RpiFirmware::probe_clock`] left the object with no actuator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// The firmware did not answer one of the three rate requests.
    Firmware(MailboxError),
    /// Not a range a clock can move in: minimum is zero or not below the
    /// maximum, or the current rate sits outside it. An emulated property
    /// channel answers this way.
    Degenerate,
}

/// Pi firmware mailbox: SoC temperature and the ARM clock.
pub struct RpiFirmware<P> {
    /// Property-channel mailbox.
    pub mbox: Mailbox<P>,
    /// Set once a probe finds a range the clock can move in.
    clock: Option<ArmClock>,
}

impl<P: MailboxPort> RpiFirmware<P> {
    /// No actuator yet. Probe the clock before `set_opp`.
    pub const fn new(mbox: Mailbox<P>) -> Self {
        Self { mbox, clock: None }
    }

    /// Read the rate and the limits. Keep them only when the clock can move.
    ///
    /// Failure clears any stored range. `set_opp` answers `Unsupported` until
    /// a later probe succeeds.
    pub fn probe_clock(&mut self) -> Result<ArmClock, ProbeError> {
        self.clock = None;
        let cur_hz = self.mbox.arm_clock_rate().map_err(ProbeError::Firmware)?;
        let min_hz = self.mbox.arm_min_clock_rate().map_err(ProbeError::Firmware)?;
        let max_hz = self.mbox.arm_max_clock_rate().map_err(ProbeError::Firmware)?;
        let movable = min_hz != 0 && min_hz < max_hz && (min_hz..=max_hz).contains(&cur_hz);
        if !movable && !cfg!(feature = "rpi-opp-canary") {
            return Err(ProbeError::Degenerate);
        }
        let clock = ArmClock { min_hz, max_hz };
        self.clock = Some(clock);
        Ok(clock)
    }

    /// Range from the last successful probe.
    pub fn clock(&self) -> Option<ArmClock> {
        self.clock
    }

    /// Energy model for the probed range. `None` when the probe found nothing the clock can move in.
    pub fn energy_model(&self, num_cpus: usize) -> Option<Result<EnergyModel, ModelFault>> {
        self.clock.map(|c| c.energy_model(num_cpus))
    }

    /// ARM clock as the firmware left it, kHz. The boot OPP [`crate::runtime::Runtime::from_dt`] records.
    ///
    /// `None` when the firmware did not answer.
    pub fn arm_khz(&mut self) -> Option<u32> {
        self.mbox.arm_clock_rate().ok().map(|hz| hz / 1000)
    }
}

impl<P: MailboxPort> SensorBank for RpiFirmware<P> {
    fn read_mdeg(&mut self, sensor: u8) -> Result<i32, SensorError> {
        if sensor != 0 {
            return Err(SensorError::Absent);
        }
        self.mbox.soc_temperature().map_err(|e| match e {
            MailboxError::NoResponse | MailboxError::Refused => SensorError::Invalid,
            _ => SensorError::Io,
        })
    }
}

fn actuate_error(e: MailboxError) -> ActuateError {
    match e {
        MailboxError::Refused | MailboxError::NoResponse => ActuateError::Refused,
        _ => ActuateError::Fault(-1),
    }
}

impl<P: MailboxPort> OppActuator for RpiFirmware<P> {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        if domain != 0 {
            return Err(ActuateError::Unsupported);
        }
        let Some(range) = self.clock else { return NoActuator.set_opp(domain, opp) };
        let hz = opp.freq_khz.checked_mul(1000).ok_or(ActuateError::Refused)?;
        if !cfg!(feature = "rpi-opp-canary") && !(range.min_hz..=range.max_hz).contains(&hz) {
            return Err(ActuateError::Refused);
        }
        // Firmware applies its own limits and can move the clock under them.
        let was = self.mbox.arm_clock_rate().map_err(actuate_error)?;
        let settled = self.mbox.set_arm_clock_rate(hz).map_err(actuate_error)?;
        let under = settled < hz;
        let unanswered = hz < was && settled >= was;
        if !cfg!(feature = "rpi-opp-canary") && (under || unanswered) {
            // If firmware refuses the restore, the settled rate stays.
            // The next tick asks again.
            let _ = self.mbox.set_arm_clock_rate(was);
            return Err(ActuateError::Refused);
        }
        Ok(())
    }
}
