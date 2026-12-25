// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! StarFive JH7110 `sfctemp` (`starfive,jh7110-temp` at `sfctemp@120e0000` on
//! the VisionFive 2), and the CPU-clock seam [`crate::soc`] implements.
//!
//! One 32-bit register. Bit 0 `RSTN` holds the block in reset until the analog
//! core is up. Bit 1 `PD` powers that core down when set. Bit 2 `RUN` enables
//! conversions. Bits 27:16 `DOUT` are the last sample.
//! `temperature = DOUT * 237.5 / 4094 - 81.1` degrees Celsius. A `DOUT` of 0
//! is [`SensorError::Invalid`], not a temperature. The layout is the public
//! binding's, and it has not been checked on a VisionFive 2.

use azos_energy::model::Opp;
use azos_energy::opp::{ActuateError, OppActuator};

use crate::sensor::SensorError;
use azos_drvkit::{Mmio, Ticks};

/// The block's only register: control and the last sample share it.
pub const REG_CTRL: usize = 0x00;
/// `RSTN`. Leave it clear until the analog core has been powered and waited out.
pub const CTRL_RSTN: u32 = 1 << 0;
/// `PD`. Set while the analog core should be off.
pub const CTRL_PD: u32 = 1 << 1;
/// `RUN`. Conversions run while this is set.
pub const CTRL_RUN: u32 = 1 << 2;
/// `DOUT` starts at bit 16 (bits 27:16).
pub const DOUT_SHIFT: u32 = 16;
/// Twelve bits of `DOUT`.
pub const DOUT_MASK: u32 = 0xFFF;
/// Scale numerator, milli-degrees at full scale.
pub const Y_MDEG: i64 = 237_500;
/// The published formula divides by 4094, not 4095 or 4096.
pub const Z: i64 = 4094;
/// Subtracted after the scale, milli-degrees.
pub const K_MDEG: i64 = 81_100;
/// Highest critical trip a tree may set, milli-degrees: the one StarFive's JH7110 thermal sensor
/// developer guide and its Linux `jh7110.dtsi` patches give the CPU.
pub const CRITICAL_MAX_MDEG: i32 = 100_000;
/// The analog core needs this long after `PD` falls before `RSTN` may rise.
pub const POWER_UP_US: u32 = 50;
/// Reset must stay asserted at least this long.
pub const RESET_US: u32 = 1;

/// Milli-degrees Celsius for a raw `DOUT`.
pub const fn dout_to_mdeg(dout: u32) -> i32 {
    ((dout as i64 & DOUT_MASK as i64) * Y_MDEG / Z - K_MDEG) as i32
}

/// `sfctemp` window, and the clock [`SfcTemp::start`] waits on.
pub struct SfcTemp<B, T> {
    bus: B,
    clock: T,
}

impl<B: Mmio, T: Ticks> SfcTemp<B, T> {
    /// Sensor behind `bus`. Conversions stay off until [`SfcTemp::start`].
    pub const fn new(bus: B, clock: T) -> Self {
        Self { bus, clock }
    }

    fn delay_us(&self, us: u32) {
        self.clock.wait_us(us as u64, || false);
    }

    /// Power the analog core while reset stays asserted, then release reset and start conversions.
    ///
    /// `RSTN` rises only after [`POWER_UP_US`] with `PD` already clear.
    pub fn start(&mut self) {
        self.bus.write32(REG_CTRL, CTRL_PD);
        self.delay_us(RESET_US);
        self.bus.write32(REG_CTRL, 0);
        self.delay_us(POWER_UP_US);
        self.bus.write32(REG_CTRL, CTRL_RSTN);
        self.delay_us(RESET_US);
        self.bus.write32(REG_CTRL, CTRL_RSTN | CTRL_RUN);
    }

    /// Last conversion, milli-degrees Celsius.
    ///
    /// [`SensorError::Invalid`] when the core is down, conversions are off,
    /// reset is still held, or `DOUT` is 0.
    pub fn read_mdeg(&mut self) -> Result<i32, SensorError> {
        let v = self.bus.read32(REG_CTRL);
        let dout = (v >> DOUT_SHIFT) & DOUT_MASK;
        if v & (CTRL_RUN | CTRL_RSTN) != (CTRL_RUN | CTRL_RSTN) || v & CTRL_PD != 0 || dout == 0 {
            return Err(SensorError::Invalid);
        }
        Ok(dout_to_mdeg(dout))
    }
}

/// The clock framework's side of a cluster frequency change.
pub trait CpuClock {
    /// `Err` when the framework refuses `khz`.
    fn set_cpu_khz(&mut self, khz: u32) -> Result<(), ActuateError>;
}

/// JH7110 cluster clock as an actuator. Domain 0 is the cluster. Anything else is `Unsupported`.
pub struct Cluster<C>(pub C);

impl<C: CpuClock> CpuClock for &mut C {
    fn set_cpu_khz(&mut self, khz: u32) -> Result<(), ActuateError> {
        (**self).set_cpu_khz(khz)
    }
}

impl<C: CpuClock> OppActuator for Cluster<C> {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        match domain {
            0 => self.0.set_cpu_khz(opp.freq_khz),
            _ => Err(ActuateError::Unsupported),
        }
    }
}
