// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Temperature source, and the object that pairs one with a clock mover.

use azos_energy::model::Opp;
use azos_energy::opp::{ActuateError, OppActuator};

/// Why a read produced no temperature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorError {
    /// No sensor at that index.
    Absent,
    /// The sensor or its transport failed or timed out.
    Io,
    /// The part answered, but the value is not a temperature: the conversion
    /// has not finished, or the reading is outside what it can measure.
    Invalid,
}

/// Board sensors, indexed the way a thermal zone names them.
pub trait SensorBank {
    /// Sensor `sensor`, milli-degrees Celsius.
    fn read_mdeg(&mut self, sensor: u8) -> Result<i32, SensorError>;
}

/// One board, as the runtime sees it: a temperature source and a clock mover.
///
/// The kernel's source is an instance of the sensor class. Tests pass a
/// scripted reading instead.
pub struct Joined<S, A> {
    /// Where `read_mdeg` goes.
    pub sensor: S,
    /// Where `set_opp` goes.
    pub actuator: A,
}

impl<S: SensorBank, A> SensorBank for Joined<S, A> {
    fn read_mdeg(&mut self, sensor: u8) -> Result<i32, SensorError> {
        self.sensor.read_mdeg(sensor)
    }
}

impl<S, A: OppActuator> OppActuator for Joined<S, A> {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        self.actuator.set_opp(domain, opp)
    }
}
