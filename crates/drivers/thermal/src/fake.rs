// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A board with no hardware (Cargo feature `fake`): QEMU has neither a
//! temperature sensor nor a clock to move, so the `thermal-smoke` gate row
//! gives the kernel's thermal task these instead and drives a temperature ramp
//! through them. The task, the runtime, the governor seam and the floors are
//! the real ones; only the two seams that touch hardware are replaced.
//!
//! * [`FakeSensor`] — sensor 0 reads `temp()`. The kernel registers it as an
//!   instance of the sensor class, like every board's sensor.
//! * [`FakeBoard`] — domain `d`'s clock is the last OPP the actuator was
//!   asked for.
//! * [`fixture`] — the zone a machine with no device tree has: passive, hot
//!   and critical trips, the passive one capping every domain of the model,
//!   polled every [`POLL_MS`]; with `fan`, also an active trip that runs one
//!   fan ([`FAN_MDEG`], a switched supply and a tachometer), which the kernel
//!   wires to a simulated PWM channel and GPIO pins.

use azos_energy::model::{EnergyModel, Opp, MAX_DOMAINS};
use azos_energy::opp::{ActuateError, OppActuator};
use azos_energy::thermal::{CoolingMap, Thermal, Trip, TripKind, Zone};
#[cfg(feature = "fan")]
use azos_energy::{fan::FanSpec, thermal::FanMap};

use crate::sensor::{SensorBank, SensorError};

/// Passive trip: capping starts, milli-degrees Celsius.
pub const PASSIVE_MDEG: i32 = 70_000;
/// Hot trip: capping was not enough, the machine slows.
pub const HOT_MDEG: i32 = 90_000;
/// Critical trip: an orderly shutdown is requested. The gate row stays below.
pub const CRITICAL_MDEG: i32 = 110_000;
/// Hysteresis of the passive trip.
pub const PASSIVE_HYST_MDEG: u32 = 2_000;
/// Hysteresis of the hot trip.
pub const HOT_HYST_MDEG: u32 = 3_000;
/// Polling delay of the fixture zone, idle and passive alike.
pub const POLL_MS: u32 = 20;
/// Active trip: the fixture's fan turns (feature `fan`).
#[cfg(feature = "fan")]
pub const FAN_MDEG: i32 = 55_000;
/// Hysteresis of the active trip.
#[cfg(feature = "fan")]
pub const FAN_HYST_MDEG: u32 = 2_000;
/// The fan's duty table: off, half, full.
#[cfg(feature = "fan")]
pub const FAN_LEVELS: [u8; 3] = [0, 128, 255];

/// The temperature sensor of a machine that has none.
pub struct FakeSensor(fn() -> i32);

impl FakeSensor {
    /// A sensor whose temperature is `temp()`, milli-degrees Celsius.
    pub const fn new(temp: fn() -> i32) -> Self {
        Self(temp)
    }
}

impl SensorBank for FakeSensor {
    fn read_mdeg(&mut self, sensor: u8) -> Result<i32, SensorError> {
        match sensor {
            0 => Ok((self.0)()),
            _ => Err(SensorError::Absent),
        }
    }
}

/// The clocks of a machine that has none.
pub struct FakeBoard {
    /// Per domain, the frequency last set, kHz (0: never asked).
    pub khz: [u32; MAX_DOMAINS],
    /// Requests the actuator took.
    pub sets: u32,
}

impl FakeBoard {
    /// A board whose clocks remember what they were asked.
    pub const fn new() -> Self {
        Self { khz: [0; MAX_DOMAINS], sets: 0 }
    }
}

impl OppActuator for FakeBoard {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        let slot = self.khz.get_mut(domain).ok_or(ActuateError::Unsupported)?;
        *slot = opp.freq_khz;
        self.sets += 1;
        Ok(())
    }
}

/// The fixture zone over `model`: passive (cap every domain, down to its
/// deepest state), hot and critical trips, read every [`POLL_MS`].
pub fn fixture(model: &EnergyModel) -> Thermal {
    let mut z = Zone::new(b"fake-thermal", 0);
    z.poll_ms = POLL_MS;
    z.poll_passive_ms = POLL_MS;
    let trips = [
        (PASSIVE_MDEG, PASSIVE_HYST_MDEG, TripKind::Passive),
        (HOT_MDEG, HOT_HYST_MDEG, TripKind::Hot),
        (CRITICAL_MDEG, 0, TripKind::Critical),
    ];
    for (temp_mdeg, hyst_mdeg, kind) in trips {
        z.push_trip(Trip { temp_mdeg, hyst_mdeg, kind }).expect("fixture: trips fit a zone");
    }
    for (dom, d) in model.domains().iter().enumerate() {
        let deepest = d.opps().len().saturating_sub(1) as u8;
        z.push_map(CoolingMap { trip: 0, domain: dom as u8, min_state: 0, max_state: deepest }, model)
            .expect("fixture: a map per domain fits a zone");
    }
    let mut t = Thermal::new();
    #[cfg(feature = "fan")]
    {
        let fan = t.push_fan(FanSpec::new(&FAN_LEVELS, 2, true).expect("fixture: a rising table")).expect("fixture: one fan fits");
        let trip = z.push_trip(Trip { temp_mdeg: FAN_MDEG, hyst_mdeg: FAN_HYST_MDEG, kind: TripKind::Active })
            .expect("fixture: trips fit a zone");
        z.push_fan_map(FanMap { trip, fan, min_state: 1, max_state: 2 }, t.fans()).expect("fixture: the fan map fits");
    }
    t.push_zone(z).expect("fixture: one zone fits");
    t
}
