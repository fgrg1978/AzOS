// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Stand-in board for Cargo feature `fake`. QEMU has no temperature sensor
//! and no clock to move, so the `thermal-smoke` gate row gives the kernel's
//! thermal task these and drives a temperature ramp through them. The task,
//! the runtime, the governor seam and the floors are the real ones. Only the
//! two hardware seams are replaced.
//!
//! [`FakeSensor`] sensor 0 returns `temp()`. The kernel registers it on the
//! sensor class, the same way it registers a board sensor. [`FakeBoard`]
//! stores the last OPP asked of each domain. [`fixture`] is the zone a
//! machine with no device tree gets: passive, hot and critical, the passive
//! trip capping every domain, polled every [`POLL_MS`]. With `fan`, an active
//! trip runs one fan ([`FAN_MDEG`], switched supply, tachometer) which the
//! kernel wires to a simulated PWM channel and GPIO pins.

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
/// How far under the passive trip the temperature must fall before the cap releases, milli-degrees.
pub const PASSIVE_HYST_MDEG: u32 = 2_000;
/// How far under the hot trip the temperature must fall before degrade backs off, milli-degrees.
pub const HOT_HYST_MDEG: u32 = 3_000;
/// Poll period of the fixture zone, used both while idle and while a trip is active.
pub const POLL_MS: u32 = 20;
/// Active trip where the fixture fan starts, milli-degrees. Feature `fan`.
#[cfg(feature = "fan")]
pub const FAN_MDEG: i32 = 55_000;
/// How far under the active trip the fan stays on, milli-degrees.
#[cfg(feature = "fan")]
pub const FAN_HYST_MDEG: u32 = 2_000;
/// Duty steps the fixture fan accepts: off, half, full.
#[cfg(feature = "fan")]
pub const FAN_LEVELS: [u8; 3] = [0, 128, 255];

/// Temperature source the `thermal-smoke` row uses in place of a sensor.
pub struct FakeSensor(fn() -> i32);

impl FakeSensor {
    /// Sensor 0 returns `temp()`, milli-degrees Celsius. Any other index is absent.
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

/// Clock stand-in. It stores the request and does not touch hardware.
pub struct FakeBoard {
    /// Last frequency asked of each domain, kHz. Zero means nothing has been asked.
    pub khz: [u32; MAX_DOMAINS],
    /// How many `set_opp` calls were accepted.
    pub sets: u32,
}

impl FakeBoard {
    /// No domain has been asked yet.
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

/// Zone for a machine with no device tree.
///
/// Passive caps every domain of `model` down to its deepest state. Hot and
/// critical sit above it. Polled every [`POLL_MS`]. With `fan`, an active
/// trip runs the one fan.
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
