// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One thermal tick: read the zones that are due, decide, move the clocks,
//! settle the degrade level.
//!
//! [`Runtime::tick`] is one call per wake of the kernel's thermal task. A
//! zone that is not due is skipped, so the caller can invoke it on every
//! wake. [`Runtime::poll_interval_ms`] says when that wake is worth taking.
//!
//! A domain's clock moves only when there is a reason. If the governor named
//! an OPP (`want`), that choice is what is applied, after the heat cap and
//! the floors ([`azos_energy::thermal::Thermal::limit`]). If nobody is asking
//! (`want` is `None`, the `Fixed` governor) and the heat caps the domain,
//! the domain's current OPP is the request, so heat can still pull a clock
//! down. The OPP it was at is remembered and restored once the cap lifts.
//! Otherwise the clock is left alone. That is invariant I4: no model, no
//! thermal zone, no change.
//!
//! A runtime with no zone (Kconfig `THERMAL` off, or a tree that declares
//! none) only ever takes the governor path. The tick applies the governor's
//! choice through a board object that reads no sensor ([`NoSensor`]). What
//! the tick made of the choice is left in [`Runtime::applied`] for the
//! caller to acknowledge to the governor.
//!
//! The OPP put back is the one [`azos_energy::opp::Dvfs`] already knows.
//! Wiring has to [`Dvfs::assume`](azos_energy::opp::Dvfs::assume) the
//! firmware's boot OPP before the first tick. On the Pi that is
//! `arm_clock_rate()` mapped to the nearest OPP. If that OPP is unknown
//! there is nothing to restore, and a clock the heat pulled down stays down
//! until a governor asks for another. Restoring the fastest OPP instead
//! would raise a clock firmware had left lower, which breaks I4.
//!
//! A clock that cannot be moved while the heat wants it lower
//! ([`azos_energy::opp::ActuateError`]) counts the way a floor holding it up
//! does. The degrade level rises. The machine does not sit hot with no
//! record of it.
//!
//! A zone whose sensor is lost (`SENSOR_FAIL_LIMIT` failed reads) caps its
//! domains at the deepest state of its cooling maps. A machine that cannot
//! see its temperature does not keep the clock where the governor left it.
//!
//! [`Runtime::tick`] returns [`Settled`]. `level` is the degrade level the
//! power service applies. `shutdown`, latched on a critical trip, asks for
//! an orderly shutdown. Both belong to the kernel's `thermal` task
//! (`kernel/src/boot/thermal.rs`), the only caller that can reach the
//! shutdown path. This crate decides and records. It does not power the
//! machine off.
//!
//! With `fan`, [`Runtime::tick_with_fans`] drives the board's fans
//! ([`FanActuator`]) after the zones are read. Each fan is sent
//! [`azos_energy::thermal::Thermal::fan_output`] when the output changed or
//! the last command was refused. With `fan-tach`, pulses are read first,
//! against the output that was in force while they were counted. A fan's
//! PWM channel and supply belong to the framework alone. The
//! [`FanActuator`] implementor is the only holder of that authority.

use azos_dtb::DtThermal;
use azos_energy::model::{EnergyModel, Opp, PerfDomain, MAX_DOMAINS};
use azos_energy::opp::{check_applied, ActuateError, Dvfs, GovApply, OppActuator};
use azos_energy::thermal::{Event, Settled, Thermal};

use crate::dt::{self, Built};
use crate::sensor::{SensorBank, SensorError};
#[cfg(feature = "fan")]
use azos_energy::fan::{FanOut, MAX_FANS};

/// Shortest sleep between ticks, milliseconds.
///
/// A tree that asks for a few milliseconds, or omits the delay (some
/// bindings then read as 0), still does not get a task that wakes every
/// millisecond. The clocks this framework moves settle slower than that.
pub const MIN_TICK_MS: u32 = 10;

/// Sensor index for a board with one temperature sensor.
///
/// A zone names the sensor by phandle and cell. A one-sensor controller's
/// cell is 0 or absent. No phandle, or a cell past the first sensor, means
/// there is nothing to read. The K1 uses [`crate::k1::sensor_of`] instead,
/// because its cell is the channel.
pub fn single_sensor(phandle: u32, cell: u32) -> Option<u8> {
    (phandle != 0 && cell == 0).then_some(0)
}

/// OPP of `d` nearest `khz`. A tie goes to the lower one, so a restore after heat never lands above where the clock ran.
///
/// `None` when the domain has no OPP.
pub fn nearest_opp(d: &PerfDomain, khz: u32) -> Option<usize> {
    d.opps()
        .iter()
        .enumerate()
        .min_by_key(|(_, o)| (o.freq_khz.abs_diff(khz), o.freq_khz))
        .map(|(i, _)| i)
}

/// How a [`azos_energy::thermal::Record`] moved the machine, for the kernel's decision line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stance {
    /// A trip fired and the clock is capped.
    Acted,
    /// The clock alone could not answer the heat: a floor holds it up, the
    /// level rose, a sensor was lost, or shutdown was requested.
    Declined,
    /// A trip cleared, a domain cooled, the level fell, or a sensor came back.
    Relaxed,
}

/// Stance of `ev`. For [`Event::Level`], `level_rose` distinguishes a rise (declined) from a fall (relaxed).
pub fn stance(ev: Event, level_rose: bool) -> Stance {
    match ev {
        Event::TripUp | Event::FanOn => Stance::Acted,
        Event::Uncooled | Event::Shutdown | Event::SensorLost | Event::FanRefused | Event::FanStall => Stance::Declined,
        Event::Level if level_rose => Stance::Declined,
        Event::TripDown
        | Event::Cooled
        | Event::Level
        | Event::SensorBack
        | Event::FanOff
        | Event::FanAccepted
        | Event::FanSpin
        | Event::FanStallCleared => Stance::Relaxed,
    }
}

/// Console name of `ev`.
pub const fn event_name(ev: Event) -> &'static str {
    match ev {
        Event::TripUp => "trip-up",
        Event::TripDown => "trip-down",
        Event::Uncooled => "uncooled",
        Event::Cooled => "cooled",
        Event::Level => "level",
        Event::Shutdown => "shutdown",
        Event::SensorLost => "sensor-lost",
        Event::SensorBack => "sensor-back",
        Event::FanOff => "fan-off",
        Event::FanOn => "fan-on",
        Event::FanRefused => "fan-refused",
        Event::FanAccepted => "fan-accepted",
        Event::FanStall => "fan-stall",
        Event::FanSpin => "fan-spin",
        Event::FanStallCleared => "fan-stall-cleared",
    }
}

/// What [`Runtime::from_dt`] kept of the device tree, and what it left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// Zones kept.
    pub zones: u8,
    /// Zones with no sensor the board knows, no trip, or no room.
    pub zones_dropped: u8,
    /// Trips whose `type` was not one the framework knows.
    pub trips_dropped: u8,
    /// Cooling entries naming an unknown CPU, a CPU in no domain, or an unknown trip.
    pub coolers_dropped: u8,
    /// The DTB reader, or a zone, ran out of room.
    pub truncated: bool,
    /// Fans that made it into the thermal object.
    #[cfg(feature = "fan")]
    pub fans: u8,
    /// `pwm-fan` nodes whose duty table falls, or does not fit.
    #[cfg(feature = "fan")]
    pub fans_dropped: u8,
    /// For each kept fan, its index in the tree's fan list (`dt::Built::fan_nodes`). The board finds PWM, supply and tachometer there.
    #[cfg(feature = "fan")]
    pub fan_nodes: [u8; MAX_FANS],
}

/// What the caller hands the tick.
#[derive(Clone, Copy, Debug)]
pub struct Inputs {
    /// OPP the governor chose for each domain. `None` means it did not ask.
    pub want: [Option<usize>; MAX_DOMAINS],
    /// Real-time density admitted on each domain's most loaded hart, parts
    /// per million. This is the SCHED-RT ledger's `density`.
    pub admitted_ppm: [u32; MAX_DOMAINS],
}

impl Inputs {
    /// No governor request, and no reservation on any domain.
    pub const IDLE: Self = Self { want: [None; MAX_DOMAINS], admitted_ppm: [0; MAX_DOMAINS] };
}

/// Duty, supply switch and tachometer for the board's fans.
#[cfg(feature = "fan")]
pub trait FanActuator {
    /// Drive fan `fan` (an index of [`azos_energy::thermal::Thermal::fans`]) as `out` says.
    ///
    /// The duty goes to its PWM channel. A fan with a supply switch is switched to `out.power`.
    fn set_fan(&mut self, fan: u8, out: FanOut) -> Result<(), ActuateError>;
    /// Tachometer pulses of fan `fan` since the last call. `None` if it has no tachometer, or the count could not be read.
    #[cfg(feature = "fan-tach")]
    fn tach_pulses(&mut self, fan: u8) -> Option<u32>;
}

/// No remembered OPP. `u8::MAX` is outside any domain's table.
const NONE: u8 = u8::MAX;

/// Clock mover for a build or a board with no thermal zone.
///
/// The tick only applies the governor's choice. A zone-less [`Thermal`] never asks for a reading, so this bank has nothing to return.
pub struct NoSensor<A>(pub A);

impl<A> SensorBank for NoSensor<A> {
    fn read_mdeg(&mut self, _sensor: u8) -> Result<i32, SensorError> {
        Err(SensorError::Absent)
    }
}

impl<A: OppActuator> OppActuator for NoSensor<A> {
    fn set_opp(&mut self, domain: usize, opp: &Opp) -> Result<(), ActuateError> {
        self.0.set_opp(domain, opp)
    }
}

/// Zones, the clocks' bookkeeping, and the OPP to put back when a cap lifts.
pub struct Runtime {
    /// Zones and the record ring.
    pub thermal: Thermal,
    /// OPP each domain is believed to be running.
    pub dvfs: Dvfs,
    /// OPP the heat found the domain at, restored when the cap lifts. [`NONE`] if there is nothing to restore.
    restore: [u8; MAX_DOMAINS],
    /// Heat is holding this domain down, and no governor is asking.
    pressed: [bool; MAX_DOMAINS],
    last: Settled,
    /// Calls to [`Runtime::tick`], wrapping.
    pub ticks: u32,
    /// For each domain, the OPP the last tick asked of the actuator for the
    /// governor's choice, and what became of it. `None` when the governor
    /// named nothing. The caller answers the governor with this
    /// ([`azos_energy::opp`]'s assertion).
    pub applied: [Option<(usize, GovApply)>; MAX_DOMAINS],
    /// Last output the fan accepted. `None` if it has never been driven, or the last command was refused.
    #[cfg(feature = "fan")]
    fan_sent: [Option<FanOut>; MAX_FANS],
    /// How long a driven fan may give no tachometer pulse before it counts as
    /// stalled, ms. The kernel's `FAN_STALL_MS`. Zero means the first silent window already counts.
    #[cfg(feature = "fan-tach")]
    pub fan_stall_ms: u32,
}

impl Runtime {
    /// Runtime over `thermal`, with no boot OPP recorded yet. Wiring calls [`Runtime::assume_boot`] before the first tick.
    pub const fn new(thermal: Thermal) -> Self {
        Self {
            thermal,
            dvfs: Dvfs::new(),
            restore: [NONE; MAX_DOMAINS],
            pressed: [false; MAX_DOMAINS],
            last: Settled { level: 0, shutdown: false },
            ticks: 0,
            applied: [None; MAX_DOMAINS],
            #[cfg(feature = "fan")]
            fan_sent: [None; MAX_FANS],
            #[cfg(feature = "fan-tach")]
            fan_stall_ms: 0,
        }
    }

    /// Runtime for a board whose device tree is `dt`.
    ///
    /// Zones come from [`dt::build`] with [`single_sensor`]. Each domain's
    /// boot OPP comes from `boot_khz(domain)`, the clock firmware left (the
    /// Pi's `arm_clock_rate()`, or the SoC clock framework's rate), so a
    /// clock the heat pulls down has an OPP to return to. A domain whose
    /// clock cannot be read stays unknown and is not restored. Guessing the
    /// fastest OPP would raise a clock firmware had left lower (I4).
    pub fn from_dt(dt: &DtThermal, model: &EnergyModel, boot_khz: impl Fn(usize) -> Option<u32>) -> (Self, Report) {
        let (mut rt, report) = Self::from_built(dt::build(dt, model, single_sensor));
        rt.assume_boot(model, boot_khz);
        (rt, report)
    }

    /// Runtime over what [`dt::build`] kept, plus the counts of what it left out.
    pub(crate) fn from_built(b: Built) -> (Self, Report) {
        let report = Report {
            zones: b.thermal.zones().len() as u8,
            zones_dropped: b.zones_dropped,
            trips_dropped: b.trips_dropped,
            coolers_dropped: b.coolers_dropped,
            truncated: b.truncated,
            #[cfg(feature = "fan")]
            fans: b.thermal.fans().len() as u8,
            #[cfg(feature = "fan")]
            fans_dropped: b.fans_dropped,
            #[cfg(feature = "fan")]
            fan_nodes: b.fan_nodes,
        };
        (Self::new(b.thermal), report)
    }

    /// Record each domain's boot OPP from `boot_khz`, via [`nearest_opp`].
    pub fn assume_boot(&mut self, model: &EnergyModel, boot_khz: impl Fn(usize) -> Option<u32>) {
        for (dom, d) in model.domains().iter().enumerate() {
            if let Some(i) = boot_khz(dom).and_then(|khz| nearest_opp(d, khz)) {
                self.dvfs.assume(dom, i);
            }
        }
    }

    /// Milliseconds until a zone needs reading again.
    ///
    /// Passive delay while a trip is active, the idle delay otherwise, and
    /// never under [`MIN_TICK_MS`]. `None` means there is no zone, so there
    /// is no task to wake.
    pub fn poll_interval_ms(&self) -> Option<u32> {
        (0..self.thermal.zones().len())
            .map(|z| self.thermal.zones()[z].interval_ms(self.thermal.active(z) != 0))
            .min()
            .map(|ms| ms.max(MIN_TICK_MS))
    }

    /// Degrade level and shutdown latch from the last tick.
    pub fn last(&self) -> Settled {
        self.last
    }

    /// One evaluation at `now_ms`. `hw` reads the sensors and moves the clocks.
    pub fn tick<H: SensorBank + OppActuator>(
        &mut self,
        hw: &mut H,
        model: &EnergyModel,
        now_ms: u64,
        inp: &Inputs,
    ) -> Settled {
        self.evaluate(hw, model, now_ms, inp);
        self.last = self.thermal.settle(now_ms);
        self.last
    }

    /// [`Runtime::tick`], driving the fans before the level is settled so a refusal or a stall in this evaluation counts.
    #[cfg(feature = "fan")]
    pub fn tick_with_fans<H: SensorBank + OppActuator, F: FanActuator>(
        &mut self,
        hw: &mut H,
        fans: &mut F,
        model: &EnergyModel,
        now_ms: u64,
        inp: &Inputs,
    ) -> Settled {
        self.evaluate(hw, model, now_ms, inp);
        self.drive_fans(fans, now_ms);
        self.last = self.thermal.settle(now_ms);
        self.last
    }

    #[cfg(feature = "fan")]
    fn drive_fans<F: FanActuator>(&mut self, fans: &mut F, now_ms: u64) {
        for fan in 0..self.thermal.fans().len() {
            #[cfg(feature = "fan-tach")]
            if let Some(pulses) = fans.tach_pulses(fan as u8) {
                let driven = self.fan_sent[fan].is_some_and(|o| o.on());
                self.thermal.fan_tach(fan, driven, pulses, now_ms, self.fan_stall_ms);
            }
            let Some(out) = self.thermal.fan_output(fan) else { continue };
            if self.fan_sent[fan] == Some(out) {
                continue;
            }
            match fans.set_fan(fan as u8, out) {
                Ok(()) => {
                    self.fan_sent[fan] = Some(out);
                    self.thermal.fan_applied(fan, out, now_ms);
                }
                Err(_) => {
                    self.fan_sent[fan] = None;
                    if out.on() {
                        self.thermal.fan_unactuated(fan);
                    }
                }
            }
        }
    }

    fn evaluate<H: SensorBank + OppActuator>(&mut self, hw: &mut H, model: &EnergyModel, now_ms: u64, inp: &Inputs) {
        self.ticks = self.ticks.wrapping_add(1);
        self.applied = [None; MAX_DOMAINS];
        for z in 0..self.thermal.zones().len() {
            if !self.thermal.due(z, now_ms) {
                continue;
            }
            let sensor = self.thermal.zones()[z].sensor;
            match hw.read_mdeg(sensor) {
                Ok(t) => {
                    self.thermal.update(z, t, now_ms);
                }
                Err(_) => self.thermal.sensor_failed(z, now_ms),
            }
        }
        for (dom, d) in model.domains().iter().enumerate() {
            let pressure = self.thermal.cap_state(dom) > 0;
            let cur = self.dvfs.current(dom);
            let want = match (inp.want[dom], pressure) {
                (Some(w), _) => {
                    // The governor owns the clock. There is nothing of ours to put back.
                    self.pressed[dom] = false;
                    self.restore[dom] = NONE;
                    Some(w)
                }
                (None, true) => {
                    // Remember where the clock was the moment heat took hold.
                    if !self.pressed[dom] {
                        self.pressed[dom] = true;
                        self.restore[dom] = cur.map_or(NONE, |c| c as u8);
                    }
                    Some(cur.unwrap_or(d.opps().len().saturating_sub(1)))
                }
                (None, false) => {
                    self.pressed[dom] = false;
                    match core::mem::replace(&mut self.restore[dom], NONE) {
                        NONE => None,
                        r => Some(r as usize),
                    }
                }
            };
            let Some(want) = want else { continue };
            let lim = self.thermal.limit(d, dom, want, inp.admitted_ppm[dom]);
            let r = self.dvfs.set(hw, model, dom, lim.opp);
            if r.is_err() && pressure && cur.is_none_or(|c| lim.opp < c) {
                self.thermal.unactuated(dom);
            }
            if let Some(w) = inp.want[dom] {
                self.applied[dom] = Some((lim.opp, check_applied(w, lim.opp, r)));
            }
        }
    }
}
