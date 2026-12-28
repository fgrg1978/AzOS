// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fans as cooling devices (FAN, FAN_TACH): trip curve, hysteresis, supply cut at duty 0, tachometer, stall and the `pwm-fan` reader. One `fan-*-canary` feature per behaviour.

use super::model;
use azos_energy::fan::{FanFault, FanOut, FanSpec, DUTY_FULL};
use azos_energy::model::{EnergyModel, Opp};
use azos_energy::opp::{ActuateError, OppActuator};
use azos_energy::thermal::*;
use azos_thermal::runtime::{FanActuator, Inputs, Runtime};
use azos_thermal::sensor::{SensorBank, SensorError};

const LOW: i32 = 45_000;
const HIGH: i32 = 60_000;
const HYST: u32 = 3_000;
const LEVELS: [u8; 4] = [0, 102, 170, 255];

/// A case fan with a switched supply and a two-pulse tachometer.
fn case_fan() -> FanSpec {
    FanSpec::new(&LEVELS, 2, true).unwrap()
}

/// Match the fixture's active trips at 45 and 60 °C. The passive 80 °C trip caps domain 0 and 100 °C is critical.
fn thermal(m: &EnergyModel) -> Thermal {
    let mut t = Thermal::new();
    let fan = t.push_fan(case_fan()).unwrap();
    let mut z = Zone::new(b"board-thermal", 0);
    z.poll_ms = 100;
    z.poll_passive_ms = 100;
    let low = z.push_trip(Trip { temp_mdeg: LOW, hyst_mdeg: HYST, kind: TripKind::Active }).unwrap();
    let high = z.push_trip(Trip { temp_mdeg: HIGH, hyst_mdeg: HYST, kind: TripKind::Active }).unwrap();
    let alert = z.push_trip(Trip { temp_mdeg: 80_000, hyst_mdeg: 2_000, kind: TripKind::Passive }).unwrap();
    z.push_trip(Trip { temp_mdeg: 100_000, hyst_mdeg: 0, kind: TripKind::Critical }).unwrap();
    z.push_fan_map(FanMap { trip: low, fan, min_state: 1, max_state: 1 }, t.fans()).unwrap();
    z.push_fan_map(FanMap { trip: high, fan, min_state: 2, max_state: 3 }, t.fans()).unwrap();
    z.push_map(CoolingMap { trip: alert, domain: 0, min_state: 0, max_state: 3 }, m).unwrap();
    t.push_zone(z).unwrap();
    t
}

fn duty(t: &Thermal) -> u8 {
    t.fan_output(0).unwrap().duty
}

fn records(t: &Thermal) -> Vec<(Event, u8)> {
    (0..t.logged().min(LOG_LEN as u32) as usize).rev().filter_map(|i| t.record(i)).map(|r| (r.event, r.arg)).collect()
}

#[test]
fn the_fan_follows_the_curve_of_its_active_trips() {
    let m = model(0);
    let mut t = thermal(&m);
    t.update(0, 30_000, 0);
    assert_eq!(duty(&t), 0, "below every active trip the fan is off");
    t.update(0, LOW + 5_000, 100);
    assert_eq!(duty(&t), LEVELS[1], "the low trip runs the fan at its state 1");
    // The active-trip map rises one fan state per read. The highest requested state across maps wins.
    t.update(0, HIGH + 5_000, 200);
    assert_eq!(duty(&t), LEVELS[2]);
    t.update(0, HIGH + 5_000, 300);
    assert_eq!(duty(&t), DUTY_FULL);
    t.update(0, HIGH + 5_000, 400);
    assert_eq!(duty(&t), DUTY_FULL, "clamped to the map's max state");
}

#[test]
fn the_fan_holds_its_duty_inside_the_hysteresis_band() {
    let m = model(0);
    let mut t = thermal(&m);
    t.update(0, LOW + 1_000, 0);
    assert_eq!(duty(&t), LEVELS[1]);
    t.update(0, LOW - 2_000, 100);
    assert_eq!(duty(&t), LEVELS[1], "a reading inside the hysteresis band keeps the fan");
    t.update(0, LOW - 2_500, 200);
    assert_eq!(duty(&t), LEVELS[1]);
    t.update(0, LOW - HYST as i32 - 1, 300);
    assert_eq!(duty(&t), 0);
}

#[test]
fn a_lost_sensor_runs_the_fan_at_its_deepest_state() {
    let m = model(0);
    let mut t = thermal(&m);
    t.update(0, 30_000, 0);
    for k in 0..SENSOR_FAIL_LIMIT as u64 {
        t.sensor_failed(0, 100 + k);
    }
    assert_eq!(t.fan_state(0), 3);
    assert_eq!(duty(&t), DUTY_FULL);
}

#[test]
fn a_duty_table_is_refused_empty_falling_or_too_long() {
    assert_eq!(FanSpec::new(&[], 0, false), Err(FanFault::NoLevels));
    assert_eq!(FanSpec::new(&[0, 200, 100], 0, false), Err(FanFault::Falling));
    assert_eq!(FanSpec::new(&[0; 9], 0, false), Err(FanFault::TooManyLevels));
    let f = FanSpec::new(&[30, 255], 0, false).unwrap();
    assert_eq!(f.max_state(), 1);
    assert_eq!(f.output(7), FanOut { duty: 255, power: true }, "a state past the table is its last entry");
}

#[test]
fn a_fan_map_past_the_table_or_naming_no_fan_is_refused() {
    let mut t = Thermal::new();
    t.push_fan(case_fan()).unwrap();
    let mut z = Zone::new(b"z", 0);
    let a = z.push_trip(Trip { temp_mdeg: LOW, hyst_mdeg: 0, kind: TripKind::Active }).unwrap();
    let c = z.push_trip(Trip { temp_mdeg: 100_000, hyst_mdeg: 0, kind: TripKind::Critical }).unwrap();
    let map = |trip, fan, max| FanMap { trip, fan, min_state: 0, max_state: max };
    assert_eq!(z.push_fan_map(map(a, 0, 4), t.fans()), Err(ThermalFault::BadMapStates));
    assert_eq!(z.push_fan_map(map(a, 1, 1), t.fans()), Err(ThermalFault::BadMapFan));
    assert_eq!(z.push_fan_map(map(c, 0, 1), t.fans()), Err(ThermalFault::BadMapTrip));
    assert_eq!(z.push_fan_map(map(a, 0, 3), t.fans()), Ok(()));
}


#[test]
fn a_switched_fan_has_its_supply_cut_at_duty_zero() {
    let f = case_fan();
    assert_eq!(f.output(0), FanOut { duty: 0, power: false }, "duty 0 cuts a switched supply");
    assert_eq!(f.output(1), FanOut { duty: LEVELS[1], power: true });
    let unswitched = FanSpec::new(&LEVELS, 0, false).unwrap();
    assert_eq!(unswitched.output(0), FanOut { duty: 0, power: true }, "no switch: nothing to cut");
    let floor = FanSpec::new(&[60, 255], 0, true).unwrap();
    assert!(floor.output(0).power);
}


struct Hw {
    temp: i32,
}

impl SensorBank for Hw {
    fn read_mdeg(&mut self, _sensor: u8) -> Result<i32, SensorError> {
        Ok(self.temp)
    }
}

impl OppActuator for Hw {
    fn set_opp(&mut self, _d: usize, _o: &Opp) -> Result<(), ActuateError> {
        Ok(())
    }
}

#[derive(Default)]
struct Fans {
    sent: Vec<FanOut>,
    refuse: bool,
    #[cfg_attr(not(feature = "fan-tach"), expect(dead_code, reason = "The fixture retains tachometer state when only PWM control is built"))]
    pulses: Option<u32>,
}

impl FanActuator for Fans {
    fn set_fan(&mut self, fan: u8, out: FanOut) -> Result<(), ActuateError> {
        assert_eq!(fan, 0);
        if self.refuse {
            return Err(ActuateError::Refused);
        }
        self.sent.push(out);
        Ok(())
    }
    #[cfg(feature = "fan-tach")]
    fn tach_pulses(&mut self, _fan: u8) -> Option<u32> {
        self.pulses
    }
}

fn tick(r: &mut Runtime, hw: &mut Hw, fans: &mut Fans, m: &EnergyModel, now: u64) -> Settled {
    r.tick_with_fans(hw, fans, m, now, &Inputs::IDLE)
}

#[test]
fn the_runtime_records_the_supply_cut_and_its_restore() {
    let m = model(0);
    let mut r = Runtime::new(thermal(&m));
    let (mut hw, mut fans) = (Hw { temp: 30_000 }, Fans::default());
    tick(&mut r, &mut hw, &mut fans, &m, 0);
    assert_eq!(fans.sent, [FanOut { duty: 0, power: false }]);
    hw.temp = LOW + 1_000;
    tick(&mut r, &mut hw, &mut fans, &m, 100);
    tick(&mut r, &mut hw, &mut fans, &m, 200);
    assert_eq!(fans.sent.len(), 2, "an unchanged output is not sent again");
    hw.temp = 30_000;
    tick(&mut r, &mut hw, &mut fans, &m, 300);
    let ev: Vec<Event> = records(&r.thermal).into_iter().map(|(e, _)| e).collect();
    assert_eq!(ev.iter().filter(|e| **e == Event::FanOff).count(), 2, "{ev:?}");
    assert_eq!(ev.iter().filter(|e| **e == Event::FanOn).count(), 1, "{ev:?}");
    assert_eq!(azos_thermal::runtime::event_name(Event::FanOff), "fan-off");
}

#[test]
fn a_refused_fan_command_is_recorded_and_holds_the_level_cautious() {
    let m = model(0);
    let mut r = Runtime::new(thermal(&m));
    let (mut hw, mut fans) = (Hw { temp: LOW + 1_000 }, Fans { refuse: true, ..Fans::default() });
    let s = tick(&mut r, &mut hw, &mut fans, &m, 0);
    assert_eq!(s.level, LEVEL_CAUTIOUS);
    assert!(records(&r.thermal).contains(&(Event::FanRefused, 0)));
    fans.refuse = false;
    let s = tick(&mut r, &mut hw, &mut fans, &m, 100);
    assert_eq!(s.level, 0);
    assert_eq!(fans.sent, [FanOut { duty: LEVELS[1], power: true }], "the refused command is sent again");
    assert!(records(&r.thermal).contains(&(Event::FanAccepted, 0)));
}

/// One passive trip, answered only by `fan` from off to `max`.
fn fan_alone(fan: FanSpec, max: u8) -> Runtime {
    let mut t = Thermal::new();
    let fan = t.push_fan(fan).unwrap();
    let mut z = Zone::new(b"board-thermal", 0);
    z.poll_ms = 100;
    z.poll_passive_ms = 100;
    let trip = z.push_trip(Trip { temp_mdeg: HIGH, hyst_mdeg: HYST, kind: TripKind::Passive }).unwrap();
    z.push_fan_map(FanMap { trip, fan, min_state: 0, max_state: max }, t.fans()).unwrap();
    t.push_zone(z).unwrap();
    Runtime::new(t)
}

/// A fan that turns answers passive heat without a clock; one that refuses its command, or that can never turn, does not.
///
/// Mutants `thermal-fan-uncooled`, `thermal-still-fan-cools`, `thermal-refused-fan-cools`.
#[test]
fn a_working_fan_cools_a_passive_trip() {
    let m = model(0);
    let mut hw = Hw { temp: HIGH + 1_000 };
    let mut r = fan_alone(case_fan(), 3);
    let mut fans = Fans { pulses: Some(5), ..Fans::default() };
    for k in 0..10 {
        assert_eq!(tick(&mut r, &mut hw, &mut fans, &m, k * 100).level, 0, "the fan cools the trip");
    }
    assert_eq!(duty(&r.thermal), DUTY_FULL);

    let mut refused = Fans { refuse: true, ..Fans::default() };
    let mut r = fan_alone(case_fan(), 3);
    assert_eq!(tick(&mut r, &mut hw, &mut refused, &m, 0).level, LEVEL_CAUTIOUS, "the fan refused its command");

    for (still, max) in [(case_fan(), 0), (FanSpec::new(&[0, 0], 0, false).unwrap(), 1)] {
        let mut r = fan_alone(still, max);
        let s = tick(&mut r, &mut hw, &mut Fans::default(), &m, 0);
        assert_eq!(s.level, LEVEL_CAUTIOUS, "a fan that never turns cools nothing");
    }
}

/// Without a tachometer a driven fan cannot be detected as stalled.
#[cfg(not(feature = "fan-tach"))]
#[test]
fn without_the_tachometer_no_stall_is_ever_recorded() {
    let m = model(0);
    let mut r = Runtime::new(thermal(&m));
    let (mut hw, mut fans) = (Hw { temp: HIGH + 1_000 }, Fans::default());
    for k in 0..100 {
        assert_eq!(tick(&mut r, &mut hw, &mut fans, &m, k * 100).level, 0);
    }
    assert!(records(&r.thermal).iter().all(|(e, _)| *e != Event::FanStall));
}

#[cfg(feature = "fan-tach")]
mod tach {
    use super::*;
    use azos_energy::fan::{rpm, Tach, TachChange};

    #[test]
    fn rpm_is_pulses_over_the_window_per_revolution() {
        assert_eq!(rpm(100, 2, 1_000), Some(3_000), "100 pulses in 1 s at 2 per revolution");
        assert_eq!(rpm(50, 4, 500), Some(1_500));
        assert_eq!(rpm(0, 2, 1_000), Some(0));
        assert_eq!(rpm(10, 0, 1_000), None, "no tachometer");
        assert_eq!(rpm(10, 2, 0), None, "no window");
    }

    #[test]
    fn a_driven_fan_without_pulses_stalls_after_the_stall_time() {
        let mut t = Tach::NEW;
        assert_eq!(t.sample(true, 0, 2, 0, 1_000), TachChange::None, "the first read opens the window");
        assert_eq!(t.sample(true, 0, 2, 500, 1_000), TachChange::None);
        assert_eq!(t.sample(true, 0, 2, 1_000, 1_000), TachChange::Stalled, "silent and driven for the stall time");
        assert!(t.stalled());
        assert_eq!(t.sample(true, 0, 2, 2_000, 1_000), TachChange::None, "recorded once");
        assert_eq!(t.sample(true, 40, 2, 2_500, 1_000), TachChange::Spinning);
        assert_eq!(t.rpm(), Some(2_400));
        assert!(!t.stalled());
    }

    #[test]
    fn a_stall_clears_when_the_fan_is_commanded_off_and_restarts_when_driven() {
        let mut t = Tach::NEW;
        t.sample(true, 0, 2, 0, 1_000);
        assert_eq!(t.sample(true, 0, 2, 1_000, 1_000), TachChange::Stalled);
        assert_eq!(t.sample(false, 0, 2, 1_500, 1_000), TachChange::Cleared);
        assert!(!t.stalled());
        assert_eq!(t.sample(true, 0, 2, 2_000, 1_000), TachChange::None, "the stall time starts over");
        assert_eq!(t.sample(true, 0, 2, 2_500, 1_000), TachChange::Stalled);
    }

    #[test]
    fn a_fan_that_is_not_driven_never_stalls() {
        let mut t = Tach::NEW;
        for k in 0..20 {
            assert_eq!(t.sample(false, 0, 2, k * 1_000, 1_000), TachChange::None);
        }
        // Measure stall time from when the fan was first driven (19 s here).
        assert_eq!(t.sample(true, 0, 2, 19_500, 1_000), TachChange::None);
        assert_eq!(t.sample(true, 0, 2, 20_000, 1_000), TachChange::Stalled);
    }

    #[test]
    fn a_stalled_fan_is_recorded_and_holds_the_level_cautious_until_it_spins() {
        let m = model(0);
        let mut r = Runtime::new(thermal(&m));
        r.fan_stall_ms = 300;
        let (mut hw, mut fans) = (Hw { temp: LOW + 1_000 }, Fans { pulses: Some(0), ..Fans::default() });
        for k in 0..3 {
            let s = tick(&mut r, &mut hw, &mut fans, &m, k * 100);
            assert_eq!(s.level, 0, "not yet stalled at {} ms", k * 100);
        }
        let s = tick(&mut r, &mut hw, &mut fans, &m, 300);
        assert!(r.thermal.fan_stalled(0));
        assert_eq!(s.level, LEVEL_CAUTIOUS);
        assert!(records(&r.thermal).contains(&(Event::FanStall, 0)));
        assert_eq!(
            azos_thermal::runtime::stance(Event::FanStall, false),
            azos_thermal::runtime::Stance::Declined
        );
        fans.pulses = Some(5);
        let s = tick(&mut r, &mut hw, &mut fans, &m, 400);
        assert_eq!(s.level, 0);
        assert!(records(&r.thermal).contains(&(Event::FanSpin, 0)));
        assert_eq!(r.thermal.fan_rpm(0), Some(1_500));
    }
}


fn fixture() -> azos_dtb::DtThermal {
    let p = format!("{}/fixtures/fan.dtb", env!("CARGO_MANIFEST_DIR"));
    let mut v = std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    v.extend_from_slice(&[0; 8]);
    azos_dtb::dtb_thermal(azos_dtb::check(&v).expect("a whole tree")).expect("readable blob")
}

#[test]
fn the_pwm_fan_nodes_of_the_fixture() {
    let dt = fixture();
    assert!(!dt.truncated);
    assert_eq!(dt.fans().len(), 3, "the disabled fan is not read");
    let f = dt.fans()[0];
    assert_ne!(f.phandle, 0);
    assert_ne!(f.pwm, 0);
    assert_eq!((f.pwm_channel, f.period_ns), (1, 40_000));
    assert_eq!(f.levels(), LEVELS);
    assert_eq!(f.ppr, 2);
    assert!(f.tach);
    assert_ne!(f.supply, 0);
    assert_eq!(f.pwm_base, 0x1002_0000, "the controller is matched by its window");
    let supply = f.supply_gpio.expect("the regulator's GPIO");
    assert_eq!((supply.ctrl_base, supply.cells(), supply.active_high), (0x1003_0000, &[7, 0][..], true));
    let tach = f.tach_gpio.expect("the interrupt parent is the GPIO controller");
    assert_eq!((tach.ctrl_base, tach.cells()), (0x1003_0000, &[33, 2][..]));
    let plain = dt.fans()[1];
    assert_eq!((plain.levels().len(), plain.tach, plain.supply), (0, false, 0));
    assert_eq!((plain.pwm_channel, plain.period_ns, plain.pwm_base), (0, 25_000, 0x1002_1000), "#pwm-cells = <1>: the period alone");
    assert_eq!((plain.supply_gpio, plain.tach_gpio), (None, None));
}

#[test]
fn the_fixture_builds_its_fans_and_fan_maps() {
    let mut dt = fixture();
    azos_thermal::dt::cpus_by_logical(&mut dt, &|reg| Some(reg as usize));
    let m = model(0);
    let b = azos_thermal::dt::build(&dt, &m, &crate::BOUNDS, |p, c| (p != 0 && c == 0).then_some(0));
    assert_eq!(b.fans_dropped, 1, "the falling table");
    assert_eq!(b.fan_nodes[..2], [0, 1], "each fan's node in the tree");
    let fans = b.thermal.fans();
    assert_eq!(fans.len(), 2);
    assert_eq!((fans[0].levels(), fans[0].ppr, fans[0].supply), (&LEVELS[..], 2, true));
    assert_eq!((fans[1].levels(), fans[1].ppr, fans[1].supply), (&[0, DUTY_FULL][..], 0, false), "no levels: off and full");
    let z = &b.thermal.zones()[0];
    assert_eq!(
        z.fan_maps(),
        [
            FanMap { trip: 0, fan: 0, min_state: 1, max_state: 1 },
            FanMap { trip: 0, fan: 1, min_state: 0, max_state: 1 },
            FanMap { trip: 1, fan: 0, min_state: 2, max_state: 3 },
        ]
    );
    assert_eq!(z.maps().len(), 1, "the CPU map");
    assert_eq!(b.coolers_dropped, 1, "the entry naming the dropped fan");
}
