// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_dtb::{dtb_energy, DtEnergy, DtOpp, DtOppTable};
use azos_energy::dt::from_dt;
use crate::by_reg;
use azos_energy::model::Opp;
use azos_energy::opp::{ActuateError, Applied, Dvfs, OppActuator};
use azos_thermal::k1::*;

/// The fixture rail's `regulator-max-microvolt` and `regulator-ramp-delay` (uV/us). Invented, the Jupiter tree's shape.
const RAIL_MAX: u32 = 1_050_000;
const RAMP: u32 = 5_000;

fn energy() -> DtEnergy {
    let p = format!("{}/fixtures/k1-opp.dtb", env!("CARGO_MANIFEST_DIR"));
    let mut v = std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    v.extend_from_slice(&[0; 8]);
    dtb_energy(azos_dtb::check(&v).expect("a whole tree")).expect("readable blob")
}

fn table(i: usize) -> K1Table {
    K1Table::from_dt(&energy().tables()[i], RAIL_MAX, RAMP).expect("table")
}

fn rows(t: &K1Table) -> Vec<(u32, u32)> {
    t.rows().iter().map(|r| (r.freq_khz, r.uv)).collect()
}

fn opp(khz: u32) -> Opp {
    Opp { freq_khz: khz, capacity: 1, power_mw: 1 }
}

#[test]
fn the_voltages_come_from_the_device_tree_slowest_first() {
    let e = energy();
    assert_eq!(e.tables().len(), 2);
    // Raw tables carry the voltage: a one-cell property is its own maximum, a three-cell one is <target min max>.
    let raw: Vec<(u64, u32, u32)> = e.tables()[0].opps[..4].iter().map(|o| (o.hz, o.uv, o.uv_max)).collect();
    assert_eq!(
        raw,
        [
            (1_200_000_000, 1_000_000, 1_000_000),
            (600_000_000, 900_000, 900_000),
            (1_600_000_000, 1_100_000, 1_100_000),
            (800_000_000, 950_000, 950_000),
        ]
    );
    assert_eq!(e.tables()[1].opps[1].uv_max, 1_050_000);
    // The table is sorted, and the disabled OPP (975 mV, 1 GHz) is not in it.
    let t0 = table(0);
    assert_eq!(rows(&t0), [(600_000, 900_000), (800_000, 950_000), (1_200_000, 1_000_000)]);
    assert_eq!(t0.ceiling_uv(), RAIL_MAX);
}

#[test]
fn an_opp_over_the_rail_or_its_own_maximum_is_dropped_never_clamped() {
    // 1.6 GHz asks 1.10 V on a rail that stops at 1.05 V.
    let t0 = table(0);
    assert_eq!(t0.dropped(), 1);
    assert_eq!(t0.row(1_600_000), None);
    // 1.4 GHz asks 1.04 V under its own 1.03 V maximum.
    let t1 = table(1);
    assert_eq!(rows(&t1), [(600_000, 900_000), (1_200_000, 1_000_000)]);
    assert_eq!(t1.dropped(), 1);
    // A lower rail takes more with it; nothing in the table is above it.
    let low = K1Table::from_dt(&energy().tables()[0], 960_000, RAMP).unwrap();
    assert_eq!(rows(&low), [(600_000, 900_000), (800_000, 950_000)]);
    assert_eq!(low.dropped(), 2);
    assert!(low.rows().iter().all(|r| r.uv <= low.ceiling_uv()));
    // A rail below everything leaves nothing to run.
    assert_eq!(K1Table::from_dt(&energy().tables()[0], 800_000, RAMP), Err(TableError::Empty));
}

fn one(hz: u64, uv: u32, uv_max: u32) -> DtOpp {
    DtOpp { hz, microwatt: 1, uv, uv_max }
}

fn built(opps: &[DtOpp]) -> DtOppTable {
    let mut t = energy().tables()[0];
    t.n_opps = opps.len() as u8;
    t.opps[..opps.len()].copy_from_slice(opps);
    t
}

#[test]
fn a_table_that_cannot_be_run_safely_is_refused_whole() {
    let ok = [one(600_000_000, 900_000, 900_000), one(1_200_000_000, 1_000_000, 1_000_000)];
    let from = |t: &DtOppTable, max, ramp| K1Table::from_dt(t, max, ramp);
    assert!(from(&built(&ok), RAIL_MAX, RAMP).is_ok());
    assert_eq!(from(&built(&ok), 0, RAMP), Err(TableError::NoCeiling));
    assert_eq!(from(&built(&ok), RAIL_MAX, 0), Err(TableError::ZeroRamp));
    assert_eq!(from(&built(&[]), RAIL_MAX, RAMP), Err(TableError::Empty));
    // A hole in the voltages is not guessed around.
    let hole = [ok[0], one(800_000_000, 0, 0), ok[1]];
    assert_eq!(from(&built(&hole), RAIL_MAX, RAMP), Err(TableError::NoVoltage));
    let zero_hz = [one(0, 900_000, 900_000)];
    assert_eq!(from(&built(&zero_hz), RAIL_MAX, RAMP), Err(TableError::BadFrequency));
    let huge = [one(u64::MAX, 900_000, 900_000)];
    assert_eq!(from(&built(&huge), RAIL_MAX, RAMP), Err(TableError::BadFrequency));
    let dup = [ok[0], ok[0]];
    assert_eq!(from(&built(&dup), RAIL_MAX, RAMP), Err(TableError::Duplicate));
    // Faster for less voltage would let the ordering undervolt a core.
    let inverted = [one(600_000_000, 1_000_000, 1_000_000), one(1_200_000_000, 900_000, 900_000)];
    assert_eq!(from(&built(&inverted), RAIL_MAX, RAMP), Err(TableError::NotMonotonic));
}

/// A clock and a rail, and the rule that the rail carries the clock. Every write is logged, then the rule and the ceiling are checked.
struct Cluster {
    khz: u32,
    uv: u32,
    /// Voltage each frequency needs (the table's own claim, the thing being enforced).
    need: Vec<(u32, u32)>,
    ceiling: u32,
    ramp: u32,
    log: Vec<String>,
    /// Fail the n-th (0-based) clock write / rail write from now on.
    fail_clock: Option<(usize, ActuateError)>,
    fail_rail: Option<(usize, ActuateError)>,
    clock_writes: usize,
    rail_writes: usize,
    /// The read-back fails.
    blind: bool,
    /// Microseconds waited since the last rail write.
    waited_since_rail: Option<u32>,
    last_rise_uv: u32,
    /// Clock quantum (0: exactly what is asked), the way a PLL divider makes 819.2 MHz when the DT row says 819.
    quantum: u32,
}

impl Cluster {
    fn new(t: &K1Table, khz: u32, uv: u32) -> Self {
        Self {
            khz,
            uv,
            need: rows(t),
            ceiling: t.ceiling_uv(),
            ramp: RAMP,
            log: vec![],
            fail_clock: None,
            fail_rail: None,
            clock_writes: 0,
            rail_writes: 0,
            blind: false,
            waited_since_rail: None,
            last_rise_uv: 0,
            quantum: 0,
        }
    }

    /// What the clock makes for a request of `khz`.
    fn made(&self, khz: u32) -> u32 {
        if self.quantum == 0 { khz } else { khz.div_ceil(self.quantum) * self.quantum }
    }

    /// Voltage `khz` needs: the lowest row at or above it, or the top row when the clock is above the table.
    fn needs(&self, khz: u32) -> u32 {
        self.need.iter().find(|r| r.0 >= khz).or(self.need.last()).map_or(0, |r| r.1)
    }

    fn check(&self) {
        assert!(
            self.uv >= self.needs(self.khz),
            "{} kHz on {} uV, needs {}: {:?}",
            self.khz,
            self.uv,
            self.needs(self.khz),
            self.log
        );
    }
}

impl K1Hw for &mut Cluster {
    fn cpu_khz(&mut self, d: usize) -> Result<u32, ActuateError> {
        assert_eq!(d, 0);
        if self.blind { Err(ActuateError::Fault(-5)) } else { Ok(self.khz) }
    }
    fn set_cpu_khz(&mut self, d: usize, khz: u32) -> Result<(), ActuateError> {
        assert_eq!(d, 0);
        let n = self.clock_writes;
        self.clock_writes += 1;
        if let Some((at, e)) = self.fail_clock {
            if n >= at {
                self.log.push(format!("c{khz}!"));
                return Err(e);
            }
        }
        // A rail rise has to have been waited out before the clock moves up on it.
        if khz > self.khz {
            assert!(
                self.waited_since_rail.is_none_or(|w| w >= self.last_rise_uv.div_ceil(self.ramp)),
                "clock up before the rail settled: {:?}",
                self.log
            );
        }
        self.log.push(format!("c{khz}"));
        self.khz = self.made(khz);
        self.check();
        Ok(())
    }
    fn round_khz(&mut self, d: usize, khz: u32) -> Result<u32, ActuateError> {
        assert_eq!(d, 0);
        Ok(self.made(khz))
    }
    fn rail_of(&self, _: usize) -> Option<u8> {
        None
    }
    fn voltage_uv(&mut self, d: usize) -> Result<u32, ActuateError> {
        assert_eq!(d, 0);
        if self.blind { Err(ActuateError::Fault(-5)) } else { Ok(self.uv) }
    }
    fn set_voltage_uv(&mut self, d: usize, uv: u32) -> Result<(), ActuateError> {
        assert_eq!(d, 0);
        assert!(uv <= self.ceiling, "{uv} uV is above the ceiling {}: {:?}", self.ceiling, self.log);
        let n = self.rail_writes;
        self.rail_writes += 1;
        if let Some((at, e)) = self.fail_rail {
            if n >= at {
                self.log.push(format!("v{uv}!"));
                return Err(e);
            }
        }
        self.last_rise_uv = uv.saturating_sub(self.uv);
        self.waited_since_rail = Some(0);
        self.log.push(format!("v{uv}"));
        self.uv = uv;
        self.check();
        Ok(())
    }
    fn delay_us(&mut self, us: u32) {
        self.log.push(format!("d{us}"));
        if let Some(w) = self.waited_since_rail.as_mut() {
            *w += us;
        }
    }
}

/// Run `f` on an actuator over `c`, bound to `t` as domain 0.
fn with<R>(c: &mut Cluster, t: K1Table, f: impl FnOnce(&mut K1Opp<&mut Cluster>) -> R) -> R {
    let mut a = K1Opp::new(c);
    assert!(a.bind(0, t));
    f(&mut a)
}

#[test]
fn going_up_raises_the_rail_waits_for_the_ramp_then_raises_the_clock() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(1_200_000))), Ok(()));
    // 900 -> 1000 mV at 5000 uV/us is 20 us.
    assert_eq!(c.log, ["v1000000", "d20", "c1200000"]);
    assert_eq!((c.khz, c.uv), (1_200_000, 1_000_000));
}

#[test]
fn going_down_lowers_the_clock_then_the_rail() {
    let t = table(0);
    let mut c = Cluster::new(&t, 1_200_000, 1_000_000);
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(600_000))), Ok(()));
    assert_eq!(c.log, ["c600000", "v900000"]);
    assert_eq!((c.khz, c.uv), (600_000, 900_000));
}

#[test]
fn every_pair_of_operating_points_keeps_the_rail_above_the_clock_at_every_write() {
    for ti in 0..2 {
        let t = table(ti);
        let all = rows(&t);
        for &(from_khz, from_uv) in &all {
            for &(to_khz, to_uv) in &all {
                let mut c = Cluster::new(&t, from_khz, from_uv);
                assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(to_khz))), Ok(()), "{from_khz} -> {to_khz}");
                assert_eq!((c.khz, c.uv), (to_khz, to_uv), "{from_khz} -> {to_khz}: {:?}", c.log);
                // Going up, the rail is written before the clock; going down, after.
                let pos = |p: char| c.log.iter().position(|l| l.starts_with(p));
                match to_khz.cmp(&from_khz) {
                    std::cmp::Ordering::Greater if to_uv > from_uv => assert!(pos('v') < pos('c'), "{:?}", c.log),
                    std::cmp::Ordering::Less => assert!(pos('c') < pos('v'), "{:?}", c.log),
                    std::cmp::Ordering::Equal => assert!(c.log.is_empty(), "{:?}", c.log),
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn going_up_never_lowers_a_rail_that_firmware_left_high() {
    let t = table(0);
    // Booted at 600 MHz on 1.0 V (above its 900 mV). The climb to 800 MHz (950 mV) writes only the clock.
    let mut c = Cluster::new(&t, 600_000, 1_000_000);
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(800_000))), Ok(()));
    assert_eq!(c.log, ["c800000"]);
    assert_eq!(c.uv, 1_000_000);
}

#[test]
fn a_frequency_firmware_booted_at_that_the_table_does_not_list_is_moved_from_safely() {
    let t = table(0);
    // 1.3 GHz is above the table (the 1.6 GHz row was dropped for being over the rail). The clock goes down first, then the rail.
    let mut c = Cluster::new(&t, 1_300_000, 1_050_000);
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(800_000))), Ok(()));
    assert_eq!(c.log, ["c800000", "v950000"]);
}

#[test]
fn a_request_over_the_ceiling_or_off_the_table_writes_nothing() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    // 1.6 GHz was dropped (1.10 V on a 1.05 V rail). 1 GHz is a disabled OPP. 700 MHz was never one.
    for khz in [1_600_000, 1_000_000, 700_000, 0, u32::MAX] {
        assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(khz))), Err(ActuateError::Refused), "{khz}");
    }
    // A cluster that is not bound, or not there.
    assert_eq!(with(&mut c, t, |a| a.set_opp(1, &opp(600_000))), Err(ActuateError::Unsupported));
    assert_eq!(with(&mut c, t, |a| a.set_opp(MAX_K1_DOMAINS, &opp(600_000))), Err(ActuateError::Unsupported));
    let mut idle = K1Opp::new(&mut c);
    assert_eq!(idle.set_opp(0, &opp(600_000)), Err(ActuateError::Unsupported));
    assert!(!idle.bind(MAX_K1_DOMAINS, t));
    assert!(c.log.is_empty(), "{:?}", c.log);
    assert_eq!((c.clock_writes, c.rail_writes), (0, 0));
}

#[test]
fn a_clock_that_will_not_rise_puts_the_rail_back() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.fail_clock = Some((0, ActuateError::Refused));
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(1_200_000))), Err(ActuateError::Refused));
    assert_eq!(c.log, ["v1000000", "d20", "c1200000!", "v900000"]);
    assert_eq!((c.khz, c.uv), (600_000, 900_000));
}

#[test]
fn a_rail_that_will_not_rise_leaves_the_clock_alone() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.fail_rail = Some((0, ActuateError::Fault(-110)));
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(1_200_000))), Err(ActuateError::Fault(-110)));
    assert_eq!(c.log, ["v1000000!"]);
    assert_eq!((c.khz, c.uv), (600_000, 900_000));
}

#[test]
fn a_rail_that_will_not_follow_the_clock_down_is_a_lag_not_a_refusal() {
    let t = table(0);
    let mut c = Cluster::new(&t, 1_200_000, 1_000_000);
    c.fail_rail = Some((0, ActuateError::Fault(-110)));
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    // The throttle is done: the clock fell, so the answer is Ok. The rail stays above what it needs.
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c600000", "v900000!"]);
    assert_eq!((a.hw.khz, a.hw.uv), (600_000, 1_000_000));
    // ... and says so, once.
    assert_eq!(
        a.take_lag(),
        Some(RailLag { domain: 0, khz: 600_000, last_uv: 1_000_000, want_uv: 900_000, err: ActuateError::Fault(-110) })
    );
    assert_eq!((a.take_lag(), a.lagged()), (None, 1));
    // The next request reads the state again: the rail comes down now.
    a.hw.fail_rail = None;
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!((a.hw.khz, a.hw.uv), (600_000, 900_000));
    assert_eq!((a.take_lag(), a.lagged()), (None, 1));
}

/// What `Dvfs` believes must be the clock, after every answer the actuator can give. It restores and caps by that.
fn believed_opp_is_the_clocks(model: &azos_energy::model::EnergyModel, dvfs: &Dvfs, khz: u32) {
    let d = &model.domains()[0];
    let idx = dvfs.current(0).expect("known");
    // The clock the cluster reads back is the OPP's. These clocks make exactly what they are asked.
    assert_eq!(d.opps()[idx].freq_khz, khz, "dvfs believes OPP {idx}, the clock reads {khz} kHz");
}

#[test]
fn dvfs_believes_the_clock_after_every_failure_the_rail_can_have() {
    let model = from_dt(&energy(), &by_reg).unwrap().unwrap();
    // The model's OPPs: 0 600 MHz, 1 800 MHz, 2 1.2 GHz, 3 1.6 GHz (dropped).
    let down_fail = |e: ActuateError| {
        let t = table(0);
        let mut c = Cluster::new(&t, 1_200_000, 1_000_000);
        c.fail_rail = Some((0, e));
        let mut dvfs = Dvfs::new();
        dvfs.assume(0, 2);
        let mut a = K1Opp::new(&mut c);
        assert!(a.bind(0, t));
        // Throttle to 600 MHz: the clock falls, the rail will not.
        assert!(dvfs.set(&mut a, &model, 0, 0).is_ok());
        let khz = a.hw.khz;
        believed_opp_is_the_clocks(&model, &dvfs, khz);
        // Heat gone: restore to 1.2 GHz. The rail is still up, so the clock rises with no rail write and the belief follows.
        assert!(dvfs.set(&mut a, &model, 0, 2).is_ok());
        let khz = a.hw.khz;
        believed_opp_is_the_clocks(&model, &dvfs, khz);
        assert_eq!(a.hw.uv, 1_000_000);
    };
    down_fail(ActuateError::Fault(-110));
    down_fail(ActuateError::Fault(-5));
    down_fail(ActuateError::Refused);

    // An Err leaves the belief where it was, and the clock too.
    let t = table(0);
    let mut c = Cluster::new(&t, 1_200_000, 1_000_000);
    c.fail_clock = Some((0, ActuateError::Refused));
    let mut dvfs = Dvfs::new();
    dvfs.assume(0, 2);
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    assert_eq!(dvfs.set(&mut a, &model, 0, 0), Err(ActuateError::Refused));
    let khz = a.hw.khz;
    believed_opp_is_the_clocks(&model, &dvfs, khz);

    // Up: a rail that will not rise moves nothing, and the belief stays.
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.fail_rail = Some((0, ActuateError::Fault(-110)));
    let mut dvfs = Dvfs::new();
    dvfs.assume(0, 0);
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    assert_eq!(dvfs.set(&mut a, &model, 0, 2), Err(ActuateError::Fault(-110)));
    let khz = a.hw.khz;
    believed_opp_is_the_clocks(&model, &dvfs, khz);

    // Up: a clock that will not rise puts the rail back. If that fails too, the clock (and the belief) stay and the rail is left high, reported.
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.fail_clock = Some((0, ActuateError::Refused));
    let mut dvfs = Dvfs::new();
    dvfs.assume(0, 0);
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    a.hw.fail_rail = Some((1, ActuateError::Fault(-110)));
    assert_eq!(dvfs.set(&mut a, &model, 0, 2), Err(ActuateError::Refused));
    let khz = a.hw.khz;
    believed_opp_is_the_clocks(&model, &dvfs, khz);
    assert_eq!(a.hw.log, ["v1000000", "d20", "c1200000!", "v900000!"]);
    assert_eq!(a.hw.uv, 1_000_000, "the rail stayed high: safe for the clock that did not move");
    assert_eq!(
        a.take_lag(),
        Some(RailLag { domain: 0, khz: 600_000, last_uv: 1_000_000, want_uv: 900_000, err: ActuateError::Fault(-110) })
    );
}

#[test]
fn a_supply_below_what_the_clock_needs_that_cannot_be_raised_is_not_an_operating_point() {
    let t = table(0);
    // Booted at 1.2 GHz on 950 mV (firmware undervolt: the table says 1.0 V). The same frequency moves nothing, the rail will not come up, so the answer is no.
    let mut c = Cluster::new(&t, 1_200_000, 950_000);
    c.fail_rail = Some((0, ActuateError::Fault(-110)));
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    // (The `check` of the fake is for writes; this state is firmware's.)
    assert_eq!(a.set_opp(0, &opp(1_200_000)), Err(ActuateError::Fault(-110)));
    assert_eq!(a.hw.log, ["v1000000!"]);
    assert_eq!(a.take_lag(), None, "nothing moved: a refusal, not a lag");
}

#[test]
fn a_clock_that_will_not_fall_leaves_the_rail_up() {
    let t = table(0);
    let mut c = Cluster::new(&t, 1_200_000, 1_000_000);
    c.fail_clock = Some((0, ActuateError::Refused));
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(600_000))), Err(ActuateError::Refused));
    assert_eq!(c.log, ["c600000!"]);
    assert_eq!((c.khz, c.uv), (1_200_000, 1_000_000));
}

#[test]
fn a_cluster_that_cannot_be_read_back_is_not_touched() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.blind = true;
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(1_200_000))), Err(ActuateError::Fault(-5)));
    assert!(c.log.is_empty());
}

#[test]
fn the_energy_model_and_the_actuator_agree_on_the_frequencies_through_dvfs() {
    // The model lists every enabled DT OPP, including the one dropped for being over the rail. Asking for that one is a counted refusal. The others move the cluster.
    let model = from_dt(&energy(), &by_reg).unwrap().unwrap();
    let d0 = &model.domains()[0];
    let khz: Vec<u32> = d0.opps().iter().map(|o| o.freq_khz).collect();
    assert_eq!(khz, [600_000, 800_000, 1_200_000, 1_600_000]);
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    let mut dvfs = Dvfs::new();
    dvfs.assume(0, 0);
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    assert_eq!(dvfs.set(&mut a, &model, 0, 0), Ok(Applied::Unchanged));
    assert_eq!(dvfs.set(&mut a, &model, 0, 2), Ok(Applied::Changed));
    assert_eq!(dvfs.set(&mut a, &model, 0, 3), Err(ActuateError::Refused));
    assert_eq!((dvfs.changed(), dvfs.refused(), dvfs.current(0)), (1, 1, Some(2)));
    drop(a);
    assert_eq!((c.khz, c.uv), (1_200_000, 1_000_000));
}

#[test]
fn two_clusters_have_their_own_tables() {
    struct Two([Cluster; 2]);
    impl K1Hw for Two {
        fn cpu_khz(&mut self, d: usize) -> Result<u32, ActuateError> { (&mut self.0[d]).cpu_khz(0) }
        fn set_cpu_khz(&mut self, d: usize, k: u32) -> Result<(), ActuateError> { (&mut self.0[d]).set_cpu_khz(0, k) }
        fn voltage_uv(&mut self, d: usize) -> Result<u32, ActuateError> { (&mut self.0[d]).voltage_uv(0) }
        fn set_voltage_uv(&mut self, d: usize, uv: u32) -> Result<(), ActuateError> { (&mut self.0[d]).set_voltage_uv(0, uv) }
        fn round_khz(&mut self, d: usize, k: u32) -> Result<u32, ActuateError> { (&mut self.0[d]).round_khz(0, k) }
        fn rail_of(&self, d: usize) -> Option<u8> { Some(d as u8) }
        fn delay_us(&mut self, us: u32) { (&mut self.0[0]).delay_us(us); (&mut self.0[1]).delay_us(us); }
    }
    let (t0, t1) = (table(0), table(1));
    let mut a = K1Opp::new(Two([Cluster::new(&t0, 600_000, 900_000), Cluster::new(&t1, 600_000, 900_000)]));
    assert!(a.bind(0, t0) && a.bind(1, t1));
    assert_eq!(a.set_opp(1, &opp(1_200_000)), Ok(()));
    // 800 MHz is cluster 0's OPP and not cluster 1's.
    assert_eq!(a.set_opp(1, &opp(800_000)), Err(ActuateError::Refused));
    assert_eq!(a.set_opp(0, &opp(800_000)), Ok(()));
    assert_eq!((a.hw.0[0].khz, a.hw.0[0].uv), (800_000, 950_000));
    assert_eq!((a.hw.0[1].khz, a.hw.0[1].uv), (1_200_000, 1_000_000));
}
#[test]
fn a_clock_that_lands_above_the_row_is_given_the_voltage_of_the_row_above() {
    let t = table(0);
    // 800 MHz asked, 900 MHz made. 900 MHz sits between the 800 MHz row (950 mV) and the 1.2 GHz row (1000 mV) and needs the latter.
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.quantum = 300_000;
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(800_000))), Ok(()));
    assert_eq!(c.log, ["v1000000", "d20", "c800000"]);
    assert_eq!((c.khz, c.uv), (900_000, 1_000_000));
}

#[test]
fn the_same_request_again_is_the_same_operating_point() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.quantum = 300_000;
    let mut a = K1Opp::new(&mut c);
    assert!(a.bind(0, t));
    assert_eq!(a.set_opp(0, &opp(800_000)), Ok(()));
    let writes = (a.hw.log.len(), a.hw.clock_writes, a.hw.rail_writes);
    // 900 MHz is what the cluster runs; 800 MHz asks for it again.
    assert_eq!(a.set_opp(0, &opp(800_000)), Ok(()));
    assert_eq!((a.hw.log.len(), a.hw.clock_writes, a.hw.rail_writes), writes, "{:?}", a.hw.log);
}

#[test]
fn a_clock_that_would_land_above_the_fastest_row_is_refused_with_nothing_written() {
    let t = table(0);
    let mut c = Cluster::new(&t, 600_000, 900_000);
    c.quantum = 500_000;
    // 1.2 GHz is a row; the clock would make 1.5 GHz, which no row carries.
    assert_eq!(with(&mut c, t, |a| a.set_opp(0, &opp(1_200_000))), Err(ActuateError::Refused));
    assert!(c.log.is_empty(), "{:?}", c.log);
}

/// Two clusters, each with its own clock and a rail by number. The same number is one buck, and a rail carries every cluster on it.
struct Pair {
    khz: [u32; 2],
    rail: [u8; 2],
    /// Volts per rail number (two rails).
    uv: [u32; 2],
    need: [Vec<(u32, u32)>; 2],
    log: Vec<String>,
    /// Reading cluster 1's clock fails.
    blind1: bool,
}

impl Pair {
    fn new(tables: &[K1Table; 2], khz: [u32; 2], rail: [u8; 2], uv: [u32; 2]) -> Self {
        Pair { khz, rail, uv, need: [rows(&tables[0]), rows(&tables[1])], log: vec![], blind1: false }
    }
    fn needs(&self, d: usize) -> u32 {
        self.need[d].iter().find(|r| r.0 >= self.khz[d]).or(self.need[d].last()).map_or(0, |r| r.1)
    }
    fn check(&self) {
        for d in 0..2 {
            assert!(self.uv[self.rail[d] as usize] >= self.needs(d), "cluster {d}: {:?}", self.log);
        }
    }
}

impl K1Hw for Pair {
    fn cpu_khz(&mut self, d: usize) -> Result<u32, ActuateError> {
        if d == 1 && self.blind1 { Err(ActuateError::Fault(-5)) } else { Ok(self.khz[d]) }
    }
    fn set_cpu_khz(&mut self, d: usize, khz: u32) -> Result<(), ActuateError> {
        self.log.push(format!("c{d}:{khz}"));
        self.khz[d] = khz;
        self.check();
        Ok(())
    }
    fn round_khz(&mut self, _: usize, khz: u32) -> Result<u32, ActuateError> {
        Ok(khz)
    }
    fn rail_of(&self, d: usize) -> Option<u8> {
        Some(self.rail[d])
    }
    fn voltage_uv(&mut self, d: usize) -> Result<u32, ActuateError> {
        Ok(self.uv[self.rail[d] as usize])
    }
    fn set_voltage_uv(&mut self, d: usize, uv: u32) -> Result<(), ActuateError> {
        self.log.push(format!("v{uv}"));
        self.uv[self.rail[d] as usize] = uv;
        self.check();
        Ok(())
    }
    fn delay_us(&mut self, _: u32) {}
}

fn pair_tables() -> [K1Table; 2] {
    [table(0), table(0)]
}

fn pair_opp(hw: Pair, bound: [bool; 2]) -> K1Opp<Pair> {
    let t = pair_tables();
    let mut a = K1Opp::new(hw);
    for d in 0..2 {
        if bound[d] {
            assert!(a.bind(d, t[d]));
        }
    }
    a
}

#[test]
fn a_cluster_going_down_does_not_take_the_rail_from_the_cluster_still_on_it() {
    // Both on one buck; cluster 1 runs 1.2 GHz (1.0 V), cluster 0 too.
    let hw = Pair::new(&pair_tables(), [1_200_000, 1_200_000], [0, 0], [1_000_000, 0]);
    let mut a = pair_opp(hw, [true, true]);
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c0:600000"], "the clock falls, the rail stays for cluster 1");
    a.hw.log.clear();
    // Cluster 1 falls: now nobody needs 1.0 V.
    assert_eq!(a.set_opp(1, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c1:600000", "v900000"]);
    a.hw.log.clear();
    // Cluster 0 back up: the rail first, the clock after.
    assert_eq!(a.set_opp(0, &opp(1_200_000)), Ok(()));
    assert_eq!(a.hw.log, ["v1000000", "c0:1200000"]);
    a.hw.log.clear();
    // Cluster 1 up while cluster 0 holds 1.2 GHz: the rail is enough as it is.
    assert_eq!(a.set_opp(1, &opp(1_200_000)), Ok(()));
    assert_eq!(a.hw.log, ["c1:1200000"]);
}

#[test]
fn separate_rails_do_not_hold_each_other() {
    let hw = Pair::new(&pair_tables(), [1_200_000, 1_200_000], [0, 1], [1_000_000, 1_000_000]);
    let mut a = pair_opp(hw, [true, true]);
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c0:600000", "v900000"]);
    assert_eq!(a.hw.uv, [900_000, 1_000_000]);
}

#[test]
fn a_cluster_going_down_leaves_the_rail_at_the_other_clusters_need_not_its_own() {
    // Firmware left the buck at 1.05 V. Cluster 1 runs 800 MHz (950 mV). Cluster 0 falls 1.2 GHz to 600 MHz (900 mV): the rail goes to 950 mV, what cluster 1 needs.
    let hw = Pair::new(&pair_tables(), [1_200_000, 800_000], [0, 0], [1_050_000, 0]);
    let mut a = pair_opp(hw, [true, true]);
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c0:600000", "v950000"]);
    assert_eq!(a.hw.uv[0], 950_000);
}

#[test]
fn a_cluster_going_up_raises_a_rail_that_is_below_what_the_other_one_needs() {
    // Cluster 1 runs 1.2 GHz on a rail firmware left at 950 mV (the table says 1.0 V). Cluster 0's climb to 800 MHz needs 950 mV alone, so the rail is raised to cluster 1's 1.0 V first.
    let hw = Pair::new(&pair_tables(), [600_000, 1_200_000], [0, 0], [950_000, 0]);
    let mut a = pair_opp(hw, [true, true]);
    assert_eq!(a.set_opp(0, &opp(800_000)), Ok(()));
    assert_eq!(a.hw.log, ["v1000000", "c0:800000"]);
}

#[test]
fn a_cluster_nothing_is_known_about_holds_the_rail_where_it_is() {
    // Cluster 1 is not bound: the rail is not lowered under it.
    let hw = Pair::new(&pair_tables(), [1_200_000, 1_200_000], [0, 0], [1_000_000, 0]);
    let mut a = pair_opp(hw, [true, false]);
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c0:600000"]);
    // Cluster 1 runs faster than any row: same.
    let hw = Pair::new(&pair_tables(), [1_200_000, 1_500_000], [0, 0], [1_000_000, 0]);
    let mut a = pair_opp(hw, [true, true]);
    assert_eq!(a.set_opp(0, &opp(600_000)), Ok(()));
    assert_eq!(a.hw.log, ["c0:600000"]);
    assert_eq!(a.hw.uv[0], 1_000_000);
}

#[test]
fn a_cluster_that_cannot_be_read_stops_the_move_before_any_write() {
    let mut hw = Pair::new(&pair_tables(), [1_200_000, 1_200_000], [0, 0], [1_000_000, 0]);
    hw.blind1 = true;
    let mut a = pair_opp(hw, [true, true]);
    assert_eq!(a.set_opp(0, &opp(600_000)), Err(ActuateError::Fault(-5)));
    assert!(a.hw.log.is_empty());
}
