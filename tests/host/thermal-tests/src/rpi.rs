// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::vc::{Fake, Videocore};
use super::model;
use super::thermal::{zone, PASSIVE};
use azos_energy::model::{EnergyModel, ModelSource, Opp};
use azos_energy::opp::{ActuateError, OppActuator};
use azos_energy::thermal::{Settled, Thermal, LEVEL_CAUTIOUS};
use azos_firmware::*;
use azos_thermal::rpi::{ArmClock, ProbeError, RpiFirmware};
use azos_thermal::runtime::{Inputs, Runtime};
use azos_thermal::sensor::{SensorBank, SensorError};

/// How the fake VideoCore's ARM PLL answers.
#[derive(Clone, Copy, PartialEq)]
enum Pll {
    /// Rounds a request down to a multiple of `step` (and into the range).
    Down,
    /// Rounds a request up to a multiple of `step` (and into the range).
    Up,
    /// Takes no request: reports the rate it already has.
    Stuck,
}

/// A VideoCore with an ARM clock: the range and the rate it runs at.
struct Vc {
    buf: *mut u8,
    reply: Option<u32>,
    code: u32,
    cur: u32,
    min: u32,
    max: u32,
    step: u32,
    pll: Pll,
    /// Range tags implemented? An emulated property channel leaves them unanswered.
    range: bool,
    /// The SoC temperature it reports, milli-degrees.
    temp: i32,
    /// Every `(tag, first value word after the clock id)` it was asked.
    asked: Vec<(u32, u32)>,
}

impl Videocore for Vc {
    fn rd(&mut self, off: usize) -> u32 {
        match off {
            REG_WRITE_STATUS => 0,
            REG_READ_STATUS => {
                if self.reply.is_some() {
                    0
                } else {
                    STATUS_EMPTY
                }
            }
            REG_READ => self.reply.take().unwrap(),
            _ => unreachable!(),
        }
    }
    fn wr(&mut self, _off: usize, v: u32) {
        let w = self.buf as *mut u32;
        unsafe {
            let id = *w.add(2);
            self.asked.push((id, *w.add(6)));
            let answer = |val: u32| {
                *w.add(2 + 2) = TAG_RESPONSE | 8;
                *w.add(6) = val;
            };
            match id {
                TAG_GET_TEMPERATURE => answer(self.temp as u32),
                TAG_GET_CLOCK_RATE => answer(self.cur),
                TAG_GET_MIN_CLOCK_RATE if self.range => answer(self.min),
                TAG_GET_MAX_CLOCK_RATE if self.range => answer(self.max),
                TAG_SET_CLOCK_RATE => {
                    let ask = *w.add(6);
                    let at = match self.pll {
                        Pll::Down => ask / self.step * self.step,
                        Pll::Up => ask.div_ceil(self.step) * self.step,
                        Pll::Stuck => self.cur,
                    };
                    self.cur = at.clamp(self.min, self.max);
                    answer(self.cur);
                }
                _ => {}
            }
            *w.add(1) = self.code;
        }
        self.reply = Some(v);
    }
    fn bus_addr(&self, _b: *const u8, _len: usize) -> Option<u32> {
        Some(0xC000_0000)
    }
    fn clean(&mut self, b: *mut u8, _l: usize) {
        self.buf = b;
    }
}

/// A Pi 5 shaped firmware: 1.5 GHz .. 2.4 GHz, boots at the top, 100 MHz steps.
fn vc(code: u32) -> Vc {
    Vc {
        buf: core::ptr::null_mut(),
        reply: None,
        code,
        cur: 2_400_000_000,
        min: 1_500_000_000,
        max: 2_400_000_000,
        step: 100_000_000,
        pll: Pll::Down,
        range: true,
        temp: 62_500,
        asked: vec![],
    }
}

fn fw(v: Vc) -> RpiFirmware<Fake<Vc>> {
    RpiFirmware::new(Mailbox::new(Fake::new(v)))
}

/// A firmware that has been probed.
fn probed(v: Vc) -> RpiFirmware<Fake<Vc>> {
    let mut f = fw(v);
    f.probe_clock().unwrap();
    f.mbox.port().vc().asked.clear();
    f
}

fn opp(khz: u32) -> Opp {
    Opp { freq_khz: khz, capacity: 512, power_mw: 400 }
}

fn sets(f: &mut RpiFirmware<Fake<Vc>>) -> Vec<u32> {
    f.mbox.port().vc().asked.iter().filter(|a| a.0 == TAG_SET_CLOCK_RATE).map(|a| a.1).collect()
}

#[test]
fn sensor_zero_is_the_soc_temperature_and_nothing_else_exists() {
    let mut f = fw(vc(CODE_RESPONSE_OK));
    assert_eq!(f.read_mdeg(0), Ok(62_500));
    assert_eq!(f.read_mdeg(1), Err(SensorError::Absent));
    assert_eq!(fw(vc(CODE_RESPONSE_ERROR)).read_mdeg(0), Err(SensorError::Invalid));
}

#[test]
fn the_boot_clock_is_the_arm_clock_in_khz_and_a_silent_firmware_gives_none() {
    assert_eq!(fw(vc(CODE_RESPONSE_OK)).arm_khz(), Some(2_400_000));
    assert_eq!(fw(vc(CODE_RESPONSE_ERROR)).arm_khz(), None);
}

#[test]
fn the_probe_reads_the_rate_and_the_range_of_the_arm_clock() {
    let mut f = fw(vc(CODE_RESPONSE_OK));
    assert_eq!(f.clock(), None, "no actuator before a probe");
    assert_eq!(f.probe_clock(), Ok(ArmClock { min_hz: 1_500_000_000, max_hz: 2_400_000_000 }));
    assert_eq!(f.clock(), Some(ArmClock { min_hz: 1_500_000_000, max_hz: 2_400_000_000 }));
    // All three were asked, for the ARM clock (id 3).
    assert_eq!(
        f.mbox.port().vc().asked.iter().map(|a| a.0).collect::<Vec<_>>(),
        [TAG_GET_CLOCK_RATE, TAG_GET_MIN_CLOCK_RATE, TAG_GET_MAX_CLOCK_RATE]
    );
}

#[test]
fn an_object_that_was_not_probed_is_no_actuator_and_posts_nothing() {
    let mut f = fw(vc(CODE_RESPONSE_OK));
    assert_eq!(f.set_opp(0, &opp(2_000_000)), Err(ActuateError::Unsupported));
    assert!(f.mbox.port().vc().asked.is_empty());
}

#[test]
fn an_emulated_property_channel_gives_no_actuator() {
    // QEMU `raspi`: the rate answers, the range tags do not.
    let mut v = vc(CODE_RESPONSE_OK);
    v.range = false;
    let mut f = fw(v);
    assert_eq!(f.probe_clock(), Err(ProbeError::Firmware(MailboxError::NoResponse)));
    assert_eq!(f.clock(), None);
    f.mbox.port().vc().asked.clear();
    assert_eq!(f.set_opp(0, &opp(2_000_000)), Err(ActuateError::Unsupported));
    assert!(f.mbox.port().vc().asked.is_empty(), "nothing was posted to a firmware that cannot move the clock");
    // A firmware that refuses the messages altogether is the same.
    let mut f = fw(vc(CODE_RESPONSE_ERROR));
    assert_eq!(f.probe_clock(), Err(ProbeError::Firmware(MailboxError::Refused)));
    assert_eq!(f.set_opp(0, &opp(2_000_000)), Err(ActuateError::Unsupported));
    // The sensor is unaffected by the missing actuator.
    let mut f = fw({
        let mut v = vc(CODE_RESPONSE_OK);
        v.range = false;
        v
    });
    let _ = f.probe_clock();
    assert_eq!(f.read_mdeg(0), Ok(62_500));
}

#[test]
fn a_range_that_cannot_move_is_not_an_actuator() {
    // A firmware (or an emulation) that answers with constants: min == max.
    let mut v = vc(CODE_RESPONSE_OK);
    v.min = v.max;
    assert_eq!(fw(v).probe_clock(), Err(ProbeError::Degenerate));
    // A zero minimum is not a rate.
    let mut v = vc(CODE_RESPONSE_OK);
    v.min = 0;
    assert_eq!(fw(v).probe_clock(), Err(ProbeError::Degenerate));
    // A minimum above the maximum.
    let mut v = vc(CODE_RESPONSE_OK);
    v.min = v.max + 1;
    assert_eq!(fw(v).probe_clock(), Err(ProbeError::Degenerate));
    // A current rate outside the range it claims.
    let mut v = vc(CODE_RESPONSE_OK);
    v.cur = v.max + 100_000_000;
    let mut f = fw(v);
    assert_eq!(f.probe_clock(), Err(ProbeError::Degenerate));
    assert_eq!(f.set_opp(0, &opp(2_000_000)), Err(ActuateError::Unsupported));
}

#[test]
fn a_failed_probe_takes_back_an_actuator_an_earlier_one_found() {
    let mut f = fw(vc(CODE_RESPONSE_OK));
    f.probe_clock().unwrap();
    f.mbox.port().vc().range = false;
    assert!(f.probe_clock().is_err());
    assert_eq!(f.clock(), None);
}

#[test]
fn an_opp_in_range_is_a_set_clock_rate_on_the_arm_clock() {
    let mut f = probed(vc(CODE_RESPONSE_OK));
    assert_eq!(f.set_opp(0, &opp(1_800_000)), Ok(()));
    // The current rate was read, then the request carried the OPP in Hz.
    assert_eq!(f.mbox.port().vc().asked, [(TAG_GET_CLOCK_RATE, 0), (TAG_SET_CLOCK_RATE, 1_800_000_000)]);
    assert_eq!(f.mbox.arm_clock_rate(), Ok(1_800_000_000));
    // One cluster: any other domain is not ours.
    f.mbox.port().vc().asked.clear();
    assert_eq!(f.set_opp(1, &opp(1_800_000)), Err(ActuateError::Unsupported));
    assert!(f.mbox.port().vc().asked.is_empty());
}

#[test]
fn a_rate_outside_the_firmwares_range_is_refused_before_it_is_posted() {
    let mut f = probed(vc(CODE_RESPONSE_OK));
    assert_eq!(f.set_opp(0, &opp(1_000_000)), Err(ActuateError::Refused), "below the minimum");
    assert_eq!(f.set_opp(0, &opp(2_600_000)), Err(ActuateError::Refused), "above the maximum");
    assert_eq!(f.set_opp(0, &opp(u32::MAX)), Err(ActuateError::Refused), "kHz to Hz overflows");
    assert!(f.mbox.port().vc().asked.is_empty(), "{:?}", f.mbox.port().vc().asked);
    // The edges of the range are in it.
    assert_eq!(f.set_opp(0, &opp(1_500_000)), Ok(()));
    assert_eq!(f.set_opp(0, &opp(2_400_000)), Ok(()));
}

#[test]
fn a_firmware_that_rounds_the_clock_under_the_request_is_put_back_and_refused() {
    // 1.55 GHz is not a PLL step. The firmware settles on 1.5 GHz, under the real-time floor the framework admitted.
    let mut f = probed(vc(CODE_RESPONSE_OK));
    assert_eq!(f.set_opp(0, &opp(1_550_000)), Err(ActuateError::Refused));
    assert_eq!(sets(&mut f), [1_550_000_000, 2_400_000_000], "asked, then put back where it was");
    assert_eq!(f.mbox.arm_clock_rate(), Ok(2_400_000_000), "the clock did not stay under the floor");
}

#[test]
fn a_firmware_that_rounds_up_is_accepted_while_it_still_throttles() {
    let mut v = vc(CODE_RESPONSE_OK);
    v.pll = Pll::Up;
    let mut f = probed(v);
    assert_eq!(f.set_opp(0, &opp(1_550_000)), Ok(()));
    assert_eq!(f.mbox.arm_clock_rate(), Ok(1_600_000_000), "above the request, below where it was");
    assert_eq!(sets(&mut f), [1_550_000_000]);
}

#[test]
fn a_throttle_the_firmware_does_not_apply_is_refused() {
    // The firmware answers but keeps the clock (its own limits). The heat was not answered, and the framework must hear it.
    let mut v = vc(CODE_RESPONSE_OK);
    v.pll = Pll::Stuck;
    let mut f = probed(v);
    assert_eq!(f.set_opp(0, &opp(1_800_000)), Err(ActuateError::Refused));
    // Raising when the clock cannot go up is not a failed lowering. An OPP at the current rate is where the clock is.
    assert_eq!(f.set_opp(0, &opp(2_400_000)), Ok(()));
}

#[test]
fn the_rate_it_is_compared_to_is_the_one_the_clock_has_now() {
    // The firmware lowered the clock itself after the probe. A request between that rate and the old one is not a lowering any more.
    let mut v = vc(CODE_RESPONSE_OK);
    v.pll = Pll::Up;
    let mut f = probed(v);
    f.mbox.port().vc().cur = 1_700_000_000;
    assert_eq!(f.set_opp(0, &opp(2_000_000)), Ok(()));
    assert_eq!(f.mbox.arm_clock_rate(), Ok(2_000_000_000));
}

#[test]
fn a_firmware_error_is_a_refusal() {
    let mut f = probed(vc(CODE_RESPONSE_OK));
    f.mbox.port().vc().code = CODE_RESPONSE_ERROR;
    assert_eq!(f.set_opp(0, &opp(1_800_000)), Err(ActuateError::Refused));
}

fn rt(m: &azos_energy::model::EnergyModel) -> Runtime {
    let mut t = Thermal::new();
    let mut z = zone(0, 3, m);
    z.poll_ms = 100;
    z.poll_passive_ms = 100;
    t.push_zone(z).unwrap();
    Runtime::new(t)
}

/// Firmware over the shared model's span (500 MHz..2 GHz, 100 MHz steps), booted at the top and at `temp` milli-degrees.
fn pi_with_model_range(temp: i32) -> RpiFirmware<Fake<Vc>> {
    let mut v = vc(CODE_RESPONSE_OK);
    v.min = 500_000_000;
    v.max = 2_000_000_000;
    v.cur = 2_000_000_000;
    v.temp = temp;
    probed(v)
}

#[test]
fn heat_throttles_the_arm_clock_through_the_firmware_and_never_under_the_floor() {
    // 40 % real-time density: the deadline floor is OPP 2 (1.5 GHz).
    let m = model(500_000);
    let mut r = rt(&m);
    r.assume_boot(&m, |_| Some(2_000_000));
    let mut f = pi_with_model_range(PASSIVE + 1_000);
    let mut inp = Inputs::IDLE;
    inp.want[0] = Some(3);
    inp.admitted_ppm[0] = 400_000;
    let mut s = Settled { level: 0, shutdown: false };
    for k in 0..6 {
        s = r.tick(&mut f, &m, k * 100, &inp);
    }
    assert_eq!(f.mbox.arm_clock_rate(), Ok(1_500_000_000), "pulled down to the floor, no further");
    assert_eq!(sets(&mut f), [1_500_000_000], "one request: the floor held the rest");
    assert_eq!(s.level, LEVEL_CAUTIOUS);
    // Cool: the governor gets the top back.
    f.mbox.port().vc().temp = 30_000;
    for k in 0..4 {
        r.tick(&mut f, &m, 1_000 + k * 100, &inp);
    }
    assert_eq!(f.mbox.arm_clock_rate(), Ok(2_000_000_000));
}

#[test]
fn the_probed_range_is_domain_zeros_opp_table_and_building_it_asks_the_firmware_nothing() {
    let mut f = probed(vc(CODE_RESPONSE_OK));
    let (m, r) = azos_energy::resolve(&EnergyModel::NONE, None, None, f.energy_model(4), 4);
    assert_eq!((m.source, r.source, r.firmware_fault), (ModelSource::Firmware, ModelSource::Firmware, None));
    assert_eq!(m.domains().len(), 1);
    let d = &m.domains()[0];
    assert_eq!(d.cpus, 0b1111, "every core of the cluster shares the one clock");
    let khz: Vec<u32> = d.opps().iter().map(|o| o.freq_khz).collect();
    assert_eq!(khz, (15..=24).map(|h| h * 100_000).collect::<Vec<_>>(), "min, a step of 100 MHz, max");
    assert!(d.opps().iter().all(|o| o.power_mw > 0), "a model with a zero power is refused");
    assert!(f.mbox.port().vc().asked.is_empty(), "the table is made from the probe; no clock was asked or moved");
}

#[test]
fn the_table_ends_at_the_maximum_the_firmware_reported() {
    let mut v = vc(CODE_RESPONSE_OK);
    v.max = 2_450_000_000;
    let f = probed(v);
    let m = f.energy_model(4).unwrap().unwrap();
    let top = m.domains()[0].opps().last().copied().unwrap();
    assert_eq!((top.freq_khz, top.capacity), (2_450_000, 1024), "past the maximum is a rate the firmware refuses");
    assert_eq!(m.validate(4), Ok(()));
}

#[test]
fn no_probed_range_is_no_table() {
    // Never probed.
    assert!(fw(vc(CODE_RESPONSE_OK)).energy_model(4).is_none());
    // An emulated property channel: the range tags come back unanswered.
    let mut v = vc(CODE_RESPONSE_OK);
    v.range = false;
    let mut f = fw(v);
    assert!(f.probe_clock().is_err());
    assert!(f.energy_model(4).is_none());
}

#[test]
fn every_opp_of_the_table_is_a_rate_the_actuator_gets_from_a_100_mhz_firmware() {
    let mut f = probed(vc(CODE_RESPONSE_OK));
    let m = f.energy_model(4).unwrap().unwrap();
    // Down the table and back up it: each step lands on its own rate.
    let opps = m.domains()[0].opps();
    for o in opps.iter().rev().chain(opps.iter()) {
        assert_eq!(f.set_opp(0, o), Ok(()), "{} kHz", o.freq_khz);
        assert_eq!(f.mbox.arm_clock_rate(), Ok(o.freq_khz * 1000));
    }
}

#[test]
fn the_clock_the_firmware_booted_at_is_an_opp_of_the_table() {
    let mut v = vc(CODE_RESPONSE_OK);
    v.cur = 1_700_000_000;
    let mut f = probed(v);
    let m = f.energy_model(4).unwrap().unwrap();
    let mut r = rt(&m);
    let boot = f.arm_khz();
    r.assume_boot(&m, |d| boot.filter(|_| d == 0));
    let at = r.dvfs.current(0).expect("the boot clock names an OPP");
    assert_eq!(m.domains()[0].opps()[at].freq_khz, 1_700_000);
}

#[test]
fn without_a_range_the_heat_raises_the_level_instead_of_a_clock_nobody_moved() {
    let m = model(500_000);
    let mut r = rt(&m);
    r.assume_boot(&m, |_| Some(2_000_000));
    let mut v = vc(CODE_RESPONSE_OK);
    v.range = false;
    v.temp = PASSIVE + 1_000;
    let mut f = fw(v);
    assert!(f.probe_clock().is_err());
    f.mbox.port().vc().asked.clear();
    let mut inp = Inputs::IDLE;
    inp.want[0] = Some(3);
    let mut s = Settled { level: 0, shutdown: false };
    for k in 0..2 {
        s = r.tick(&mut f, &m, k * 100, &inp);
    }
    assert_eq!(s.level, LEVEL_CAUTIOUS);
    assert_eq!(r.dvfs.refused(), 2);
    assert!(sets(&mut f).is_empty(), "no clock request reached the firmware");
}
