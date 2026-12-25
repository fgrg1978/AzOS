// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An unconfigured INA219 must not report a healthy battery. The chip logic is a struct over
//! a `Bus` trait (`crates/drivers/ina219`), so each test owns its chip and its bus.

use super::ina219::{Bus, Calibration, Ina219, POWER_DATA_SIZE};
use azos_devif::i2c::{chip, Row};
use azos_devif::powermon::Record;

/// The common breakout board: 0.1 ohm, 3.2 A, so 0.1 mA a count and calibration 4096.
pub(super) const CAL: Calibration = Calibration::of(100_000, 3_200).unwrap();

const CNVR: u16 = 1 << 1;
const OVF: u16 = 1 << 0;

fn record(chip: &Ina219) -> Record {
    let mut b = [0u8; POWER_DATA_SIZE];
    assert_eq!(chip.read_power(&mut b), POWER_DATA_SIZE);
    Record::decode(&b).unwrap()
}

/// A bus with an INA219 behind it, or with nothing (`present = false`).
/// `writes` records every accepted write.
struct FakeBus {
    present: bool,
    bus_voltage: u16,
    current: u16,
    writes: Vec<Vec<u8>>,
}

impl FakeBus {
    fn absent() -> Self {
        FakeBus { present: false, bus_voltage: 0, current: 0, writes: Vec::new() }
    }
    /// `mv` on the bus with a finished conversion, `ma` into the load (0.1 mA LSB, as calibration 4096 sets).
    fn chip(mv: u16, ma: i16) -> Self {
        FakeBus { present: true, bus_voltage: ((mv / 4) << 3) | CNVR, current: (ma * 10) as u16, writes: Vec::new() }
    }
}

impl Bus for FakeBus {
    fn write(&mut self, data: &[u8]) -> bool {
        if self.present { self.writes.push(data.to_vec()); }
        self.present
    }
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
        if !self.present || buf.len() != 2 { return false; }
        let v = match reg { 0x02 => self.bus_voltage, 0x04 => self.current, _ => 0 };
        buf.copy_from_slice(&v.to_be_bytes());
        true
    }
}

/// `read_power` refuses while unconfigured: 0 bytes, the sensor
/// dispatch's "no data", and the buffer untouched.
///
/// **Canary.** Delete the `!self.initialized` half of the guard: this goes red.
#[test]
fn read_power_refuses_unconfigured_chip() {
    let chip = Ina219::new(CAL);
    let mut buf = [0xAAu8; POWER_DATA_SIZE];
    assert_eq!(chip.read_power(&mut buf), 0,
        "an unconfigured INA219 must report NO data, not a full battery");
    assert!(buf.iter().all(|&b| b == 0xAA), "the buffer must be untouched");
}

/// A configured chip with no published sample reports no data: zero volts
/// and a full battery would be a made-up record.
///
/// **Canary.** Delete the `last_sample_us.is_none()` half of the guard in
/// `read_power`: this goes red.
#[test]
fn read_power_needs_one_sample() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    let mut buf = [0xAAu8; POWER_DATA_SIZE];
    assert_eq!(chip.read_power(&mut buf), 0, "configured, nothing sampled yet");
    assert!(buf.iter().all(|&b| b == 0xAA), "the buffer must be untouched");
    chip.poll(&mut bus, 0);
    assert_eq!(chip.read_power(&mut buf), POWER_DATA_SIZE);
}

/// `Monitor` is the `PowerMon` interface both hosts serve (ring 3 behind
/// an endpoint, the kernel per direct call), so the two placements answer
/// from the same code: `read` is the record and the acquisition stamp,
/// `stats` the counters.
///
/// **Canary.** Swap the `samples`/`failures` fields in `Monitor::stats`, or
/// drop the `acq_ns` stamp from `read`: this goes red.
#[test]
fn monitor_answers_from_chip_state() {
    use azos_devif::powermon::PowerMon;
    use azos_devif::outcome;
    use azos_ina219::Monitor;
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert_eq!(Monitor { chip: &chip, acq_ns: 7 }.read().code, outcome::NOT_READY, "unconfigured: no data");
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 1_000);
    chip.poll(&mut bus, 101_000);
    let mut direct = [0u8; POWER_DATA_SIZE];
    assert_eq!(chip.read_power(&mut direct), POWER_DATA_SIZE);
    let r = Monitor { chip: &chip, acq_ns: 0x1122_3344_5566_7788 }.read();
    assert!(r.is_ok());
    let mut got = [0u8; POWER_DATA_SIZE];
    assert_eq!(r.value.copy_to(&mut got), POWER_DATA_SIZE);
    assert_eq!(got, direct);
    assert_eq!(r.value.acq_ns, 0x1122_3344_5566_7788);
    let st = Monitor { chip: &chip, acq_ns: 0 }.stats().value;
    assert_eq!(st.samples, 2, "two samples");
    assert_eq!(st.failures, 0, "no failures");
    assert!(st.configured);
    assert_eq!(st.charge_ma_us, 1500 * 100_000, "1500 mA over the 100 ms between the two samples");
}

/// A buffer too small is refused independently of initialisation.
#[test]
fn short_buffer_refused_before_init() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    let mut small = [0u8; POWER_DATA_SIZE - 1];
    assert_eq!(chip.read_power(&mut small), 0);
}

/// **A chip that is not there stays unconfigured.** The in-kernel
/// `ina219_init` marked the chip ready without checking that its writes
/// landed, so an absent monitor then answered `read_power` from its boot
/// defaults. Now the two configuration writes decide it.
///
/// **Canary.** Make `init` set `initialized = true` unconditionally: the
/// first assertion goes red.
#[test]
fn absent_chip_reports_nothing() {
    let mut bus = FakeBus::absent();
    let mut chip = Ina219::new(CAL);
    assert!(!chip.init(&mut bus), "no device answered the configuration writes");
    assert!(!chip.is_initialized());
    chip.poll(&mut bus, 0);
    assert_eq!(chip.sample_count(), 0);
    assert_eq!(chip.read_failures(), 0, "an unconfigured chip is not polled at all");
    assert_eq!(chip.read_power(&mut [0u8; POWER_DATA_SIZE]), 0);
}

/// **A poll that cannot reach the chip must publish nothing.** Configured
/// while present, then gone: every register read fails. Zero volts and
/// zero amps would be a specific, alarming claim about the pack; the last
/// good sample stays, `sample_count` does not move, `read_failures` does,
/// one per poll (the first failed register aborts the poll).
///
/// **Canary.** Decode `buf` in `read_register` whatever `Bus::read`
/// returned: `sample_count` advances and the voltage drops to 0.
#[test]
fn unreachable_chip_publishes_nothing() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    assert_eq!((chip.sample_count(), chip.voltage_mv()), (1, 7400));
    bus.present = false;
    for _ in 0..5 { chip.poll(&mut bus, 0); }
    assert_eq!(chip.sample_count(), 1, "a failed poll is not a sample");
    assert_eq!(chip.read_failures(), 5, "one failure per poll, visible");
    assert_eq!(chip.voltage_mv(), 7400, "the last good sample stays");
}

/// The good path, which the in-kernel tests could not reach from the
/// host: calibration then config written, the record decoded.
#[test]
fn configured_chip_publishes_record() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    assert_eq!(bus.writes, vec![vec![0x05, 0x10, 0x00], vec![0x00, 0x39, 0x9F]],
        "calibration 4096, then config 0x399F");
    chip.poll(&mut bus, 0);
    assert_eq!(record(&chip), Record { voltage_mv: 7400, current_ma: 1500, ..Record::default() });
}

/// **The current register is two's complement.** 0xFFF6 is 1 mA into the
/// source, and a pack that charges counts down, not up. Canary
/// `ina219-unsigned`: the register is read as `u16`.
#[test]
fn reverse_current_is_negative() {
    let mut bus = FakeBus::chip(7400, -1);
    assert_eq!(bus.current, 0xFFF6);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    assert_eq!(record(&chip).current_ma, -1);
    bus.current = (-5_000i16) as u16;
    chip.poll(&mut bus, 10_000_000);
    assert_eq!(chip.charge_ma_us(), -500 * 10_000_000);
    chip.poll(&mut bus, 3_610_000_000);
    assert_eq!(record(&chip).charge_mah, -501);
}

/// **Over the range the current is the end of it, and counts.** More flows than the part says, so the least it can have
/// been is charged: a load that stalls the motors does not leave the pack fuller. Canaries `ina219-ovf-ignored`,
/// `ina219-overrange-not-counted`.
#[test]
fn overrange_counts_at_full_scale() {
    use azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_OVERRANGE;
    use azos_devif::powermon::PowerMon;
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    bus.bus_voltage |= OVF;
    bus.current = (-7i16) as u16;
    chip.poll(&mut bus, 1_000_000);
    let s = azos_ina219::Monitor { chip: &chip, acq_ns: 1 }.read().value;
    assert_eq!(s.flags, SENSOR_SAMPLE_FLAG_OVERRANGE);
    assert_eq!(record(&chip), Record { voltage_mv: 7400, current_ma: 3200, overrange: true, ..Record::default() });
    assert_eq!(chip.charge_ma_us(), 3200 * 1_000_000);

    bus.bus_voltage &= !OVF;
    for (raw, ma, over) in [(31_999, 3199, false), (32_000, 3200, true), (-32_000, -3200, true), (i16::MIN, -3200, true)] {
        bus.current = raw as u16;
        chip.poll(&mut bus, 1_000_000);
        assert_eq!((record(&chip).current_ma, record(&chip).overrange), (ma, over), "{raw}");
    }
}

/// Between the configuration and the first conversion the registers hold
/// nothing: no sample, and no failure of the bus either. Canary
/// `ina219-cnvr-ignored`.
#[test]
fn unconverted_chip_has_no_sample() {
    let mut bus = FakeBus::chip(0, 0);
    bus.bus_voltage = 0;
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    assert_eq!((chip.sample_count(), chip.read_failures()), (0, 0));
    assert_eq!(chip.read_power(&mut [0u8; POWER_DATA_SIZE]), 0);
}

/// Two counts have two epochs: the millisecond a count's first sample was taken in.
#[test]
fn restarted_count_has_another_epoch() {
    let mut bus = FakeBus::chip(7400, 1500);
    let epoch = |bus: &mut FakeBus, at: u64| {
        let mut chip = Ina219::new(CAL);
        assert!(chip.init(bus));
        chip.poll(bus, at);
        chip.poll(bus, at + 5_000_000);
        record(&chip).epoch
    };
    assert_eq!(epoch(&mut bus, 7_000_000), 7_000);
    assert_eq!(epoch(&mut bus, 7_003_000), 7_003, "restarted within the second");
    assert_eq!(epoch(&mut bus, 65_543_000_000), 65_543_000, "18.2 h later");
}

/// mAh: summed raw (mA x us) and divided at read time. 36 000 intervals
/// of 100 ms at 1 mA is 1 mAh; per-sample division would give 0.
#[test]
fn mah_integrates_without_truncation() {
    let mut bus = FakeBus::chip(7400, 1);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    for i in 0..=36_000u64 { chip.poll(&mut bus, i * 100_000); }
    assert_eq!(chip.charge_mah(), 1);
}

// ── The charge follows the clock, not a cadence ──────
//
// Each sample's current is weighted by the time the driver's clock
// measured since the previous published sample. Before, every poll stood
// for a nominal 1/`INA219_POLL_HZ` s, so a driver woken late (host load,
// a lower-priority hart) under-counted the pack by exactly the lateness.
//
// **Canary** (by hand): make `poll` add `current_ma x
// 100_000` per sample, ignoring `now_us` — the fixed cadence it replaced.
// The irregular-interval, slow-cadence, gap and backwards-clock tests go
// red (4); the first-sample test stays green (no interval to weigh).

/// The first sample has no interval behind it: no charge.
#[test]
fn first_sample_adds_no_charge() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 5_000_000);
    assert_eq!(chip.charge_ma_us(), 0);
}

/// Irregular intervals: 100 ms, 250 ms, 1 s at 1500 mA is 1500 mA x
/// 1.35 s, not three nominal 100 ms periods.
#[test]
fn charge_is_current_times_interval() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    for t in [0u64, 100_000, 350_000, 1_350_000] { chip.poll(&mut bus, t); }
    assert_eq!(chip.charge_ma_us(), 1500 * 1_350_000);
}

/// An hour at 1500 mA is 1500 mAh whatever the cadence: sampled every
/// 250 ms here (a cadence-counting sum reads 600).
#[test]
fn slow_cadence_hour_full_charge() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    for i in 0..=14_400u64 { chip.poll(&mut bus, i * 250_000); }
    assert_eq!(chip.charge_mah(), 1500);
}

/// Failed reads publish no sample and leave the sample time where it
/// was, so the next good sample covers the whole gap.
#[test]
fn failed_read_leaves_gap() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    bus.present = false;
    for t in [100_000u64, 200_000, 300_000, 400_000, 500_000] { chip.poll(&mut bus, t); }
    assert_eq!(chip.charge_ma_us(), 0, "a failed read is not a sample");
    bus.present = true;
    chip.poll(&mut bus, 1_000_000);
    assert_eq!(chip.charge_ma_us(), 1500 * 1_000_000);
    assert_eq!(chip.sample_count(), 2);
}

/// A clock reading earlier than the last sample adds nothing (and does
/// not wrap into an enormous interval).
#[test]
fn backwards_clock_adds_nothing() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new(CAL);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 1_000_000);
    chip.poll(&mut bus, 500_000);
    assert_eq!(chip.charge_ma_us(), 0);
}

/// The register value and the current a full-scale-ish count reads as, for the shunt of `row`.
fn measured(shunt_uohm: u32, max_current_ma: u32) -> Option<(u16, i32)> {
    let cal = Calibration::of_row(&Row { chip: chip::INA219, shunt_uohm, max_current_ma })?;
    let mut bus = FakeBus { present: true, bus_voltage: ((7400 / 4) << 3) | CNVR, current: 15_000, writes: Vec::new() };
    let mut chip = Ina219::new(cal);
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 1);
    let w = &bus.writes[0];
    assert_eq!(w[0], 0x05, "the calibration goes first");
    Some((u16::from_be_bytes([w[1], w[2]]), chip.current_ma()))
}

/// The same count is ten times the current through a ten times smaller shunt.
/// **Mutant** `ina219-shunt-ignored`: the calibration of the 0.1 ohm board whatever the row says.
#[test]
fn calibration_comes_from_the_shunt() {
    assert_eq!(measured(100_000, 3_200), Some((4096, 1_500)));
    assert_eq!(measured(10_000, 32_000), Some((4096, 15_000)));
    assert_eq!(measured(2_000, 20_000), Some((29_256, 10_500)), "0.7 mA a count, bit 0 clear");
}

/// **Mutant** `ina219-calibration-wraps`: a register value past 16 bits is cut to them.
#[test]
fn uncalibratable_shunt_is_refused() {
    for (shunt, max) in [(0, 3_200), (100_000, 0), (100, 3_200), (u32::MAX, u32::MAX), (1, u32::MAX)] {
        assert_eq!(Calibration::of(shunt, max), None, "{shunt} uohm, {max} mA");
    }
    let other = Row { chip: chip::ADS1115, shunt_uohm: 100_000, max_current_ma: 3_200 };
    assert_eq!(Calibration::of_row(&other), None, "a row of another part");
}

/// Whatever a signed row may say (`azos_topology::SHUNT_DROP_UV`), the driver can calibrate for.
#[test]
fn every_admitted_shunt_calibrates() {
    for shunt in [1u32, 10, 250, 2_000, 10_000, 100_000, 1_000_000, 100_000_000] {
        for drop_uv in [20_500u64, 33_333, 75_000, 160_000, 320_000] {
            let max = drop_uv * 1000 / shunt as u64;
            if max != 0 && max * shunt as u64 / 1000 >= 20_500 {
                assert!(Calibration::of(shunt, max as u32).is_some(), "{shunt} uohm, {max} mA");
            }
        }
    }
}

/// 2 mOhm at 20 A counts past 32000 before the shunt reaches 320 mV: the register ends the range there.
/// **Mutant** `ina219-fixed-full-scale`: the end of the range is the 0.1 ohm board's.
#[test]
fn full_scale_follows_the_shunt() {
    let mut chip = Ina219::new(Calibration::of(2_000, 20_000).unwrap());
    let mut bus = FakeBus { present: true, bus_voltage: ((7400 / 4) << 3) | CNVR, current: 32_500, writes: Vec::new() };
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 1);
    assert_eq!((record(&chip).overrange, chip.current_ma()), (false, 22_750));
    bus.current = i16::MAX as u16;
    chip.poll(&mut bus, 2);
    assert_eq!((record(&chip).overrange, chip.current_ma()), (true, 22_936));
}
