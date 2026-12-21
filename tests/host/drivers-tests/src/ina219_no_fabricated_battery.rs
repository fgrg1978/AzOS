// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An unconfigured INA219 must not report a healthy battery. The chip logic is a struct over
//! a `Bus` trait (`crates/drivers/ina219`), so each test owns its chip and its bus.

use super::ina219::{Bus, Ina219, POWER_DATA_SIZE};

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
    /// `mv` on the bus, `ma` drawn (0.1 mA LSB, as calibration 4096 sets).
    fn chip(mv: u16, ma: u16) -> Self {
        FakeBus { present: true, bus_voltage: (mv / 4) << 3, current: ma * 10, writes: Vec::new() }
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

/// **The composition that made "never initialised" read as "battery
/// full".** Pinned as arithmetic: `mah_used` = 0 (nothing polled) ->
/// `capacity_pct` = 100 -> `failsafe_level` = 0, "no battery failsafe".
/// Correct arithmetic for a real full pack; it is asserted so that the
/// guard in `read_power` is understood as load-bearing.
#[test]
fn unpolled_state_reads_full_battery() {
    let chip = Ina219::new();
    assert_eq!(chip.mah_used(), 0, "nothing has polled");
    assert_eq!(chip.capacity_pct(), 100);
    assert_eq!(chip.failsafe_level(), 0, "reads as 'no failsafe'");
}

/// So `read_power` must refuse while unconfigured: 0 bytes, the sensor
/// dispatch's "no data", and the buffer untouched.
///
/// **Canary.** Delete the `!self.initialized` half of the guard: this goes
/// red while the arithmetic test above stays green.
#[test]
fn read_power_refuses_unconfigured_chip() {
    let chip = Ina219::new();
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
    let mut chip = Ina219::new();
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
    let mut chip = Ina219::new();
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
    let mut chip = Ina219::new();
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
    let mut chip = Ina219::new();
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
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    assert_eq!((chip.sample_count(), chip.voltage_mv()), (1, 7400));
    bus.present = false;
    for _ in 0..5 { chip.poll(&mut bus, 0); }
    assert_eq!(chip.sample_count(), 1, "a failed poll is not a sample");
    assert_eq!(chip.read_failures(), 5, "one failure per poll, visible");
    assert_eq!(chip.voltage_mv(), 7400, "the last good sample stays");
    assert!(!chip.sag_detected(), "a chip that stopped answering is not a sag");
}

/// The good path, which the in-kernel tests could not reach from the
/// host: calibration then config written, the record decoded.
#[test]
fn configured_chip_publishes_record() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    assert_eq!(bus.writes, vec![vec![0x05, 0x10, 0x00], vec![0x00, 0x39, 0x9F]],
        "calibration 4096, then config 0x399F");
    chip.poll(&mut bus, 0);
    let mut b = [0u8; POWER_DATA_SIZE];
    assert_eq!(chip.read_power(&mut b), POWER_DATA_SIZE);
    assert_eq!(u16::from_le_bytes([b[0], b[1]]), 7400);
    assert_eq!(u16::from_le_bytes([b[2], b[3]]), 1500);
    assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), 0);
    assert_eq!((b[8], b[9], b[10], b[11]), (100, 0, 0, 0));
}

/// Sag: a drop of more than 500 mV between two samples, and only then.
#[test]
fn voltage_drop_past_threshold_sags() {
    let mut bus = FakeBus::chip(7400, 0);
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 0);
    bus.bus_voltage = (7000 / 4) << 3;
    chip.poll(&mut bus, 0);
    assert!(!chip.sag_detected(), "400 mV is under the threshold");
    bus.bus_voltage = (6400 / 4) << 3;
    chip.poll(&mut bus, 0);
    assert!(chip.sag_detected(), "600 mV is past it");
}

/// mAh: summed raw (mA x us) and divided at read time. 36 000 intervals
/// of 100 ms at 1 mA is 1 mAh; per-sample division would give 0.
#[test]
fn mah_integrates_without_truncation() {
    let mut bus = FakeBus::chip(7400, 1);
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    for i in 0..=36_000u64 { chip.poll(&mut bus, i * 100_000); }
    assert_eq!(chip.mah_used(), 1);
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
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 5_000_000);
    assert_eq!(chip.charge_ma_us(), 0);
}

/// Irregular intervals: 100 ms, 250 ms, 1 s at 1500 mA is 1500 mA x
/// 1.35 s, not three nominal 100 ms periods.
#[test]
fn charge_is_current_times_interval() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    for t in [0u64, 100_000, 350_000, 1_350_000] { chip.poll(&mut bus, t); }
    assert_eq!(chip.charge_ma_us(), 1500 * 1_350_000);
}

/// An hour at 1500 mA is 1500 mAh whatever the cadence: sampled every
/// 250 ms here (a cadence-counting sum reads 600).
#[test]
fn slow_cadence_hour_full_charge() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    for i in 0..=14_400u64 { chip.poll(&mut bus, i * 250_000); }
    assert_eq!(chip.mah_used(), 1500);
    assert_eq!(chip.capacity_pct(), 58, "(3600 - 1500) / 3600");
}

/// Failed reads publish no sample and leave the sample time where it
/// was, so the next good sample covers the whole gap.
#[test]
fn failed_read_leaves_gap() {
    let mut bus = FakeBus::chip(7400, 1500);
    let mut chip = Ina219::new();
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
    let mut chip = Ina219::new();
    assert!(chip.init(&mut bus));
    chip.poll(&mut bus, 1_000_000);
    chip.poll(&mut bus, 500_000);
    assert_eq!(chip.charge_ma_us(), 0);
}
