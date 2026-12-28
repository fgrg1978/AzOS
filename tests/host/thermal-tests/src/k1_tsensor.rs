// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! K1 `TSEN` (`drivers/thermal/spacemit/k1_tsensor.c`, Linux v7.3): init order, per-channel half-word, offset.
use azos_dtb::{dtb_thermal, DtThermal};
use azos_thermal::dt::build;
use azos_thermal::k1::*;
use azos_thermal::sensor::{SensorBank, SensorError};
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Default)]
struct Regs {
    r: RefCell<HashMap<usize, u32>>,
    writes: RefCell<Vec<(usize, u32)>>,
}

impl Regs {
    fn rd(&self, off: usize) -> u32 {
        self.r.borrow().get(&off).copied().unwrap_or(0)
    }
    fn wr(&self, off: usize, v: u32) {
        self.writes.borrow_mut().push((off, v));
        self.r.borrow_mut().insert(off, v);
    }
    fn set(&self, off: usize, v: u32) {
        self.r.borrow_mut().insert(off, v);
    }
}

azos_drvkit::model32!(Regs);

/// A block that has been started with channel data written.
fn running(data: &[(usize, u32)]) -> Regs {
    let r = Regs::default();
    K1Tsensor::new(&r).start().unwrap();
    for &(o, v) in data {
        r.set(o, v);
    }
    r
}

#[test]
fn start_follows_the_linux_init_order_and_values() {
    let r = Regs::default();
    // Bits the init must keep or clear: CTUNE and SW_CTRL set, a stray bit 30 kept.
    r.set(0x00, (0xf << 8) | (0xf << 18) | (1 << 30));
    r.set(0x0c, 0xff00_0000 | 0x00ff_ffff);
    r.set(0x08, 1 << 9);
    assert_eq!(K1Tsensor::new(&r).start(), Ok(()));
    assert_eq!(
        *r.writes.borrow(),
        [
            // Interrupts masked.
            (0x14, 0xffff_ffff),
            // TIME: [23:0] replaced by FILTER_PERIOD[21:20] | ADC_CNT_RST[7:4] | WAIT_REF_CNT[3:0].
            (0x0c, 0xff00_0000 | 0x0030_00ff),
            // PCTRL: SW_CTRL and CTUNE cleared; RAW_SEL, TEMP_MODE, HW_AUTO_MODE, ENABLE set.
            (0x00, (1 << 30) | (1 << 7) | (1 << 3) | (1 << 23) | 1),
            // EN: the five sensors, the other bits kept.
            (0x08, (1 << 9) | 0x1f),
        ]
    );
}

#[test]
fn each_channel_is_a_half_word_and_the_reading_is_degrees_plus_278() {
    // Channels 0/1 share 0x20, 2/3 share 0x24, 4 is alone at 0x28.
    let r = running(&[(0x20, (300 << 16) | 350), (0x24, (400 << 16) | 278 + 85), (0x28, 500)]);
    let mut s = K1Tsensor::new(&r);
    assert_eq!(s.read_mdeg(0), Ok((350 - 278) * 1000));
    assert_eq!(s.read_mdeg(1), Ok((300 - 278) * 1000));
    assert_eq!(s.read_mdeg(2), Ok(85_000));
    assert_eq!(s.read_mdeg(3), Ok((400 - 278) * 1000));
    assert_eq!(s.read_mdeg(4), Ok((500 - 278) * 1000));
    // Below the offset is a negative temperature, not a wrap.
    let r = running(&[(0x20, 200)]);
    assert_eq!(K1Tsensor::new(&r).read_mdeg(0), Ok(-78_000));
    // No such sensor.
    assert_eq!(s.read_mdeg(5), Err(SensorError::Absent));
}

#[test]
fn a_block_that_is_not_converting_is_invalid_not_zero_degrees() {
    // Not started: control and enable clear.
    let idle = Regs::default();
    idle.set(0x20, 350);
    assert_eq!(K1Tsensor::new(&idle).read_mdeg(0), Err(SensorError::Invalid));
    // Started, no conversion landed yet.
    let r = running(&[(0x20, 0)]);
    assert_eq!(K1Tsensor::new(&r).read_mdeg(0), Err(SensorError::Invalid));
    // A half-word of all ones is not a temperature.
    let r = running(&[(0x20, 0xffff_ffff)]);
    let mut s = K1Tsensor::new(&r);
    assert_eq!(s.read_mdeg(0), Err(SensorError::Invalid));
    assert_eq!(s.read_mdeg(1), Err(SensorError::Invalid));
    // One sensor disabled in EN is invalid, the others are not.
    let r = running(&[(0x20, (300 << 16) | 350), (0x08, 0x1f & !(1 << 1))]);
    let mut s = K1Tsensor::new(&r);
    assert_eq!(s.read_mdeg(1), Err(SensorError::Invalid));
    assert_eq!(s.read_mdeg(0), Ok(72_000));
}

/// Answers and keeps nothing. A block held in reset reads zeros (or whatever it reads) and drops writes.
struct Deaf {
    read: u32,
    writes: RefCell<Vec<(usize, u32)>>,
}

impl Deaf {
    fn rd(&self, _: usize) -> u32 {
        self.read
    }
    fn wr(&self, off: usize, v: u32) {
        self.writes.borrow_mut().push((off, v));
    }
}

azos_drvkit::model32!(Deaf);

#[test]
fn a_window_with_nothing_behind_it_is_refused_before_anything_is_written() {
    // All ones: what a window with no device answers.
    let w = Deaf { read: 0xffff_ffff, writes: RefCell::new(vec![]) };
    assert_eq!(K1Tsensor::new(&w).start(), Err(StartError::NoWindow));
    assert!(w.writes.borrow().is_empty(), "{:?}", w.writes.borrow());
}

#[test]
fn a_block_that_does_not_keep_the_writes_is_refused() {
    // Held in reset: reads zeros, writes are dropped.
    let w = Deaf { read: 0, writes: RefCell::new(vec![]) };
    assert_eq!(K1Tsensor::new(&w).start(), Err(StartError::NotHeld));
    // The registers were written (the refusal comes after), and the block is not reported as converting.
    assert!(!w.writes.borrow().is_empty());
}

/// A block that drops the writes to one register and keeps the rest.
struct Drops(Regs, usize);

impl Drops {
    fn rd(&self, off: usize) -> u32 {
        self.0.rd(off)
    }
    fn wr(&self, off: usize, v: u32) {
        if off != self.1 {
            self.0.wr(off, v);
        }
    }
}

azos_drvkit::model32!(Drops);

#[test]
fn a_block_that_keeps_one_of_the_two_checked_registers_but_not_the_other_is_refused() {
    // Each register is checked on its own. Dropping the control word would let the enables pass, and the other way round.
    for dropped in [0x00, 0x08] {
        let h = Drops(Regs::default(), dropped);
        assert_eq!(K1Tsensor::new(&h).start(), Err(StartError::NotHeld), "register {dropped:#x} dropped");
    }
    // A register the check does not read may be dropped without refusal.
    let h = Drops(Regs::default(), 0x0c);
    assert_eq!(K1Tsensor::new(&h).start(), Ok(()));
}

#[test]
fn the_jupiter_zones_resolve_to_the_five_sensors_by_their_cell() {
    let p = format!("{}/../soc-tests/fixtures/k1-jupiter.dtb", env!("CARGO_MANIFEST_DIR"));
    let mut blob = std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    blob.extend_from_slice(&[0; 8]);
    let dt: DtThermal = dtb_thermal(azos_dtb::check(&blob).expect("a whole tree")).expect("readable blob");
    assert_eq!(dt.zones().len(), 5);
    let model = azos_energy::model::EnergyModel::from_source(azos_energy::model::ModelSource::Topology);
    // The board's resolver: `thermal-sensors = <&thermal N>` is channel N.
    let built = build(&dt, &model, &crate::BOUNDS, |_, cell| u8::try_from(cell).ok().filter(|&c| c < K1_SENSORS));
    assert_eq!(built.zones_dropped, 0);
    let z = built.thermal.zones();
    let sensors: Vec<u8> = z.iter().map(|z| z.sensor).collect();
    assert_eq!(sensors, [0, 1, 2, 3, 4]);
    // soc and package have only the 115 C critical trip; the other three also a passive one at 85 C.
    let trips: Vec<usize> = z.iter().map(|z| z.trips().len()).collect();
    assert_eq!(trips, [1, 1, 2, 2, 2]);
}

#[test]
fn the_k1_runtime_keeps_all_five_zones_and_knows_where_each_cluster_boots() {
    use azos_dtb::dtb_energy;
    let p = format!("{}/../soc-tests/fixtures/k1-jupiter.dtb", env!("CARGO_MANIFEST_DIR"));
    let mut blob = std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    blob.extend_from_slice(&[0; 8]);
    let dt: DtThermal = dtb_thermal(azos_dtb::check(&blob).expect("a whole tree")).expect("readable blob");
    let energy = dtb_energy(azos_dtb::check(&blob).expect("a whole tree")).expect("readable blob");
    let model = azos_energy::dt::from_dt(&energy, &crate::by_reg).unwrap().unwrap();
    assert_eq!(model.domains().len(), 2);
    // Cluster 0 booted at 1.6 GHz, cluster 1 at 819 MHz (the OPP table has 819.0 MHz).
    let (rt, report) = runtime_from_dt(&dt, &model, &crate::BOUNDS, |d| Some(if d == 0 { 1_600_000 } else { 819_000 }));
    assert_eq!((report.zones, report.zones_dropped), (5, 0), "{report:?}");
    assert_eq!((rt.dvfs.current(0), rt.dvfs.current(1)), (Some(4), Some(1)));
    // The one-sensor rule of the other boards keeps the zone on cell 0 and drops the four channels it cannot name.
    let (one, r1) = azos_thermal::runtime::Runtime::from_dt(&dt, &model, &crate::BOUNDS, |_| None);
    assert_eq!((r1.zones, r1.zones_dropped), (1, 4));
    assert_eq!(one.thermal.zones().len(), 1);
    // The channel of a cell, and nothing past the five.
    assert_eq!((sensor_of(1, 0), sensor_of(7, 4), sensor_of(1, 5), sensor_of(1, u32::MAX)), (Some(0), Some(4), None, None));
}
