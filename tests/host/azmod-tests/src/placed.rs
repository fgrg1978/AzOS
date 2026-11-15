// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One driver source, two placements: the INA219 linked in (`y`, the chip
//! logic over a bus the host implements) and built as a module (`m`, the
//! module glue over the kit's imports, which this test provides as the
//! ring-3 host does) answer the same chip with the same records.

use azos_drvkit::az::{grant, Grant};
use azos_ina219::{Bus, Ina219, POWER_DATA_SIZE};
use std::cell::RefCell;

/// An INA219 that answers fixed bus voltage and current words and records
/// every write.
#[derive(Default, Clone)]
struct Chip {
    writes: Vec<Vec<u8>>,
    dead: bool,
}

impl Chip {
    fn reg(reg: u8) -> [u8; 2] {
        match reg {
            0x02 => ((12_000u16 / 4) << 3).to_be_bytes(),
            0x04 => 4_000u16.to_be_bytes(),
            _ => [0, 0],
        }
    }
}

impl Bus for Chip {
    fn write(&mut self, data: &[u8]) -> bool {
        self.writes.push(data.to_vec());
        !self.dead
    }
    fn read(&mut self, reg: u8, buf: &mut [u8]) -> bool {
        buf.copy_from_slice(&Chip::reg(reg)[..buf.len()]);
        !self.dead
    }
}

/// The module's state is one per process, as in its host: one test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

thread_local! {
    static KIT_CHIP: RefCell<(u32, Chip)> = RefCell::new((0, Chip::default()));
}

// The kit's ring-3 functions, as a host provides them to a module.
#[no_mangle]
extern "C" fn azk_i2c_write(dev: u32, data: *const u8, len: usize) -> bool {
    // SAFETY: the module passes a live slice.
    let d = unsafe { std::slice::from_raw_parts(data, len) };
    KIT_CHIP.with(|c| {
        let c = &mut *c.borrow_mut();
        c.0 == dev && c.1.write(d)
    })
}
#[no_mangle]
extern "C" fn azk_i2c_read(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool {
    // SAFETY: the module passes a live exclusive slice.
    let b = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    KIT_CHIP.with(|c| {
        let c = &mut *c.borrow_mut();
        c.0 == dev && c.1.read(reg, b)
    })
}
#[no_mangle]
extern "C" fn azk_now_us() -> u64 {
    0
}
#[no_mangle]
extern "C" fn azk_log(_: *const u8, _: usize) {}
#[no_mangle]
extern "C" fn azk_abort(code: u32) -> ! {
    panic!("module abort {code}")
}

fn record_m() -> [u8; POWER_DATA_SIZE] {
    let mut rec = [0u8; POWER_DATA_SIZE];
    // SAFETY: a buffer of `len` bytes.
    let n = unsafe { azos_ina219_az::azmod_read(rec.as_mut_ptr(), rec.len()) };
    assert_eq!(n, POWER_DATA_SIZE);
    rec
}

fn stats_m() -> [u64; 4] {
    let mut w = [0u64; 4];
    // SAFETY: four words.
    unsafe { azos_ina219_az::azmod_stats(w.as_mut_ptr()) };
    w
}

#[test]
fn both_placements_read_the_same() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut y_bus = Chip::default();
    let mut y = Ina219::new();
    assert!(y.init(&mut y_bus));
    KIT_CHIP.with(|c| *c.borrow_mut() = (9, Chip::default()));
    let g = [Grant { kind: grant::I2C, handle: 9 }];
    // SAFETY: one grant.
    assert_eq!(unsafe { azos_ina219_az::azmod_entry(g.as_ptr(), 1) }, 0);
    for t in [0u64, 100_000, 200_000, 350_000] {
        y.poll(&mut y_bus, t);
        azos_ina219_az::azmod_poll(t);
    }
    let mut rec_y = [0u8; POWER_DATA_SIZE];
    assert_eq!(y.read_power(&mut rec_y), POWER_DATA_SIZE);
    assert_eq!(record_m(), rec_y, "the same record in both placements");
    assert_eq!(stats_m(), [y.sample_count() as u64, y.read_failures() as u64, 1, y.charge_ma_us()]);
    let m_writes = KIT_CHIP.with(|c| c.borrow().1.writes.clone());
    assert_eq!(m_writes, y_bus.writes, "the same register writes");
}

#[test]
fn a_dead_chip_reads_nothing() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    KIT_CHIP.with(|c| *c.borrow_mut() = (3, Chip { dead: true, ..Chip::default() }));
    let g = [Grant { kind: grant::I2C, handle: 3 }];
    // SAFETY: one grant.
    assert_eq!(unsafe { azos_ina219_az::azmod_entry(g.as_ptr(), 1) }, 0, "an absent chip is retried, not refused");
    assert!(!azos_ina219_az::azmod_init());
    let mut rec = [0u8; POWER_DATA_SIZE];
    // SAFETY: a buffer of `len` bytes.
    assert_eq!(unsafe { azos_ina219_az::azmod_read(rec.as_mut_ptr(), rec.len()) }, 0);
    assert_eq!(stats_m()[2], 0, "unconfigured");
}

#[test]
fn an_entry_without_i2c_is_refused() {
    let _one = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let g = [Grant { kind: grant::MMIO, handle: 1 }];
    // SAFETY: one grant.
    assert_eq!(unsafe { azos_ina219_az::azmod_entry(g.as_ptr(), 1) }, -1);
}
