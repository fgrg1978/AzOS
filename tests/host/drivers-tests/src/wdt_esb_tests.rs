// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The 6300ESB over a model of the device QEMU implements: widths checked,
//! the two-write unlock consumed by one register write, two stages of
//! about 1 ms counts, a reset only when the output is enabled.

use std::cell::{Cell, RefCell};

use azos_drvkit::{Mmio, Width};

use crate::wdt_i6300esb as e;

struct Esb {
    config: Cell<u16>,
    lock: Cell<u8>,
    unlock_state: Cell<u8>,
    timer: [Cell<u32>; 2],
    left: Cell<u64>,
    stage: Cell<u8>,
    fired: Cell<bool>,
    reset: Cell<bool>,
    writes: RefCell<Vec<(usize, u64)>>,
}

impl Esb {
    fn new() -> Self {
        Esb {
            config: Cell::new(0), lock: Cell::new(0), unlock_state: Cell::new(0),
            timer: [Cell::new(0xF_FFFF), Cell::new(0xF_FFFF)], left: Cell::new(0), stage: Cell::new(1),
            fired: Cell::new(false), reset: Cell::new(false), writes: RefCell::new(Vec::new()),
        }
    }
    fn enabled(&self) -> bool {
        self.lock.get() & e::LOCK_ENABLE != 0
    }
    fn output(&self) -> bool {
        self.config.get() & e::CONFIG_OUTPUT_OFF == 0
    }
    fn restart(&self) {
        self.stage.set(1);
        self.left.set(self.timer[0].get() as u64);
    }
    /// One count is 1 ms in the model.
    fn run_ms(&self, ms: u64) {
        for _ in 0..ms {
            if !self.enabled() || self.reset.get() {
                continue;
            }
            let l = self.left.get().saturating_sub(1);
            self.left.set(l);
            if l > 0 {
                continue;
            }
            if self.stage.get() == 1 {
                self.stage.set(2);
                self.left.set(self.timer[1].get() as u64);
            } else if self.output() {
                self.fired.set(true);
                self.reset.set(true);
            }
        }
    }
    fn mem_write(&self, off: usize, w: Width, v: u64) {
        self.writes.borrow_mut().push((off, v));
        if off == e::RELOAD {
            match (self.unlock_state.get(), v) {
                (0, 0x80) => self.unlock_state.set(1),
                (1, 0x86) => self.unlock_state.set(2),
                (2, _) if w == Width::W16 => {
                    self.unlock_state.set(0);
                    if v as u16 & e::RELOAD_RESTART != 0 {
                        self.restart();
                    }
                    if v as u16 & e::RELOAD_FIRED != 0 {
                        self.fired.set(false);
                    }
                }
                _ => self.unlock_state.set(0),
            }
            return;
        }
        if self.unlock_state.get() == 2 && w == Width::W32 && (off == e::TIMER1 || off == e::TIMER2) {
            self.timer[off / 4].set(v as u32 & e::MAX_PRELOAD);
        }
        self.unlock_state.set(0);
    }
}

struct Cfg<'a>(&'a Esb);
struct Bar<'a>(&'a Esb);

impl Mmio for Cfg<'_> {
    fn load(&self, off: usize, w: Width) -> u64 {
        match (off, w) {
            (e::CFG_LOCK, Width::W8) => self.0.lock.get() as u64,
            (e::CFG_CONFIG, Width::W16) => self.0.config.get() as u64,
            _ => panic!("{w:?} read of config {off:#x}"),
        }
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        match (off, w) {
            (e::CFG_LOCK, Width::W8) if self.0.lock.get() & e::LOCK_LOCKED == 0 => {
                let was = self.0.enabled();
                self.0.lock.set(v as u8);
                if !was && self.0.enabled() {
                    self.0.restart();
                }
            }
            (e::CFG_LOCK, Width::W8) => {}
            (e::CFG_CONFIG, Width::W16) => self.0.config.set(v as u16),
            _ => panic!("{w:?} write of config {off:#x}: the device ignores it"),
        }
    }
    fn base(&self) -> usize {
        0
    }
}

impl Mmio for Bar<'_> {
    fn load(&self, off: usize, w: Width) -> u64 {
        match (off, w) {
            (e::RELOAD, Width::W16) => if self.0.fired.get() { 0x1200 } else { 0 },
            _ => 0,
        }
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        self.0.mem_write(off, w, v);
    }
    fn base(&self) -> usize {
        0
    }
}

fn armed(ms: u32) -> Esb {
    let d = Esb::new();
    e::setup(&Cfg(&d), &Bar(&d)).unwrap();
    e::arm(&Cfg(&d), &Bar(&d), e::preload_for_ms(ms).0);
    d
}

#[test]
fn preload_scale_matches_linux() {
    assert_eq!(e::preload_for_ms(1000), (512, 1000));
    assert_eq!(e::preload_for_ms(500), (256, 500));
    assert_eq!(e::preload_for_ms(100).0, 52);
}

#[test]
fn preload_is_clamped() {
    assert_eq!(e::preload_for_ms(0).0, 1);
    assert_eq!(e::preload_for_ms(u32::MAX).0, e::MAX_PRELOAD);
}

#[test]
fn armed_ms_stays_close() {
    for ms in (100..5000).step_by(7) {
        let (_, got) = e::preload_for_ms(ms);
        assert!(got.abs_diff(ms) <= 2, "{ms} armed as {got}");
    }
}

#[test]
fn setup_selects_reset_output() {
    let d = Esb::new();
    assert_eq!(e::setup(&Cfg(&d), &Bar(&d)), Ok(false));
    assert!(d.output(), "config {:#x}", d.config.get());
    assert_eq!(d.config.get() & 3, 3);
    assert!(!d.enabled());
}

#[test]
fn locked_function_is_refused() {
    let d = Esb::new();
    d.lock.set(e::LOCK_LOCKED);
    assert_eq!(e::setup(&Cfg(&d), &Bar(&d)), Err(e::Refused::Locked));
    assert_eq!(d.config.get(), 0);
    assert!(d.writes.borrow().is_empty());
}

#[test]
fn setup_reports_and_clears_fired() {
    let d = Esb::new();
    d.fired.set(true);
    assert_eq!(e::setup(&Cfg(&d), &Bar(&d)), Ok(true));
    assert!(!d.fired.get());
    assert_eq!(e::setup(&Cfg(&d), &Bar(&d)), Ok(false));
}

#[test]
fn arm_programs_both_stages() {
    let d = armed(500);
    assert_eq!((d.timer[0].get(), d.timer[1].get()), (256, 256));
    assert!(d.enabled());
}

#[test]
fn every_write_follows_an_unlock() {
    let d = armed(500);
    let w = d.writes.borrow();
    let mut i = 0;
    while i < w.len() {
        if w[i].0 == e::RELOAD && w[i].1 == e::UNLOCK1 as u64 {
            assert_eq!(w[i + 1], (e::RELOAD, e::UNLOCK2 as u64));
            i += 3;
        } else if w[i].0 == e::RELOAD {
            panic!("reload write {i} without its unlock");
        } else {
            panic!("register {:#x} written without an unlock", w[i].0);
        }
    }
}

#[test]
fn kicks_keep_it_alive() {
    let d = armed(200);
    for _ in 0..40 {
        d.run_ms(50);
        e::kick(&Bar(&d));
    }
    assert!(!d.reset.get());
}

#[test]
fn stall_resets_after_the_timeout() {
    let d = armed(200);
    d.run_ms(150);
    assert!(!d.reset.get());
    d.run_ms(100);
    assert!(d.reset.get() && d.fired.get());
}

#[test]
fn reset_needs_the_output() {
    let d = Esb::new();
    e::setup(&Cfg(&d), &Bar(&d)).unwrap();
    d.config.set(e::CONFIG_OUTPUT_OFF);
    e::arm(&Cfg(&d), &Bar(&d), 50);
    d.run_ms(500);
    assert!(!d.reset.get());
}

#[test]
fn disarm_stops_the_count() {
    let d = armed(100);
    e::disarm(&Cfg(&d), &Bar(&d));
    d.run_ms(1000);
    assert!(!d.reset.get());
}

#[test]
fn arm_after_disarm_runs_again() {
    let d = armed(100);
    e::disarm(&Cfg(&d), &Bar(&d));
    e::arm(&Cfg(&d), &Bar(&d), e::preload_for_ms(100).0);
    d.run_ms(300);
    assert!(d.reset.get());
}

/// Arm and disarm run with interrupts off: preempted half-way, they would hold the sequence and every kick would be skipped until they ran again.
/// Read from the source, as the statics around the driver do not build here.
#[test]
fn sequences_mask_interrupts() {
    const LIB: &str = include_str!("../../../../crates/drivers/wdt/src/lib.rs");
    let esb = LIB.split("mod i6300esb {").nth(1).and_then(|s| s.split("\n}\n").next()).unwrap();
    let body = |f: &str| esb.split(f).nth(1).and_then(|s| s.split("\n    }\n").next()).unwrap();
    for (f, write) in [("fn arm(", "e::arm("), ("fn disarm(", "e::disarm(")] {
        let b = body(f);
        let lock = b.find("let _seq = SEQUENCE.lock_irqsave();").unwrap_or_else(|| panic!("{f} can be preempted"));
        assert!(lock < b.find(write).unwrap());
    }
    assert!(body("fn kick(").contains("SEQUENCE.try_lock_irqsave()"), "a kick must not wait in the interrupt");
}
