// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The iTCO over a model of the ICH9 TCO block as QEMU implements it: 16-bit
//! registers only, 0.6 s ticks, a reset at the second expiry unless GCS
//! carries NO_REBOOT, a reload that restarts the expiry count. The status
//! registers are write-one-to-clear in one run and plain stores in the other.

use std::cell::{Cell, RefCell};

use azos_drvkit::{Mmio, Width};

use crate::wdt_itco as t;

struct Machine {
    sts1: Cell<u16>,
    sts2: Cell<u16>,
    cnt1: Cell<u16>,
    tmr: Cell<u16>,
    left_ms: Cell<u64>,
    expiries: Cell<u8>,
    reset: Cell<bool>,
    gcs: Cell<u32>,
    gcs_stuck: Cell<bool>,
    tmr_dead: Cell<bool>,
    halt_stuck: Cell<bool>,
    absent: Cell<bool>,
    w1c: bool,
    writes: RefCell<Vec<(usize, u16)>>,
}

impl Machine {
    fn new(w1c: bool) -> Self {
        Machine {
            sts1: Cell::new(0), sts2: Cell::new(0), cnt1: Cell::new(0), tmr: Cell::new(4), left_ms: Cell::new(0),
            expiries: Cell::new(0), reset: Cell::new(false), gcs: Cell::new(0), gcs_stuck: Cell::new(false),
            tmr_dead: Cell::new(false), halt_stuck: Cell::new(false), absent: Cell::new(false), w1c,
            writes: RefCell::new(Vec::new()),
        }
    }
    fn counting(&self) -> bool {
        self.cnt1.get() & t::CNT_TMR_HLT == 0 && self.tmr.get() & t::TMR_MASK > 1
    }
    fn reload(&self) {
        self.left_ms.set((self.tmr.get() & t::TMR_MASK) as u64 * 600);
    }
    fn run_ms(&self, ms: u64) {
        for _ in 0..ms {
            if !self.counting() || self.reset.get() {
                continue;
            }
            let l = self.left_ms.get() - 1;
            self.left_ms.set(l);
            if l == 0 {
                self.expire();
            }
        }
    }
    fn expire(&self) {
        self.sts1.set(self.sts1.get() | t::STS1_TIMEOUT);
        self.expiries.set(self.expiries.get() + 1);
        if self.expiries.get() == 2 {
            self.sts2.set(self.sts2.get() | t::STS2_SECOND_TO | t::STS2_BOOT);
            self.expiries.set(0);
            if self.gcs.get() & t::GCS_NO_REBOOT == 0 {
                self.reset.set(true);
                return;
            }
        }
        self.reload();
    }
    fn status_write(&self, cell: &Cell<u16>, v: u16) {
        cell.set(if self.w1c { cell.get() & !v } else { v });
    }
}

struct Ports<'a>(&'a Machine);
struct Gcs<'a>(&'a Machine);

impl Mmio for Ports<'_> {
    fn load(&self, off: usize, w: Width) -> u64 {
        assert_eq!(w, Width::W16, "TCO register {off:#x} read at {w:?}");
        let m = self.0;
        if m.absent.get() {
            return 0xffff;
        }
        (match off {
            t::TCO1_STS => m.sts1.get(),
            t::TCO2_STS => m.sts2.get(),
            t::TCO1_CNT => m.cnt1.get(),
            t::TMR => m.tmr.get(),
            t::RLD => 0,
            _ => panic!("read of TCO {off:#x}"),
        }) as u64
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        assert_eq!(w, Width::W16, "TCO register {off:#x} written at {w:?}");
        let (m, v) = (self.0, v as u16);
        m.writes.borrow_mut().push((off, v));
        match off {
            t::RLD => {
                m.expiries.set(0);
                if m.counting() {
                    m.reload();
                }
            }
            t::TCO1_STS => m.status_write(&m.sts1, v),
            t::TCO2_STS => m.status_write(&m.sts2, v),
            t::TCO1_CNT => {
                let v = if m.halt_stuck.get() { v & !t::CNT_TMR_HLT | (m.cnt1.get() & t::CNT_TMR_HLT) } else { v };
                m.cnt1.set(v);
                if m.counting() {
                    m.reload();
                }
            }
            t::TMR => {
                if !m.tmr_dead.get() {
                    m.tmr.set(v);
                }
            }
            _ => panic!("write of TCO {off:#x}"),
        }
    }
    fn base(&self) -> usize {
        0
    }
}

impl Mmio for Gcs<'_> {
    fn load(&self, off: usize, w: Width) -> u64 {
        assert_eq!((off, w), (0, Width::W32), "GCS is one dword");
        self.0.gcs.get() as u64
    }
    fn store(&self, off: usize, w: Width, v: u64) {
        assert_eq!((off, w), (0, Width::W32), "GCS is one dword");
        if !self.0.gcs_stuck.get() {
            self.0.gcs.set(v as u32);
        }
    }
    fn base(&self) -> usize {
        0
    }
}

fn attach(m: &Machine) -> Result<bool, t::Refused> {
    t::setup(&Ports(m), &Gcs(m))
}

fn armed(m: &Machine, ms: u32) {
    attach(m).unwrap();
    assert!(t::arm(&Ports(m), t::ticks_for_ms(ms).0));
}

fn both(f: impl Fn(&Machine)) {
    f(&Machine::new(true));
    f(&Machine::new(false));
}

#[test]
fn ticks_are_six_tenths() {
    assert_eq!(t::ticks_for_ms(6000), (10, 6000));
    assert_eq!(t::ticks_for_ms(7000), (12, 7200));
    assert_eq!(t::ticks_for_ms(2400), (4, 2400));
}

#[test]
fn ticks_are_clamped() {
    assert_eq!(t::ticks_for_ms(0), (4, 2400));
    assert_eq!(t::ticks_for_ms(500), (4, 2400));
    assert_eq!(t::ticks_for_ms(u32::MAX), (0x3ff, 0x3ff * 600));
}

#[test]
fn armed_is_never_short() {
    for ms in (2400..613_000).step_by(997) {
        assert!(t::ticks_for_ms(ms).1 >= ms, "{ms}");
    }
}

#[test]
fn acpi_base_needs_io_value() {
    assert_eq!(t::pm_base(0x0601), Some(0x600));
    assert_eq!(t::pm_base(0x06a1), Some(0x680));
    assert_eq!(t::pm_base(0x0600), None);
    assert_eq!(t::pm_base(0x0001), None);
    assert_eq!(t::tco_port(0x600), Some(0x660));
    assert_eq!(t::tco_port(0xffe0), None);
}

#[test]
fn rcba_needs_enable_and_value() {
    assert_eq!(t::gcs_phys(0xfed1_c001), Some(0xfed1_c000 + 0x3410));
    assert_eq!(t::gcs_phys(0xfed1_c000), None);
    assert_eq!(t::gcs_phys(0x0000_0001), None);
}

#[test]
fn setup_leaves_it_stopped() {
    both(|m| {
        m.cnt1.set(0);
        assert_eq!(attach(m), Ok(false));
        assert!(m.cnt1.get() & t::CNT_TMR_HLT != 0);
        m.run_ms(60_000);
        assert!(!m.reset.get());
    });
}

#[test]
fn setup_clears_no_reboot() {
    both(|m| {
        m.gcs.set(t::GCS_NO_REBOOT | 0x1000);
        attach(m).unwrap();
        assert_eq!(m.gcs.get(), 0x1000);
    });
}

#[test]
fn stuck_no_reboot_is_refused() {
    let m = Machine::new(true);
    m.gcs.set(t::GCS_NO_REBOOT);
    m.gcs_stuck.set(true);
    assert_eq!(attach(&m), Err(t::Refused::NoReboot));
    assert!(m.writes.borrow().is_empty(), "the TCO was touched");
}

#[test]
fn absent_bus_is_refused() {
    let m = Machine::new(true);
    m.absent.set(true);
    assert_eq!(attach(&m), Err(t::Refused::Absent));
    assert!(m.writes.borrow().is_empty());
}

#[test]
fn locked_block_is_refused() {
    let m = Machine::new(true);
    m.halt_stuck.set(true);
    assert_eq!(attach(&m), Err(t::Refused::Locked));
}

#[test]
fn setup_reports_and_clears_fired() {
    both(|m| {
        m.sts1.set(t::STS1_TIMEOUT);
        m.sts2.set(t::STS2_SECOND_TO | t::STS2_BOOT);
        assert_eq!(attach(m), Ok(true));
        assert_eq!((m.sts1.get(), m.sts2.get()), (0, 0));
        assert_eq!(attach(m), Ok(false));
    });
}

#[test]
fn first_expiry_is_not_fired() {
    both(|m| {
        m.sts1.set(t::STS1_TIMEOUT);
        assert_eq!(attach(m), Ok(false));
    });
}

#[test]
fn arm_loads_and_starts() {
    both(|m| {
        armed(m, 6000);
        assert_eq!(m.tmr.get() & t::TMR_MASK, 10);
        assert!(m.cnt1.get() & t::CNT_TMR_HLT == 0);
    });
}

#[test]
fn arm_keeps_reserved_bits() {
    let m = Machine::new(true);
    m.tmr.set(0xfc00);
    armed(&m, 6000);
    assert_eq!(m.tmr.get(), 0xfc0a);
}

#[test]
fn dead_count_is_not_armed() {
    let m = Machine::new(true);
    attach(&m).unwrap();
    m.tmr_dead.set(true);
    m.tmr.set(0);
    assert!(!t::arm(&Ports(&m), 10));
}

#[test]
fn nmi_now_is_never_written() {
    let m = Machine::new(true);
    m.cnt1.set(t::CNT_NMI_NOW);
    armed(&m, 6000);
    t::disarm(&Ports(&m));
    for (off, v) in m.writes.borrow().iter() {
        assert!(*off != t::TCO1_CNT || v & t::CNT_NMI_NOW == 0, "{v:#x} written to TCO1_CNT");
    }
}

#[test]
fn kicks_keep_it_alive() {
    both(|m| {
        armed(m, 2400);
        for _ in 0..200 {
            m.run_ms(500);
            t::kick(&Ports(m));
        }
        assert!(!m.reset.get());
    });
}

#[test]
fn stall_resets_at_second_expiry() {
    both(|m| {
        armed(m, 2400);
        m.run_ms(4700);
        assert!(!m.reset.get());
        m.run_ms(200);
        assert!(m.reset.get());
        assert!(m.sts2.get() & t::STS2_SECOND_TO != 0);
    });
}

#[test]
fn first_expiry_only_flags() {
    both(|m| {
        armed(m, 2400);
        m.run_ms(2500);
        assert!(!m.reset.get());
        assert!(m.sts1.get() & t::STS1_TIMEOUT != 0);
    });
}

#[test]
fn kick_restarts_both_stages() {
    both(|m| {
        armed(m, 2400);
        m.run_ms(2500);
        t::kick(&Ports(m));
        m.run_ms(2500);
        assert!(!m.reset.get());
    });
}

#[test]
fn no_reboot_blocks_the_reset() {
    let m = Machine::new(true);
    m.gcs.set(t::GCS_NO_REBOOT);
    m.cnt1.set(t::CNT_TMR_HLT);
    assert!(t::arm(&Ports(&m), 4));
    m.run_ms(20_000);
    assert!(!m.reset.get());
}

#[test]
fn disarm_stops_the_count() {
    both(|m| {
        armed(m, 2400);
        t::disarm(&Ports(m));
        m.run_ms(60_000);
        assert!(!m.reset.get());
    });
}

#[test]
fn rearm_after_disarm_runs() {
    both(|m| {
        armed(m, 2400);
        t::disarm(&Ports(m));
        assert!(t::arm(&Ports(m), 4));
        m.run_ms(5000);
        assert!(m.reset.get());
    });
}
