// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Offsets the controller reports stay inside the BAR it sits behind.

use azos_usb::xhci::regs::{self, Caps};
use azos_usb::xhci::{Error, Xhci};

use crate::mock::{Config, Hw, WINDOW};

/// 32 slots, 1 interrupter, 4 ports; extended capabilities at 0x1c00, runtime at 0x1800, doorbells at 0x2000.
fn caps(caplength: u32, ports: u32, xecp: u32, dboff: u32, rtsoff: u32) -> Caps {
    Caps::decode(caplength | 0x0120 << 16, 32 | 1 << 8 | ports << 24, 0, (xecp / 4) << 16, dboff, rtsoff)
}

fn good() -> Caps {
    caps(0x20, 4, 0x1c00, 0x2000, 0x1800)
}

fn start(cfg: Config) -> (std::rc::Rc<Hw>, Result<Xhci<crate::mock::MockRegs, crate::mock::MockMem, crate::mock::MockClock>, Error>) {
    let hw = Hw::new(cfg);
    let r = Xhci::new(hw.regs(), hw.window(), hw.mem(), hw.clock(), u64::MAX, false);
    (hw, r)
}

/// The layout ends exactly at `end`: it fits there and not a byte short.
fn ends_at(c: Caps, end: usize) {
    assert!(c.fits(end), "{c:?} does not fit {end:#x}");
    assert!(!c.fits(end - 1), "{c:?} fits {:#x}", end - 1);
}

#[test]
fn layout_ends_inside_window() {
    ends_at(good(), 0x2084);
    ends_at(caps(0x20, 4, 0x1c00, 0x2000, 0x2fe0), 0x3020);
    ends_at(caps(0x20, 4, 0x1c00, 0x3000, 0x1800), 0x3084);
    ends_at(caps(0x20, 4, 0x4000, 0x2000, 0x1800), 0x4004);
    ends_at(caps(0xff, 4, 0, 0x100, 0x100), 0x53f);
    ends_at(caps(0x20, 255, 0, 0x100, 0x100), 0x1410);
}

#[test]
fn no_room_means_no_start() {
    for window in [0, 0x1c, 0x2000, 0x2083] {
        let (hw, r) = start(Config { window, ..Config::default() });
        assert!(matches!(r, Err(Error::RegistersOutsideWindow)), "window {window:#x}");
        assert_eq!(hw.fault(), None, "window {window:#x}: a register past the window was touched");
        assert!(!hw.running());
        assert_eq!(hw.live_regions(), 0, "window {window:#x}: memory taken for a refused controller");
    }
    let (hw, r) = start(Config::default());
    assert!(r.is_ok());
    assert_eq!(hw.fault(), None);
}

#[test]
fn xecp_past_window_refused() {
    // Legacy Support is the last dword of the window: its control register is out.
    let (hw, r) = start(Config { xecp: WINDOW - 4, ..Config::default() });
    assert!(matches!(r, Err(Error::RegistersOutsideWindow)));
    assert_eq!(hw.fault(), None);
    assert!(!hw.running());
    // A hop that leaves the window.
    let (hw, r) = start(Config { xecp: WINDOW - 0x100, legacy_next: 0x40, ..Config::default() });
    assert!(matches!(r, Err(Error::RegistersOutsideWindow)));
    assert_eq!(hw.fault(), None);
    // A hop that stays inside is walked.
    let (hw, r) = start(Config { xecp: WINDOW - 0x100, legacy_next: 0x3f, ..Config::default() });
    assert!(r.is_ok());
    assert_eq!(hw.fault(), None);
}

/// Each lie is refused with the firmware still the owner: not one register was written.
#[test]
fn lying_offset_writes_nothing() {
    let lies = [
        (regs::DBOFF, 0xffff_fffc, Error::RegistersOutsideWindow),
        (regs::RTSOFF, 0xffff_ffe0, Error::RegistersOutsideWindow),
        // 2047 interrupters.
        (regs::HCSPARAMS1, 32 | 0x7ff << 8 | 4 << 24, Error::RegistersOutsideWindow),
        (regs::HCCPARAMS1, 1 | 0xffff << 16, Error::RegistersOutsideWindow),
        // Operational registers at an odd address.
        (regs::CAPLENGTH, 0x21 | 0x0120 << 16, Error::BadCaps),
    ];
    for (at, value, want) in lies {
        let (hw, r) = start(Config { bios_owned: true, lie: Some((at, value)), ..Config::default() });
        assert_eq!(r.err(), Some(want), "register {at:#x}");
        assert_eq!(hw.fault(), None, "register {at:#x}");
        assert_eq!((hw.register_writes(), hw.live_regions()), (0, 0), "register {at:#x}");
    }
}

/// Legacy Support is good and the capability after it is not: the hand-over is not started.
#[test]
fn bad_list_stops_handover() {
    let (hw, r) = start(Config { bios_owned: true, xecp: WINDOW - 0x100, legacy_next: 0x40, ..Config::default() });
    assert_eq!(r.err(), Some(Error::RegistersOutsideWindow));
    assert_eq!(hw.register_writes(), 0);
    assert_eq!(hw.fault(), None);
}
