// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use std::sync::atomic::{AtomicBool, Ordering};

mod uart_hw {
    pub(super) static NO_OUTPUT: super::AtomicBool = super::AtomicBool::new(true);
}

static HW_INIT_DONE: AtomicBool = AtomicBool::new(true);
static BYPASS: AtomicBool = AtomicBool::new(false);
static WROTE: AtomicBool = AtomicBool::new(false);

fn write_trusted_line(_: &[u8]) {
    WROTE.store(true, Ordering::Relaxed);
}

#[path = "../../../../crates/drivers/console/src/uart_trusted.rs"]
mod trusted;

#[test]
fn sink_cannot_show_code() {
    assert!(!trusted::trusted_write(b"prompt"));
    assert!(!WROTE.load(Ordering::Relaxed));
    uart_hw::NO_OUTPUT.store(false, Ordering::Relaxed);
    assert!(trusted::trusted_write(b"prompt"));
    assert!(WROTE.load(Ordering::Relaxed));
}

/// Mutants `trusted-contained-plane-alone`, `trusted-wired-uart-told`, `trusted-containment-unread`, `trusted-wired-uart-works`.
// covers: CONFIG_HMI_TRUSTED_SERIAL test
#[test]
fn contained_code_reaches_both_places() {
    let wanted = trusted::trusted_wanted;
    assert!(!wanted(true, false, false, false));
    assert!(wanted(true, false, true, false) && wanted(true, true, false, false) && wanted(false, false, false, false));
    for n in 0..8 {
        assert!(!wanted(n & 1 != 0, n & 2 != 0, n & 4 != 0, true), "the UART leads to another device");
    }
    let screen = include_str!("../../../../kernel/src/boot/trusted_screen.rs");
    assert!(screen.contains("trusted_wanted(shown.is_some(), azos_limits::HMI_TRUSTED_SERIAL, azos_caps::cap::degraded_active(), wired());"));
    assert!(screen.contains("    on_screen() || serial_line()\n") && screen.contains("    !wired() && azos_console::uart::trusted_ready()\n"));
}

/// A console the board wires to a companion gets no code, contained or not, and the person is told why none is shown.
///
/// Mutants `trusted-wired-board-unheard`, `trusted-wired-bridge-unheard`, `trusted-wired-reason-untold`, `trusted-wired-option-unread`,
/// `usb-refused-reason-untold`, `usb-waiting-reason-untold`.
// covers: CONFIG_UART_CONSOLE_WIRED test
#[test]
fn wired_console_shows_no_code() {
    const UART: u64 = 0x1001_0000;
    let wired = trusted::trusted_wired;
    for (board, bridge, leads_away) in [(false, 0, false), (false, UART + 0x1000, false), (false, UART, true), (true, 0, true)] {
        assert_eq!(wired(board, UART, bridge), leads_away, "{board} {bridge:#x}");
        assert_eq!(trusted::trusted_wanted(false, false, true, wired(board, UART, bridge)), !leads_away, "{board} {bridge:#x}");
    }
    assert!(!wired(false, 0, 0), "a machine with no UART");
    assert!(trusted::trusted_untold(true).contains("leads to another device") && !trusted::trusted_untold(false).contains("another"));
    for (source, line) in [
        (include_str!("../../../../kernel/src/boot/trusted_screen.rs"), "trusted_wired(azos_limits::UART_CONSOLE_WIRED, azos_console::uart::mmio_base() as u64, BRIDGE)"),
        (include_str!("../../../../kernel/src/boot/trusted_screen.rs"), "(!works()).then(|| azos_console::uart::trusted_untold(wired()))"),
        (include_str!("../../../../kernel/src/boot/usb/gate.rs"), "let why = trusted_screen::why_not().unwrap_or("),
        (include_str!("../../../../kernel/src/boot/usb.rs"), "match (azos_caps::cap::degraded_active(), code_unshown()) {"),
    ] {
        assert!(source.contains(line), "{line}");
    }
}
