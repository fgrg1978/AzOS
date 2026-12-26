// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{uart_hw, write_trusted_line, Ordering, BYPASS, HW_INIT_DONE};

/// Whether [`trusted_write`] would write.
pub fn trusted_ready() -> bool {
    HW_INIT_DONE.load(Ordering::Acquire) && !uart_hw::NO_OUTPUT.load(Ordering::Relaxed) && !BYPASS.load(Ordering::Relaxed)
}

/// Put `bytes` on the board's UART and nowhere else: not on the screen mirror, the USB console tap, the kernel log or a
/// registered console. For what only a person at the board may read. One piece on the wire, kernel lines wait behind it.
/// `false`, with nothing written, before the UART is programmed, on a machine with none, or once a halt or panic owns it.
/// Task context only.
pub fn trusted_write(bytes: &[u8]) -> bool {
    if !trusted_ready() {
        return false;
    }
    write_trusted_line(bytes);
    true
}

/// Whether the console's UART, at `console`, leads to another device: the `board` says so (Kconfig `UART_CONSOLE_WIRED`), or it is
/// the one of the `bridge` (0: none).
pub fn trusted_wired(board: bool, console: u64, bridge: u64) -> bool {
    board || (bridge != 0 && console == bridge)
}

/// Why no code can be shown, on a machine without a trusted screen whose UART is no place for one.
pub fn trusted_untold(wired: bool) -> &'static str {
    if wired {
        "there is no trusted screen to show it, and the console's serial line leads to another device"
    } else {
        "there is no trusted screen and no serial line to show it"
    }
}

/// Whether what a person must read goes to this UART. `plane`: the screen shows it. `both`: the build wants it in both places.
/// `contained`: so does a contained machine, whose person may have a serial line and no monitor on its framebuffer.
/// `wired`: the UART leads to another device, which must not read it.
pub fn trusted_wanted(plane: bool, both: bool, contained: bool, wired: bool) -> bool {
    !wired && (!plane || both || contained)
}
