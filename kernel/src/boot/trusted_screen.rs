// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where only the person at the machine reads: the trusted plane of the screen, and the board's UART when no plane can show it, `HMI_TRUSTED_SERIAL` asks for both or the machine is contained. Never a UART wired to another device.
//! The console is not such a place: its text reaches the screen region, the kernel log and the USB console.
//! One question is up at a time: a new input device's (`super::usb::gate`), an installer's, an update's without its floor, or the one that opens safe mode (all three `super::install_target`).

/// What [`show`] put before the person: its number on the plane, `None` when it went to the UART alone.
#[derive(Clone, Copy)]
pub(super) struct Shown(Option<u32>);

/// Show `lines` on the plane, or `serial` on the UART. `None`: this machine has neither.
pub(super) fn show(lines: &[&[u8]], serial: &[u8]) -> Option<Shown> {
    let shown = on_plane(lines);
    let serially = azos_console::uart::trusted_wanted(shown.is_some(), azos_limits::HMI_TRUSTED_SERIAL, azos_caps::cap::degraded_active(), wired());
    ((serially && azos_console::uart::trusted_write(serial)) || shown.is_some()).then_some(Shown(shown))
}

#[cfg(feature = "starfive")]
const BRIDGE: u64 = azos_limits::UART_BRIDGE_BASE as u64;
#[cfg(not(feature = "starfive"))]
const BRIDGE: u64 = 0;

/// Whether the board wires the console's UART to another device.
fn wired() -> bool {
    azos_console::uart::trusted_wired(azos_limits::UART_CONSOLE_WIRED, azos_console::uart::mmio_base() as u64, BRIDGE)
}

/// Show `lines`, which hold no secret, on the screen alone. A question takes their place, and [`clear`] brings back those that still hold. `ended`: nothing else will use the screen, so with neither a plane nor
/// a text console they take all of it.
pub(super) fn notice(lines: &[&[u8]], ended: bool) -> bool {
    if on_plane(lines).is_some() {
        return true;
    }
    #[cfg(all(feature = "fb-panic-screen", not(feature = "fb-console")))]
    if ended && azos_fb::info().is_some() {
        for line in lines {
            azos_fb::panic::puts(core::str::from_utf8(line).unwrap_or(""));
            azos_fb::panic::puts("\n");
        }
        return true;
    }
    let _ = ended;
    false
}

/// No line is cut on the plane.
pub(super) const fn fit(lines: &[&str]) -> bool {
    let mut i = 0;
    while i < lines.len() {
        if lines[i].len() > 40 {
            return false;
        }
        i += 1;
    }
    true
}

/// Nothing is on the plane. The first user's code and a stopped machine's notice stay there.
pub(super) fn vacant() -> bool {
    #[cfg(feature = "trusted-plane")]
    return azos_fb::trusted::cut().hole.is_none();
    #[cfg(not(feature = "trusted-plane"))]
    true
}

/// Whether the board's UART leads to a person.
pub(super) fn serial_line() -> bool {
    !wired() && azos_console::uart::trusted_ready()
}

/// Whether the console of a held start has its text on a screen.
pub(super) fn text_console() -> bool {
    #[cfg(any(feature = "fb-console", feature = "fb-console-held"))]
    return azos_fb::info().is_some();
    #[cfg(not(any(feature = "fb-console", feature = "fb-console-held")))]
    false
}

/// No display server covers that console. Before any program runs.
pub(super) fn keep_for_console() {
    #[cfg(any(feature = "fb-console", feature = "fb-console-held"))]
    azos_fb::console::keep_screen();
}

/// What the console is given is on the screen from here on, and nothing it was given before.
pub(super) fn start_text_console() {
    #[cfg(all(feature = "fb-console-held", not(feature = "fb-console")))]
    if text_console() && azos_fb::console::init().is_none() {
        azos_records::kerr!("[FB] the console does not fit the screen: it is on the serial line alone");
    }
}

/// Whether [`show`] has a place to show anything.
#[cfg(any(feature = "usb-hid", feature = "usb-cdc-console", feature = "blk-repair-target"))]
pub(super) fn works() -> bool {
    on_screen() || serial_line()
}

/// Why not, where [`works`] says no.
#[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
pub(super) fn why_not() -> Option<&'static str> {
    (!works()).then(|| azos_console::uart::trusted_untold(wired()))
}

/// Whether the plane would show it, and not the UART alone.
#[cfg(all(feature = "trusted-plane", any(feature = "usb-hid", feature = "usb-cdc-console", feature = "blk-repair-target")))]
pub(super) fn on_screen() -> bool {
    azos_fb::trusted::fits()
}

#[cfg(all(not(feature = "trusted-plane"), any(feature = "usb-hid", feature = "usb-cdc-console", feature = "blk-repair-target")))]
pub(super) fn on_screen() -> bool {
    false
}

#[cfg(feature = "trusted-plane")]
fn on_plane(lines: &[&[u8]]) -> Option<u32> {
    azos_fb::trusted::show(lines)
}

#[cfg(not(feature = "trusted-plane"))]
fn on_plane(_lines: &[&[u8]]) -> Option<u32> {
    None
}

/// The question that [`show`] answered `shown` for is over: the plane goes, or shows again why the machine is stopped. Another's question on it stays.
pub(super) fn clear(shown: Shown) {
    let Some(number) = shown.0 else { return };
    #[cfg(feature = "trusted-plane")]
    {
        let notice = super::board::standing_notice().map(|lines| lines.map(str::as_bytes));
        azos_fb::trusted::clear(number, notice.as_ref().map(|lines| lines.as_slice()), |r| {
            // Each side fits 16 bits: the plane packs them so.
            azos_syscall::display::repaint(azos_devif::display::Rect::new(r.x as u16, r.y as u16, r.w as u16, r.h as u16))
        });
    }
    #[cfg(not(feature = "trusted-plane"))]
    let _ = number;
}

/// `code` with a space between its digits.
pub(super) fn spaced(code: &[u8; 6]) -> [u8; 11] {
    core::array::from_fn(|i| if i % 2 == 0 { code[i / 2] } else { b' ' })
}
