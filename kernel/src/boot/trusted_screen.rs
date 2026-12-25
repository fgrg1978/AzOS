// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where only the person at the machine reads: the trusted plane of the screen, and the board's UART when no plane can show it or `HMI_TRUSTED_SERIAL` asks for both.
//! The console is not such a place: its text reaches the screen region, the kernel log and the USB console.
//! One question is up at a time: a new input device's (`super::usb::gate`) or an installer's (`super::install_target`).

/// Show `lines` on the plane, or `serial` on the UART. `false`: this machine has neither.
pub(super) fn show(lines: &[&[u8]], serial: &[u8]) -> bool {
    let shown = on_plane(lines);
    if shown && !azos_limits::HMI_TRUSTED_SERIAL {
        return true;
    }
    azos_console::uart::trusted_write(serial) || shown
}

/// Whether [`show`] has a place to show anything.
#[cfg(any(feature = "usb-hid", feature = "usb-cdc-console"))]
pub(super) fn works() -> bool {
    on_screen() || azos_console::uart::trusted_ready()
}

/// Whether the plane would show it, and not the UART alone.
#[cfg(all(feature = "trusted-plane", any(feature = "usb-hid", feature = "usb-cdc-console")))]
pub(super) fn on_screen() -> bool {
    azos_fb::trusted::fits()
}

#[cfg(all(not(feature = "trusted-plane"), any(feature = "usb-hid", feature = "usb-cdc-console")))]
pub(super) fn on_screen() -> bool {
    false
}

#[cfg(feature = "trusted-plane")]
fn on_plane(lines: &[&[u8]]) -> bool {
    azos_fb::trusted::show(lines)
}

#[cfg(not(feature = "trusted-plane"))]
fn on_plane(_lines: &[&[u8]]) -> bool {
    false
}

pub(super) fn clear() {
    #[cfg(feature = "trusted-plane")]
    azos_fb::trusted::clear(|r| {
        // Each side fits 16 bits: the plane packs them so.
        azos_syscall::display::repaint(azos_devif::display::Rect::new(r.x as u16, r.y as u16, r.w as u16, r.h as u16))
    });
}

/// `code` with a space between its digits.
pub(super) fn spaced(code: &[u8; 6]) -> [u8; 11] {
    core::array::from_fn(|i| if i % 2 == 0 { code[i / 2] } else { b' ' })
}
