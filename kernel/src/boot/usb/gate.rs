// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one [`Gate`] of the kernel (Kconfig `USB_HID_CONFIRM`): the HID driver's keyboards and the serial console ask the same screen, one at a time.
//! The `usb` task locks it, and takes [`GATE`] after the HID driver's lock. An installer's question (`install_target`) looks whether a device is being asked.

use azos_sync::kmutex::Mutex;
use azos_usb::confirm::{Code, Gate, Prompt, RootPort};
use crate::boot::{install_target, trusted_screen};

pub(crate) static GATE: Mutex<Gate> = Mutex::new(Gate::new(azos_limits::USB_HID_CONFIRM));

struct Screen;

impl Prompt for Screen {
    fn challenge(&mut self, at: RootPort) -> Option<Code> {
        let mut random = [0u8; 8];
        // A code from an unseeded pool could be guessed.
        if !azos_crypto::rng::fill(&mut random) {
            return None;
        }
        let code = Code::from_random(u64::from_le_bytes(random));
        ask(&code, at).then_some(code)
    }

    fn on_screen(&self) -> bool {
        trusted_screen::on_screen()
    }

    fn withdraw(&mut self) {
        trusted_screen::clear();
    }
}

/// Whether a code could be drawn and shown now.
pub(super) fn can_ask() -> bool {
    azos_crypto::rng::seeded() && trusted_screen::works()
}

fn ask(code: &Code, at: RootPort) -> bool {
    let heading = install_target::Text::<40>::of(format_args!("New input device on {at}."));
    let line = install_target::Text::<224>::of(format_args!(
        "\n[TRUSTED] A new input device was plugged in on {at}. Type {} on it, then Enter, or on an accepted keyboard with Ctrl and Alt held. Not yours? Unplug it.\n",
        core::str::from_utf8(code.ascii()).unwrap_or("?"),
    ));
    trusted_screen::show(
        &[
            heading.bytes(),
            b"Type this code on it, then Enter, or",
            b"on your keyboard with Ctrl+Alt held:",
            &trusted_screen::spaced(code.ascii()),
            b"Not yours? Unplug it.",
        ],
        line.bytes(),
    )
}

/// Once a turn of the `usb` task, after the drivers. `true`: nobody is being asked.
pub(super) fn turn(now_ms: u64) -> bool {
    let mut g = GATE.lock();
    // One question at a time: the devices wait, and their keys go nowhere.
    if install_target::turn() {
        return false;
    }
    let before = g.refused;
    for (digit, on_purpose) in azos_drv_input::vouch::KEYS.take() {
        g.heard(digit, on_purpose);
    }
    g.tend(now_ms, &mut Screen);
    azos_drv_input::vouch::KEYS.watch(g.asking());
    let (rests, refused) = (g.at_rest(), g.refused != before);
    drop(g);
    if refused {
        azos_records::kwarn!("[USB] an input device was not let in: it needs a code that was not typed or cannot be shown (decision record usb-authorize)");
    }
    rests
}
