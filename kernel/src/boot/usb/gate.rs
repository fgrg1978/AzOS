// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one [`Gate`] of the kernel (Kconfig `USB_HID_CONFIRM`): the HID driver's keyboards and the serial console ask the same screen, one at a time.
//! The `usb` task locks it, and takes [`GATE`] after the HID driver's lock. An installer's question (`install_target`) looks whether a device is being asked.

use azos_sync::kmutex::Mutex;
use azos_sync::SpinLock;
use azos_usb::confirm::{Code, Gate, Prompt, RootPort};
use crate::boot::{install_target, seed_hold, trusted_screen};

pub(crate) static GATE: Mutex<Gate> = Mutex::new(Gate::new(azos_limits::USB_HID_CONFIRM));

/// The code that is up.
static ASKED: SpinLock<Option<trusted_screen::Shown>> = SpinLock::new(None);

struct Screen;

impl Prompt for Screen {
    fn challenge(&mut self, at: RootPort, left_ms: u64) -> Option<Code> {
        let mut random = [0u8; 8];
        if !seed_hold::code_bytes(&mut random) {
            return None;
        }
        let code = Code::from_random(u64::from_le_bytes(random));
        self.withdraw();
        let shown = ask(&code, at, left_ms)?;
        *ASKED.lock() = Some(shown);
        Some(code)
    }

    fn locked(&mut self, at: RootPort, left_ms: u64) {
        self.withdraw();
        *ASKED.lock() = say_locked(at, left_ms.div_ceil(1000));
    }

    fn contained(&self) -> bool {
        azos_caps::cap::degraded_active()
    }

    fn on_screen(&self) -> bool {
        trusted_screen::on_screen()
    }

    fn withdraw(&mut self) {
        let shown = ASKED.lock().take();
        if let Some(shown) = shown {
            trusted_screen::clear(shown);
        }
    }
}

/// Whether a code could be drawn and shown now.
pub(super) fn can_ask() -> bool {
    (azos_crypto::rng::seeded() || seed_hold::held()) && trusted_screen::works()
}

fn say_locked(at: RootPort, left_s: u64) -> Option<trusted_screen::Shown> {
    let heading = install_target::Text::<40>::of(format_args!("{at} is locked for {left_s} s:"));
    let line = install_target::Text::<224>::of(format_args!(
        "\n[TRUSTED] {at} is locked for {left_s} s: too many wrong codes. Another port works now. On this one, plug the device in again after that.\n",
    ));
    trusted_screen::show(
        &[heading.bytes(), b"too many wrong codes.", b"Another port works now. On this one,", b"plug the device in again after that."],
        line.bytes(),
    )
}

fn ask(code: &Code, at: RootPort, left_ms: u64) -> Option<trusted_screen::Shown> {
    let left_s = left_ms.div_ceil(1000);
    let last = install_target::Text::<40>::of(format_args!("Within {left_s} s. Not yours? Unplug it."));
    let heading = install_target::Text::<40>::of(format_args!("New input device on {at}."));
    let line = install_target::Text::<224>::of(format_args!(
        "\n[TRUSTED] A new input device was plugged in on {at}. Type {} on it within {left_s} s, then Enter, or on an accepted keyboard with Ctrl and Alt held. Not yours? Unplug it.\n",
        core::str::from_utf8(code.ascii()).unwrap_or("?"),
    ));
    trusted_screen::show(
        &[
            heading.bytes(),
            b"Type this code on it, then Enter, or",
            b"on your keyboard with Ctrl+Alt held:",
            &trusted_screen::spaced(code.ascii()),
            last.bytes(),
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
    let before = (g.refused, g.let_in);
    for (digit, on_purpose) in azos_drv_input::vouch::KEYS.take() {
        g.heard(digit, on_purpose);
    }
    g.tend(now_ms, &mut Screen);
    azos_drv_input::vouch::KEYS.watch(g.asking());
    let (rests, refused, let_in) = (g.at_rest(), g.refused != before.0, g.let_in != before.1);
    drop(g);
    if let_in {
        crate::kprintln!("[USB] an input device was let in (decision record usb-authorize)");
    }
    if refused {
        let why = trusted_screen::why_not().unwrap_or("it was not typed or cannot be shown");
        azos_records::kwarn!("[USB] an input device was not let in, for want of a code: {} (decision record usb-authorize)", why);
    }
    rests
}
