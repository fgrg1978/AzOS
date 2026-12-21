// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 port bytes become console bytes and input events.
//! `console` is the caller's read of `events::console_holds`.

use super::keymap::{route, route_pointer, Keymap, Route, EV_KEY};
use super::mouse;
use super::scancode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Out {
    /// Console byte for the UART RX ring.
    Byte(u8),
    /// Shared event ring `(type, code, value)`. A pointer event, or a key with no byte.
    Event(u16, u16, u32),
    /// Key the console consumed, `(code, value)`. Not the shared ring. The input server's stream gets it.
    Taken(u16, u32),
    /// A task holds the focus. `(type, code, value)` goes only to that holder's stream.
    Withheld(u16, u16, u32),
    /// Secure Attention (`events::attention`). The chord's key is the next [`Out::Event`].
    Attention,
}

#[derive(Clone, Copy, Debug)]
pub struct Stream {
    kbd: scancode::Decoder,
    km: Keymap,
    mouse: mouse::Decoder,
}

impl Stream {
    pub const fn new() -> Self {
        Stream { kbd: scancode::Decoder::new(), km: Keymap::new(), mouse: mouse::Decoder::new() }
    }

    /// Four-byte packets when the mouse has a wheel.
    pub fn set_wheel(&mut self, on: bool) {
        self.mouse.set_wheel(on);
    }

    /// One byte from the keyboard (`aux` false) or the mouse (`aux` true).
    /// `console` is who holds the focus. `out` runs once per result.
    pub fn feed(&mut self, aux: bool, b: u8, console: bool, mut out: impl FnMut(Out)) {
        if aux {
            self.mouse.feed(b, |ty, code, value| match route_pointer(ty, console) {
                Route::Withheld => out(Out::Withheld(ty, code, value)),
                Route::Consumed => {}
                _ => out(Out::Event(ty, code, value)),
            });
            return;
        }
        let Some((code, value)) = self.kbd.feed(b) else { return };
        match route(&mut self.km, EV_KEY, code, value, console) {
            Route::Byte(c) => {
                out(Out::Taken(code, value));
                out(Out::Byte(c));
            }
            Route::Consumed => out(Out::Taken(code, value)),
            Route::Publish => out(Out::Event(EV_KEY, code, value)),
            Route::Withheld => out(Out::Withheld(EV_KEY, code, value)),
            Route::Attention => {
                out(Out::Attention);
                out(Out::Event(EV_KEY, code, value));
            }
        }
    }
}

impl Default for Stream {
    fn default() -> Self { Self::new() }
}
