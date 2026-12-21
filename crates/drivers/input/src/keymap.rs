// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! US keymap, and where each evdev event goes. A serial line is not routed here.
//! While a task holds the focus, events are [`Route::Withheld`], except modifiers
//! (they carry no text) and the Secure Attention chord.

pub use azos_input_wire::event::*;

/// Enter. The UART delivers `\r`.
pub const BYTE_ENTER: u8 = b'\r';
/// Backspace. The shell editor accepts `0x08` and `0x7f`; this is `0x7f`.
pub const BYTE_BACKSPACE: u8 = 0x7f;

/// Unshifted byte for key codes 0..=57. Zero means no byte.
const BASE: [u8; 58] = [
    0, 0x1b, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', BYTE_BACKSPACE, b'\t',
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', BYTE_ENTER, 0,
    b'a', b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\',
    b'z', b'x', b'c', b'v', b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];

/// Shifted byte for key codes 0..=57. Zero means no byte.
const SHIFTED: [u8; 58] = [
    0, 0x1b, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', BYTE_BACKSPACE, b'\t',
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', BYTE_ENTER, 0,
    b'A', b'S', b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|',
    b'Z', b'X', b'C', b'V', b'B', b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];

/// Never a byte. Shift, Ctrl, Alt, and Caps Lock are tracked here. Meta is left to the consumers.
pub const fn is_modifier(code: u16) -> bool {
    matches!(
        code,
        KEY_LEFTSHIFT
            | KEY_RIGHTSHIFT
            | KEY_LEFTCTRL
            | KEY_RIGHTCTRL
            | KEY_LEFTALT
            | KEY_RIGHTALT
            | KEY_LEFTMETA
            | KEY_RIGHTMETA
            | KEY_CAPSLOCK
    )
}

const fn table(code: u16, shift: bool) -> u8 {
    if code == KEY_KPENTER {
        return BYTE_ENTER;
    }
    if (code as usize) >= BASE.len() {
        return 0;
    }
    if shift { SHIFTED[code as usize] } else { BASE[code as usize] }
}

pub const fn has_byte(code: u16) -> bool {
    table(code, false) != 0
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keymap {
    lshift: bool,
    rshift: bool,
    lctrl: bool,
    rctrl: bool,
    lalt: bool,
    ralt: bool,
    caps: bool,
}

impl Keymap {
    pub const fn new() -> Self {
        Keymap { lshift: false, rshift: false, lctrl: false, rctrl: false, lalt: false, ralt: false, caps: false }
    }

    pub const fn shift(&self) -> bool { self.lshift || self.rshift }
    pub const fn ctrl(&self) -> bool { self.lctrl || self.rctrl }
    pub const fn alt(&self) -> bool { self.lalt || self.ralt }

    /// `value` is 0 release, 1 press, 2 repeat. Modifiers and releases yield nothing.
    /// Ctrl plus a letter is the control byte (`^C` is 0x03). Caps Lock flips letters only.
    pub fn key(&mut self, code: u16, value: u32) -> Option<u8> {
        let down = value != 0;
        match code {
            KEY_LEFTSHIFT => { self.lshift = down; return None; }
            KEY_RIGHTSHIFT => { self.rshift = down; return None; }
            KEY_LEFTCTRL => { self.lctrl = down; return None; }
            KEY_RIGHTCTRL => { self.rctrl = down; return None; }
            KEY_LEFTALT => { self.lalt = down; return None; }
            KEY_RIGHTALT => { self.ralt = down; return None; }
            // Toggle on the press alone. A repeat must not flip it again.
            KEY_CAPSLOCK => { if value == 1 { self.caps = !self.caps; } return None; }
            _ => {}
        }
        if !down {
            return None;
        }
        let lower = table(code, false);
        let letter = lower.is_ascii_lowercase();
        let shifted = self.shift() ^ (self.caps && letter);
        let b = table(code, shifted);
        if b == 0 {
            return None;
        }
        if self.ctrl() && letter {
            return Some(lower & 0x1f);
        }
        Some(b)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// A console byte. With `INPUTD` the key also goes to the stream, tagged as the console's.
    Byte(u8),
    /// Eaten here: a sync marker, or the release of a key that produced a byte.
    /// With `INPUTD` the stream still gets it, tagged as the console's.
    Consumed,
    /// Terminal ring: a pointer event, a modifier, or a key with no byte.
    /// With `INPUTD` the stream gets a copy. Tagged as the console's while the
    /// console holds the focus. A modifier while a task holds it is the holder's as well.
    Publish,
    /// A task holds the focus. No byte, and not the terminal ring. The stream alone, for the holder.
    Withheld,
    /// Secure Attention press. The producer clears the focus (`events::attention`) and still publishes the event, so the terminal server sees the chord whoever held it.
    Attention,
}

/// Route one keyboard event. `console` is `events::console_holds` (always true without `INPUTD`).
pub fn route(km: &mut Keymap, ty: u16, code: u16, value: u32, console: bool) -> Route {
    match ty {
        EV_SYN => Route::Consumed,
        EV_KEY if code < BTN_MOUSE => {
            if is_modifier(code) {
                // Published whoever holds the focus. The terminal server tracks
                // modifiers itself (a key byte carries none) and needs Ctrl and Alt
                // to see the chord.
                km.key(code, value);
                return Route::Publish;
            }
            if value == 1 && attention(code, km.ctrl(), km.alt()) {
                return Route::Attention;
            }
            if !console {
                return Route::Withheld;
            }
            if has_byte(code) {
                match km.key(code, value) {
                    Some(b) => Route::Byte(b),
                    None => Route::Consumed,
                }
            } else {
                Route::Publish
            }
        }
        _ => route_pointer(ty, console),
    }
}

/// Pointer event (mouse, tablet, or a mouse button on a keyboard). Never a byte.
pub const fn route_pointer(ty: u16, console: bool) -> Route {
    if ty == EV_SYN {
        Route::Consumed
    } else if console {
        Route::Publish
    } else {
        Route::Withheld
    }
}
