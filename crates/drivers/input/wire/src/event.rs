// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Packed evdev events. Modifier keys are their own events, so another key's word carries no modifier bits. Those modifiers and the Secure Attention chord always reach the console. With `INPUTD`, everything else reaches it only while it holds the focus.

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

pub const KEY_ESC: u16 = 1;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F10: u16 = 68;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;

/// First mouse button (`BTN_MOUSE`). Key codes stay below it.
pub const BTN_MOUSE: u16 = 0x110;
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
/// Full scale of an absolute axis (the virtio tablet's range is `0..=0x7FFF`).
pub const ABS_MAX: u32 = 0x7FFF;

pub const RING_CAP: u32 = 256;

/// Offset of the dropped-event count after the ring, 64-byte aligned. The producer adds under its lock. The consumer only reads. A move means a held modifier or button may have missed a release.
pub const DROPS_OFFSET: usize = 256 + RING_CAP as usize * 8;

pub const REGION_BYTES: usize = DROPS_OFFSET + 64;

/// Stream-ring slots, a power of two. Every event, console-byte keys included, for the input server. Written only with `INPUTD`. The ring lives on the focus page, which only the drivers and the input server map. The terminal server drains only the first ring, which the focus word gates along with the console.
pub const STREAM_CAP: u32 = 128;

/// Focus word on the first line of its own page: 0 is the console, also before the input server runs and after it exits, otherwise the holder's generation. Only the input server can write it, because the terminal server maps only the event region. A Secure Attention chord sets it back to 0.
pub const FOCUS_OFFSET: usize = 0;

pub const STREAM_OFFSET: usize = FOCUS_OFFSET + 64;

/// Offset of the stream's drop count after the stream ring. The input server resynchronizes the key and button state it holds when this moves.
pub const STREAM_DROPS_OFFSET: usize = STREAM_OFFSET + 256 + STREAM_CAP as usize * 8;

/// Used bytes of the focus page: the focus word, the stream ring and its counter line.
pub const FOCUS_BYTES: usize = STREAM_DROPS_OFFSET + 64;

/// Bit 15 of a stream word's type (evdev types stop at 0x1f): the console was given the event, so the input server tracks it and delivers it to no holder. The first ring never carries the bit.
pub const STREAM_CONSOLE: u64 = 1 << 15;

/// Secure Attention Key: Delete with either Ctrl and either Alt. The press takes the focus.
pub const fn attention(code: u16, ctrl: bool, alt: bool) -> bool {
    code == KEY_DELETE && ctrl && alt
}

/// One event: `type | code << 16 | value << 32`. `value` is 0 release, 1 press, 2 repeat, a signed relative move, or an absolute position.
pub const fn pack(ty: u16, code: u16, value: u32) -> u64 {
    (ty as u64) | ((code as u64) << 16) | ((value as u64) << 32)
}

pub const fn unpack(w: u64) -> (u16, u16, u32) {
    (w as u16, (w >> 16) as u16, (w >> 32) as u32)
}

/// Word 1 of a 16-byte event (`Documentation/hmi.md`): the lowest bit of the slot of the person who acted. Reserved, 0.
pub const PERSON_SHIFT: u32 = 20;
pub const PERSON_BITS: u32 = 4;

/// Whether a reader takes this word 1: not when it names a person, which none knows.
pub const fn person_untold(word1: u64) -> bool {
    word1 >> PERSON_SHIFT & ((1 << PERSON_BITS) - 1) == 0
}

/// The digit of a key, `b'0'` to `b'9'`, on the digit row or the keypad. By key, not by character: the digit row is the
/// same key on every layout.
pub const fn key_digit(code: u16) -> Option<u8> {
    match code {
        2..=10 => Some(b'1' + (code - 2) as u8),
        11 | 82 => Some(b'0'),
        71..=73 => Some(b'7' + (code - 71) as u8),
        75..=77 => Some(b'4' + (code - 75) as u8),
        79..=81 => Some(b'1' + (code - 79) as u8),
        _ => None,
    }
}
