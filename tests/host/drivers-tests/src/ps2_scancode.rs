// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 set-1 scancode decoding.

use super::keymap::{Keymap, Route, route, EV_KEY};
use super::scancode::{Decoder, KEY_PRINT};

/// Feed `bytes`, collecting the key events.
fn run(d: &mut Decoder, bytes: &[u8]) -> Vec<(u16, u32)> {
    bytes.iter().filter_map(|&b| d.feed(b)).collect()
}

#[test]
fn a_make_is_a_press_and_f0_then_the_code_is_the_release() {
    let mut d = Decoder::new();
    assert_eq!(run(&mut d, &[0x1C, 0xF0, 0x1C]), [(30, 1), (30, 0)], "A");
    // The prefix is consumed by the one code that follows it.
    assert_eq!(run(&mut d, &[0x1C]), [(30, 1)]);
}

#[test]
fn extended_keys_use_e0_and_do_not_alias_the_plain_ones() {
    let mut d = Decoder::new();
    // Right Ctrl (E0 14) is 97; the left one (14) is 29.
    assert_eq!(run(&mut d, &[0xE0, 0x14, 0xE0, 0xF0, 0x14]), [(97, 1), (97, 0)]);
    assert_eq!(run(&mut d, &[0x14, 0xF0, 0x14]), [(29, 1), (29, 0)]);
    // Keypad Enter (E0 5A) is 96, Enter (5A) is 28.
    assert_eq!(run(&mut d, &[0xE0, 0x5A, 0x5A]), [(96, 1), (28, 1)]);
    // The four arrows.
    assert_eq!(run(&mut d, &[0xE0, 0x75, 0xE0, 0x72, 0xE0, 0x6B, 0xE0, 0x74]),
               [(103, 1), (108, 1), (105, 1), (106, 1)]);
}

#[test]
fn a_held_key_repeats_as_value_2_until_released() {
    let mut d = Decoder::new();
    assert_eq!(run(&mut d, &[0x1C, 0x1C, 0x1C]), [(30, 1), (30, 2), (30, 2)]);
    assert_eq!(run(&mut d, &[0xF0, 0x1C, 0x1C]), [(30, 0), (30, 1)], "released, then a new press");
    // The extended and plain tables keep separate state.
    assert_eq!(run(&mut d, &[0xE0, 0x75, 0x75, 0xE0, 0x75]), [(103, 1), (72, 1), (103, 2)]);
}

#[test]
fn f7_has_the_only_make_code_above_7f_and_does_not_alias_f5() {
    let mut d = Decoder::new();
    assert_eq!(run(&mut d, &[0x83, 0x03]), [(65, 1), (63, 1)], "F7 then F5");
    assert_eq!(run(&mut d, &[0x83]), [(65, 2)], "F7 held");
    assert_eq!(run(&mut d, &[0xF0, 0x83, 0x03]), [(65, 0), (63, 2)], "F5 is still down");
}

#[test]
fn print_screen_drops_its_fake_shifts() {
    let mut d = Decoder::new();
    let make = [0xE0, 0x12, 0xE0, 0x7C];
    let brk = [0xE0, 0xF0, 0x7C, 0xE0, 0xF0, 0x12];
    assert_eq!(run(&mut d, &make), [(KEY_PRINT, 1)]);
    assert_eq!(run(&mut d, &brk), [(KEY_PRINT, 0)]);
    // A real left shift is untouched.
    assert_eq!(run(&mut d, &[0x12]), [(42, 1)]);
}

#[test]
fn pause_is_swallowed_whole_and_the_next_key_is_clean() {
    let mut d = Decoder::new();
    let pause = [0xE1, 0x14, 0x77, 0xE1, 0xF0, 0x14, 0xF0, 0x77];
    assert_eq!(run(&mut d, &pause), []);
    assert_eq!(run(&mut d, &[0x1C]), [(30, 1)]);
}

#[test]
fn keyboard_replies_and_noise_are_no_key_and_clear_a_prefix() {
    let mut d = Decoder::new();
    for b in [0xFA, 0xFE, 0xAA, 0x00, 0xFF, 0x7F, 0x80] {
        assert_eq!(d.feed(b), None, "{b:#x}");
    }
    // A prefix followed by garbage does not leak into the next key.
    assert_eq!(run(&mut d, &[0xF0, 0xFA, 0x1C]), [(30, 1)]);
    assert_eq!(run(&mut d, &[0xE0, 0xFA, 0x32]), [(48, 1)], "B, not an extended key");
}

#[test]
fn the_whole_us_main_block_reaches_the_keymap_with_the_right_byte() {
    // (set-2 make, expected unshifted byte, expected shifted byte).
    let rows: &[(u8, u8, u8)] = &[
        (0x0E, b'`', b'~'), (0x16, b'1', b'!'), (0x1E, b'2', b'@'), (0x26, b'3', b'#'),
        (0x25, b'4', b'$'), (0x2E, b'5', b'%'), (0x36, b'6', b'^'), (0x3D, b'7', b'&'),
        (0x3E, b'8', b'*'), (0x46, b'9', b'('), (0x45, b'0', b')'), (0x4E, b'-', b'_'),
        (0x55, b'=', b'+'), (0x15, b'q', b'Q'), (0x1D, b'w', b'W'), (0x24, b'e', b'E'),
        (0x2D, b'r', b'R'), (0x2C, b't', b'T'), (0x35, b'y', b'Y'), (0x3C, b'u', b'U'),
        (0x43, b'i', b'I'), (0x44, b'o', b'O'), (0x4D, b'p', b'P'), (0x54, b'[', b'{'),
        (0x5B, b']', b'}'), (0x5D, b'\\', b'|'), (0x1C, b'a', b'A'), (0x1B, b's', b'S'),
        (0x23, b'd', b'D'), (0x2B, b'f', b'F'), (0x34, b'g', b'G'), (0x33, b'h', b'H'),
        (0x3B, b'j', b'J'), (0x42, b'k', b'K'), (0x4B, b'l', b'L'), (0x4C, b';', b':'),
        (0x52, b'\'', b'"'), (0x1A, b'z', b'Z'), (0x22, b'x', b'X'), (0x21, b'c', b'C'),
        (0x2A, b'v', b'V'), (0x32, b'b', b'B'), (0x31, b'n', b'N'), (0x3A, b'm', b'M'),
        (0x41, b',', b'<'), (0x49, b'.', b'>'), (0x4A, b'/', b'?'), (0x29, b' ', b' '),
        (0x7C, b'*', b'*'),
    ];
    let mut d = Decoder::new();
    let mut km = Keymap::new();
    let byte_of = |km: &mut Keymap, d: &mut Decoder, make: u8| -> Route {
        let (c, v) = d.feed(make).expect("a press");
        let r = route(km, EV_KEY, c, v, true);
        assert_eq!(d.feed(0xF0), None);
        let (c2, v2) = d.feed(make).expect("a release");
        assert_eq!(v2, 0);
        assert_eq!(route(km, EV_KEY, c2, v2, true), Route::Consumed, "a release gives no byte");
        r
    };
    for &(make, plain, _) in rows {
        assert_eq!(byte_of(&mut km, &mut d, make), Route::Byte(plain), "{make:#x}");
    }
    // Left shift (12) held: the shifted column.
    let (c, v) = d.feed(0x12).unwrap();
    assert_eq!(route(&mut km, EV_KEY, c, v, true), Route::Publish);
    for &(make, _, shifted) in rows {
        assert_eq!(byte_of(&mut km, &mut d, make), Route::Byte(shifted), "shifted {make:#x}");
    }
}

#[test]
fn enter_backspace_tab_escape_and_keypad_enter_are_console_bytes() {
    let mut d = Decoder::new();
    let mut km = Keymap::new();
    let mut one = |bytes: &[u8]| {
        let mut last = Route::Consumed;
        for &b in bytes {
            if let Some((c, v)) = d.feed(b) {
                last = route(&mut km, EV_KEY, c, v, true);
            }
        }
        last
    };
    assert_eq!(one(&[0x5A]), Route::Byte(b'\r'));
    assert_eq!(one(&[0xE0, 0x5A]), Route::Byte(b'\r'), "keypad Enter");
    assert_eq!(one(&[0x66]), Route::Byte(0x7f));
    assert_eq!(one(&[0x0D]), Route::Byte(b'\t'));
    assert_eq!(one(&[0x76]), Route::Byte(0x1b));
    // Arrows and function keys make no byte: they go to the event ring.
    assert_eq!(one(&[0xE0, 0x75]), Route::Publish);
    assert_eq!(one(&[0x05]), Route::Publish);
}

#[test]
fn ctrl_c_and_caps_lock_work_through_the_decoder() {
    let mut d = Decoder::new();
    let mut km = Keymap::new();
    let mut feed = |bytes: &[u8]| -> Vec<Route> {
        bytes.iter().filter_map(|&b| d.feed(b)).map(|(c, v)| route(&mut km, EV_KEY, c, v, true)).collect()
    };
    // Left Ctrl down, C: 0x03 (the console's ^C); Ctrl up.
    let r = feed(&[0x14, 0x21, 0xF0, 0x21, 0xF0, 0x14]);
    assert_eq!(r[1], Route::Byte(0x03));
    // Caps Lock: letters capital, digits not; a held (repeating) Caps
    // Lock toggles once, not once per repeat.
    feed(&[0x58, 0x58, 0x58, 0xF0, 0x58]);
    assert_eq!(feed(&[0x1C, 0xF0, 0x1C, 0x16, 0xF0, 0x16]),
               [Route::Byte(b'A'), Route::Consumed, Route::Byte(b'1'), Route::Consumed]);
}
