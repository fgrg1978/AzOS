// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The virtio-input keymap: key codes to events.

use super::keymap::*;

/// Linux evdev codes of the letter rows, in key order.
const ROWS: [(&str, u16); 3] = [("qwertyuiop", 16), ("asdfghjkl", 30), ("zxcvbnm", 44)];

fn press(km: &mut Keymap, code: u16) -> Option<u8> {
    km.key(code, 1)
}
fn tap(km: &mut Keymap, code: u16) -> Option<u8> {
    let b = km.key(code, 1);
    assert_eq!(km.key(code, 0), None, "a release gives no byte");
    b
}

#[test]
fn every_letter_maps_to_itself_and_shifted_to_its_capital() {
    let mut km = Keymap::new();
    for (row, first) in ROWS {
        for (i, ch) in row.bytes().enumerate() {
            assert_eq!(tap(&mut km, first + i as u16), Some(ch), "{}", ch as char);
        }
    }
    km.key(KEY_LEFTSHIFT, 1);
    for (row, first) in ROWS {
        for (i, ch) in row.bytes().enumerate() {
            assert_eq!(tap(&mut km, first + i as u16), Some(ch.to_ascii_uppercase()));
        }
    }
}

#[test]
fn digits_and_their_shifted_symbols() {
    let mut km = Keymap::new();
    let plain = b"1234567890";
    let shifted = b"!@#$%^&*()";
    for i in 0..10u16 {
        assert_eq!(tap(&mut km, 2 + i), Some(plain[i as usize]));
    }
    km.key(KEY_RIGHTSHIFT, 1);
    for i in 0..10u16 {
        assert_eq!(tap(&mut km, 2 + i), Some(shifted[i as usize]));
    }
}

#[test]
fn enter_backspace_space_tab_and_escape() {
    let mut km = Keymap::new();
    assert_eq!(tap(&mut km, KEY_ENTER), Some(b'\r'), "the console reads CR for Enter");
    assert_eq!(tap(&mut km, KEY_KPENTER), Some(b'\r'));
    assert_eq!(tap(&mut km, KEY_BACKSPACE), Some(0x7f), "the shell's editor deletes on 0x7f");
    assert_eq!(tap(&mut km, KEY_SPACE), Some(b' '));
    assert_eq!(tap(&mut km, KEY_TAB), Some(b'\t'));
    assert_eq!(tap(&mut km, KEY_ESC), Some(0x1b));
}

#[test]
fn punctuation_keys() {
    let mut km = Keymap::new();
    // - = [ ] ; ' ` \ , . /
    let plain = [(12, b'-'), (13, b'='), (26, b'['), (27, b']'), (39, b';'), (40, b'\''),
                 (41, b'`'), (43, b'\\'), (51, b','), (52, b'.'), (53, b'/')];
    let shifted = [(12, b'_'), (13, b'+'), (26, b'{'), (27, b'}'), (39, b':'), (40, b'"'),
                   (41, b'~'), (43, b'|'), (51, b'<'), (52, b'>'), (53, b'?')];
    for (c, b) in plain { assert_eq!(tap(&mut km, c), Some(b), "code {}", c); }
    km.key(KEY_LEFTSHIFT, 1);
    for (c, b) in shifted { assert_eq!(tap(&mut km, c), Some(b), "shift code {}", c); }
}

#[test]
fn shift_is_held_not_latched_and_each_shift_key_counts() {
    let mut km = Keymap::new();
    assert_eq!(press(&mut km, KEY_LEFTSHIFT), None, "a modifier gives no byte");
    assert_eq!(tap(&mut km, KEY_A), Some(b'A'));
    assert_eq!(km.key(KEY_LEFTSHIFT, 0), None);
    assert_eq!(tap(&mut km, KEY_A), Some(b'a'), "released shift is gone");
    // Both shifts down, one up: still shifted.
    km.key(KEY_LEFTSHIFT, 1);
    km.key(KEY_RIGHTSHIFT, 1);
    km.key(KEY_LEFTSHIFT, 0);
    assert!(km.shift());
    assert_eq!(tap(&mut km, KEY_A), Some(b'A'));
    km.key(KEY_RIGHTSHIFT, 0);
    assert!(!km.shift());
}

#[test]
fn a_release_is_silent_and_a_repeat_repeats() {
    let mut km = Keymap::new();
    assert_eq!(km.key(KEY_A, 1), Some(b'a'));
    assert_eq!(km.key(KEY_A, 2), Some(b'a'), "autorepeat is another byte");
    assert_eq!(km.key(KEY_A, 0), None);
}

#[test]
fn control_letters_are_control_bytes() {
    let mut km = Keymap::new();
    km.key(KEY_LEFTCTRL, 1);
    assert_eq!(tap(&mut km, 46), Some(0x03), "^C");
    assert_eq!(tap(&mut km, 32), Some(0x04), "^D");
    assert_eq!(tap(&mut km, KEY_ENTER), Some(b'\r'), "ctrl does not touch non-letters");
    km.key(KEY_LEFTCTRL, 0);
    assert_eq!(tap(&mut km, 46), Some(b'c'));
}

#[test]
fn caps_lock_flips_letters_only_and_toggles_once_per_press() {
    let mut km = Keymap::new();
    km.key(KEY_CAPSLOCK, 1);
    km.key(KEY_CAPSLOCK, 2);
    km.key(KEY_CAPSLOCK, 0);
    assert_eq!(tap(&mut km, KEY_A), Some(b'A'));
    assert_eq!(tap(&mut km, 2), Some(b'1'), "digits are not letters");
    km.key(KEY_LEFTSHIFT, 1);
    assert_eq!(tap(&mut km, KEY_A), Some(b'a'), "caps xor shift");
    assert_eq!(tap(&mut km, 2), Some(b'!'));
    km.key(KEY_LEFTSHIFT, 0);
    km.key(KEY_CAPSLOCK, 1);
    km.key(KEY_CAPSLOCK, 0);
    assert_eq!(tap(&mut km, KEY_A), Some(b'a'));
}

#[test]
fn routing_decides_where_every_kind_of_event_goes() {
    let mut km = Keymap::new();
    assert_eq!(route(&mut km, EV_SYN, 0, 0, true), Route::Consumed);
    assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'a'));
    assert_eq!(route(&mut km, EV_KEY, KEY_A, 0, true), Route::Consumed, "the release of a byte key");
    assert_eq!(route(&mut km, EV_KEY, KEY_LEFTSHIFT, 1, true), Route::Publish, "the terminal server tracks modifiers too");
    assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'A'), "route updated the modifiers");
    // Not the console's: the terminal server's ring.
    assert_eq!(route(&mut km, EV_REL, 0, 5, true), Route::Publish, "mouse motion");
    assert_eq!(route(&mut km, EV_ABS, 0, 100, true), Route::Publish, "tablet position");
    assert_eq!(route(&mut km, EV_KEY, BTN_MOUSE, 1, true), Route::Publish, "mouse button");
    assert_eq!(route(&mut km, EV_KEY, 59, 1, true), Route::Publish, "F1 has no byte");
    assert_eq!(route(&mut km, EV_KEY, 59, 0, true), Route::Publish);
}

/// **Discriminates** the one arbiter: while a task holds the focus no key
/// becomes a console byte and nothing but the modifiers reaches the
/// terminal server's ring; the input server's stream alone gets them. The
/// router before it typed every key into the console whoever held the
/// focus, so a passphrase typed into a window reached the shell.
#[test]
fn a_key_with_the_focus_elsewhere_never_reaches_the_console() {
    let mut km = Keymap::new();
    for code in 0..BTN_MOUSE {
        if is_modifier(code) {
            continue;
        }
        for v in [1, 2, 0] {
            assert_eq!(route(&mut km, EV_KEY, code, v, false), Route::Withheld, "key {code} value {v}");
        }
    }
    // The pointer is the holder's too.
    assert_eq!(route(&mut km, EV_REL, 0, 5, false), Route::Withheld, "mouse motion");
    assert_eq!(route(&mut km, EV_ABS, 0, 100, false), Route::Withheld, "tablet position");
    assert_eq!(route(&mut km, EV_KEY, BTN_MOUSE, 1, false), Route::Withheld, "mouse button");
    assert_eq!(route_pointer(EV_REL, false), Route::Withheld);
    assert_eq!(route_pointer(EV_REL, true), Route::Publish);
    assert_eq!(route_pointer(EV_SYN, false), Route::Consumed);
    // A modifier carries no text: the terminal server keeps following it,
    // and the keymap too, so the console's next letter is right.
    assert_eq!(route(&mut km, EV_KEY, KEY_LEFTSHIFT, 1, false), Route::Publish);
    assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'A'), "the focus came back with Shift down");
    assert_eq!(route(&mut km, EV_KEY, KEY_LEFTSHIFT, 0, false), Route::Publish);
    assert_eq!(route(&mut km, EV_KEY, KEY_A, 1, true), Route::Byte(b'a'));
}

/// The chord is the console's whoever holds the focus: its press is
/// [`Route::Attention`] (the producer hands the keyboard back to the
/// console), Delete alone or with one modifier is a plain key.
#[test]
fn the_attention_chord_reaches_the_console_whoever_holds_the_focus() {
    for console in [false, true] {
        let plain = if console { Route::Publish } else { Route::Withheld };
        let mut km = Keymap::new();
        assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 1, console), plain, "Delete alone");
        assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 0, console), plain);
        assert_eq!(route(&mut km, EV_KEY, KEY_RIGHTCTRL, 1, console), Route::Publish);
        assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 1, console), plain, "Ctrl+Delete is no chord");
        assert_eq!(route(&mut km, EV_KEY, KEY_LEFTALT, 1, console), Route::Publish);
        assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 1, console), Route::Attention, "Ctrl+Alt+Delete");
        assert!(km.ctrl() && km.alt());
        // A repeat is not a second chord.
        assert_eq!(route(&mut km, EV_KEY, KEY_DELETE, 2, console), plain);
    }
}

#[test]
fn a_packed_event_unpacks_to_the_same_triple() {
    for (t, c, v) in [(1u16, 30u16, 1u32), (2, 0, 0xffff_fffb), (3, 0x35, 0x7fff), (0xffff, 0xffff, u32::MAX)] {
        assert_eq!(unpack(pack(t, c, v)), (t, c, v));
    }
    assert_ne!(pack(1, 2, 3), pack(1, 3, 2), "code and value are not interchangeable");
}
