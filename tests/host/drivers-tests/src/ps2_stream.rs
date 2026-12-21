// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The PS/2 keyboard and mouse streams into events.

use super::keymap::{EV_KEY, EV_REL, KEY_A};
use super::mouse::{BTN_LEFT, REL_X};
use super::stream::{Out, Stream};

fn run(s: &mut Stream, port: &[(bool, u8)]) -> Vec<Out> {
    let mut v = Vec::new();
    for &(aux, b) in port {
        s.feed(aux, b, true, |o| v.push(o));
    }
    v
}

/// **Discriminates** the two ports: the same byte is a key on the keyboard
/// port and a mouse byte on the mouse port.
#[test]
fn the_status_bit_picks_the_decoder_for_each_byte() {
    let mut s = Stream::new();
    assert_eq!(run(&mut s, &[(false, 0x1C)]), [Out::Taken(KEY_A, 1), Out::Byte(b'a')]);
    // 0x08 starts a mouse packet; as a keyboard byte it is no make code.
    assert_eq!(run(&mut s, &[(false, 0x08)]), []);
    assert_eq!(run(&mut s, &[(true, 0x08), (true, 7), (true, 0)]), [Out::Event(EV_REL, REL_X, 7)]);
}

/// **Discriminates** the arbiter on the PS/2 path: with a task holding the
/// focus the keyboard's bytes and the mouse's packets are the holder's
/// alone, and the chord still goes to the console and hands it the keyboard.
#[test]
fn with_the_focus_elsewhere_ps2_gives_the_console_nothing_but_the_chord() {
    let mut s = Stream::new();
    let mut v = Vec::new();
    for &(aux, b) in &[(false, 0x1C), (false, 0xF0), (false, 0x1C), (true, 0x08), (true, 7), (true, 0)] {
        s.feed(aux, b, false, |o| v.push(o));
    }
    assert_eq!(v, [Out::Withheld(EV_KEY, KEY_A, 1), Out::Withheld(EV_KEY, KEY_A, 0), Out::Withheld(EV_REL, REL_X, 7)]);
    // Ctrl (14), Alt (11), Delete (E0 71).
    v.clear();
    for b in [0x14, 0x11, 0xE0, 0x71] {
        s.feed(false, b, false, |o| v.push(o));
    }
    assert_eq!(v[..2], [Out::Event(EV_KEY, 29, 1), Out::Event(EV_KEY, 56, 1)], "modifiers: the console's ring too");
    assert_eq!(v[2..], [Out::Attention, Out::Event(EV_KEY, 111, 1)], "the chord: back to the console");
}

#[test]
fn keyboard_and_mouse_interleave_without_corrupting_each_other() {
    let mut s = Stream::new();
    // A mouse packet split by two keyboard bytes: neither decoder notices.
    let got = run(&mut s, &[(true, 0x09), (false, 0x1C), (true, 0), (false, 0xF0), (true, 0)]);
    assert_eq!(got, [Out::Taken(KEY_A, 1), Out::Byte(b'a'), Out::Event(EV_KEY, BTN_LEFT, 1)]);
}

#[test]
fn typing_a_command_line_gives_the_bytes_the_shell_reads() {
    let mut s = Stream::new();
    // "ls -l", Enter, with the breaks the keyboard sends.
    let keys = [0x4B, 0x1B, 0x29, 0x4E, 0x4B, 0x5A];
    let mut port = Vec::new();
    for k in keys {
        port.push((false, k));
        port.push((false, 0xF0));
        port.push((false, k));
    }
    let out = run(&mut s, &port);
    let bytes: Vec<u8> = out.iter().filter_map(|o| match o { Out::Byte(b) => Some(*b), _ => None }).collect();
    assert_eq!(bytes, b"ls -l\r");
    // Every press and every release of those six keys is also the input
    // server's: a key that made a byte is not lost to its stream, and its
    // release (which makes no byte) is not either.
    let taken: Vec<(u16, u32)> = out.iter().filter_map(|o| match o { Out::Taken(c, v) => Some((*c, *v)), _ => None }).collect();
    assert_eq!(taken.len(), 12, "six presses, six releases");
    assert_eq!(taken.iter().filter(|t| t.1 == 1).count(), 6);
    assert_eq!(taken.iter().filter(|t| t.1 == 0).count(), 6);
    assert!(out.iter().all(|o| matches!(o, Out::Byte(_) | Out::Taken(..))), "no key here goes to the terminal server's ring");
}

#[test]
fn a_key_with_no_byte_is_an_event_for_the_input_server() {
    let mut s = Stream::new();
    assert_eq!(run(&mut s, &[(false, 0xE0), (false, 0x75)]), [Out::Event(EV_KEY, 103, 1)]);
    assert_eq!(run(&mut s, &[(false, 0xE0), (false, 0xF0), (false, 0x75)]), [Out::Event(EV_KEY, 103, 0)]);
}
