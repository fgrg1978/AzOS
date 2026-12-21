// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 mouse packet decoding.

use super::keymap::{EV_KEY, EV_REL};
use super::mouse::{Decoder, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, REL_X, REL_Y};

fn run(d: &mut Decoder, bytes: &[u8]) -> Vec<(u16, u16, i32)> {
    let mut v = Vec::new();
    for &b in bytes {
        d.feed(b, |t, c, x| v.push((t, c, x as i32)));
    }
    v
}

#[test]
fn a_packet_is_two_axes_with_y_flipped_to_evdev_down() {
    let mut d = Decoder::new();
    // +5 right, +3 up: REL_Y is positive DOWN, so -3.
    assert_eq!(run(&mut d, &[0x08, 5, 3]), [(EV_REL, REL_X, 5), (EV_REL, REL_Y, -3)]);
}

#[test]
fn the_sign_bits_extend_the_nine_bit_movement() {
    let mut d = Decoder::new();
    // X sign + 0xFB = -5; Y sign + 0xFD = -3 (down 3 -> REL_Y +3).
    assert_eq!(run(&mut d, &[0x08 | 0x10 | 0x20, 0xFB, 0xFD]),
               [(EV_REL, REL_X, -5), (EV_REL, REL_Y, 3)]);
    // The extremes: -256 and +255.
    assert_eq!(run(&mut d, &[0x08 | 0x10, 0x00, 0x00]), [(EV_REL, REL_X, -256)]);
    assert_eq!(run(&mut d, &[0x08, 0xFF, 0x00]), [(EV_REL, REL_X, 255)]);
}

#[test]
fn a_zero_axis_is_no_event_and_buttons_report_changes_only() {
    let mut d = Decoder::new();
    assert_eq!(run(&mut d, &[0x08 | 1, 0, 0]), [(EV_KEY, BTN_LEFT, 1)]);
    assert_eq!(run(&mut d, &[0x08 | 1, 0, 0]), [], "still held: nothing new");
    assert_eq!(run(&mut d, &[0x08 | 2 | 4, 0, 0]),
               [(EV_KEY, BTN_LEFT, 0), (EV_KEY, BTN_RIGHT, 1), (EV_KEY, BTN_MIDDLE, 1)]);
    assert_eq!(run(&mut d, &[0x08, 0, 0]), [(EV_KEY, BTN_RIGHT, 0), (EV_KEY, BTN_MIDDLE, 0)]);
}

#[test]
fn a_first_byte_without_the_sync_bit_is_dropped_and_the_stream_recovers() {
    let mut d = Decoder::new();
    // Two stray bytes (bit 3 clear), then a real packet.
    assert_eq!(run(&mut d, &[0x00, 0x07, 0x08, 4, 0]), [(EV_REL, REL_X, 4)]);
    assert_eq!(d.resyncs, 2);
}

#[test]
fn a_wheel_mouse_sends_a_fourth_byte_and_scrolls_away_from_the_user() {
    use super::keymap::REL_WHEEL;
    let mut d = Decoder::new();
    d.set_wheel(true);
    // The wheel moved 1 towards the user: evdev says -1. 0xFF is -1 in
    // four bits (away from the user: +1).
    assert_eq!(run(&mut d, &[0x08, 0, 0, 0x01]), [(EV_REL, REL_WHEEL, -1)]);
    assert_eq!(run(&mut d, &[0x08, 0, 0, 0x0F]), [(EV_REL, REL_WHEEL, 1)]);
    assert_eq!(run(&mut d, &[0x08, 4, 0, 0x00]), [(EV_REL, REL_X, 4)], "no wheel motion, no event");
    // A three-byte mouse never reads a fourth byte as part of the packet.
    let mut plain = Decoder::new();
    assert_eq!(run(&mut plain, &[0x08, 4, 0, 0x08, 5, 0]), [(EV_REL, REL_X, 4), (EV_REL, REL_X, 5)]);
}

#[test]
fn an_overflowed_axis_is_dropped_but_the_other_axis_and_buttons_stay() {
    let mut d = Decoder::new();
    assert_eq!(run(&mut d, &[0x08 | 0x40 | 1, 0xFF, 2]),
               [(EV_REL, REL_Y, -2), (EV_KEY, BTN_LEFT, 1)], "X overflow");
    assert_eq!(run(&mut d, &[0x08 | 0x80 | 1, 3, 0xFF]), [(EV_REL, REL_X, 3)], "Y overflow, no button change");
}
