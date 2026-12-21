// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The virtio-input config space readers.

use super::virtio::input_cfg::*;

/// A fake device: the answer for each `(select, subsel)`, and a log of the queries.
struct Fake {
    answers: Vec<((u8, u8), Vec<u8>)>,
    asked: Vec<(u8, u8)>,
    /// What `size` claims, when it lies.
    size_override: Option<usize>,
}
impl Fake {
    fn new(answers: Vec<((u8, u8), Vec<u8>)>) -> Self {
        Fake { answers, asked: Vec::new(), size_override: None }
    }
    fn read(&mut self, select: u8, subsel: u8, out: &mut [u8; CFG_MAX]) -> usize {
        self.asked.push((select, subsel));
        let Some((_, a)) = self.answers.iter().find(|(k, _)| *k == (select, subsel)) else { return 0 };
        for (i, b) in a.iter().enumerate().take(CFG_MAX) { out[i] = *b; }
        self.size_override.unwrap_or(a.len())
    }
}

fn bitmap(bits: &[usize]) -> Vec<u8> {
    let n = bits.iter().max().map_or(0, |m| m / 8 + 1);
    let mut v = vec![0u8; n];
    for b in bits { v[b / 8] |= 1 << (b % 8); }
    v
}

fn info(answers: Vec<((u8, u8), Vec<u8>)>) -> (Info, Vec<(u8, u8)>) {
    let mut f = Fake::new(answers);
    let i = read_info(&mut |s, u, o| f.read(s, u, o));
    (i, f.asked)
}

fn keyboard() -> Vec<((u8, u8), Vec<u8>)> {
    vec![
        ((CFG_ID_NAME, 0), b"QEMU Virtio Keyboard".to_vec()),
        ((CFG_EV_BITS, 1), bitmap(&[1, 14, 28, 30, 57, 100])),
    ]
}

#[test]
fn bits_are_little_endian_within_the_bitmap_and_clear_past_its_end() {
    let m = [0b0000_0010u8, 0b1000_0000];
    assert!(bit_set(&m, 1));
    assert!(bit_set(&m, 15));
    assert!(!bit_set(&m, 0));
    assert!(!bit_set(&m, 8));
    assert!(!bit_set(&m, 16), "past the end is clear, not a panic");
    assert!(!bit_set(&[], 0));
}

#[test]
fn a_keyboard_is_recognised_with_its_name() {
    let (i, _) = info(keyboard());
    assert_eq!(i.kind, Kind::Keyboard);
    assert_eq!(i.name(), "QEMU Virtio Keyboard");
}

#[test]
fn the_queries_use_the_selectors_the_spec_names() {
    let (_, asked) = info(keyboard());
    assert!(asked.contains(&(0x01, 0)), "ID_NAME");
    assert!(asked.contains(&(0x11, 1)), "EV_BITS for EV_KEY");
    assert!(asked.contains(&(0x11, 2)), "EV_BITS for EV_REL: a type exists when its bitmap does");
    assert!(asked.contains(&(0x11, 3)), "EV_BITS for EV_ABS");
}

#[test]
fn a_mouse_a_tablet_and_a_button_box_are_told_apart() {
    let mouse = vec![
        ((CFG_ID_NAME, 0), b"QEMU Virtio Mouse".to_vec()),
        ((CFG_EV_BITS, 1), bitmap(&[0x110, 0x111])),
        ((CFG_EV_BITS, 2), bitmap(&[0, 1, 8])),
    ];
    assert_eq!(info(mouse).0.kind, Kind::Pointer);
    let tablet = vec![
        ((CFG_EV_BITS, 1), bitmap(&[0x110])),
        ((CFG_EV_BITS, 3), bitmap(&[0, 1])),
    ];
    assert_eq!(info(tablet).0.kind, Kind::Tablet);
    // Keys, but no letters: not a keyboard.
    let buttons = vec![
        ((CFG_EV_BITS, 1), bitmap(&[116, 114, 115])),
    ];
    assert_eq!(info(buttons).0.kind, Kind::Other);
    // Letters but no Enter: not a keyboard either.
    let letters = vec![
        ((CFG_EV_BITS, 1), bitmap(&[30])),
    ];
    assert_eq!(info(letters).0.kind, Kind::Other);
}

#[test]
fn a_device_that_answers_nothing_is_other_and_nameless() {
    let (i, _) = info(vec![]);
    assert_eq!(i.kind, Kind::Other);
    assert_eq!(i.name(), "");
}

#[test]
fn a_size_larger_than_the_buffer_is_clamped() {
    let mut f = Fake::new(keyboard());
    f.size_override = Some(255);
    let mut out = [0u8; CFG_MAX];
    assert_eq!(query(&mut |s, u, o| f.read(s, u, o), CFG_ID_NAME, 0, &mut out), CFG_MAX);
}

#[test]
fn a_name_is_cut_at_nul_and_unprintable_bytes_are_marked() {
    let (i, _) = info(vec![((CFG_ID_NAME, 0), b"Pad\x00ignored".to_vec())]);
    assert_eq!(i.name(), "Pad");
    let (i, _) = info(vec![((CFG_ID_NAME, 0), vec![b'A', 0x1b, 0xff, b'B'])]);
    assert_eq!(i.name(), "A??B", "device text never reaches the log raw");
    let long = vec![b'x'; 100];
    let (i, _) = info(vec![((CFG_ID_NAME, 0), long)]);
    assert_eq!(i.name().len(), 32, "the name is bounded");
}
