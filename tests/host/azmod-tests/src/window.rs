// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The module window planner (`azos_relobj::Window`).

use azos_relobj::{Layout, Placement, Window, WindowError};

const PAGE: u64 = 4096;

fn layout(text: u64, data: u64) -> Layout {
    Layout { text_size: text, text_align: 8, data_size: data, data_align: 8 }
}

fn pages(base: u64, len: u64) -> std::ops::Range<u64> {
    base / PAGE..(base + len).div_ceil(PAGE)
}

#[test]
fn a_guard_page_follows_data() {
    let mut w = Window::new(0x400_0000, 0x10_0000, PAGE).unwrap();
    let a = w.place(&layout(5000, 100)).unwrap();
    assert_eq!(a, Placement { text_base: 0x400_0000, text_len: 2 * PAGE, data_base: 0x400_2000, data_len: PAGE });
    let b = w.place(&layout(1, 0)).unwrap();
    assert_eq!(b.text_base, 0x400_4000, "one unmapped page after a's data");
    assert_eq!(b.data_len, PAGE, "a data region is at least one page");
    for p in [a, b] {
        let (t, d) = (pages(p.text_base, p.text_len), pages(p.data_base, p.data_len));
        assert!(t.end <= d.start, "text and data share a page: {p:?}");
    }
}

#[test]
fn a_large_alignment_is_honoured() {
    let mut w = Window::new(0x400_0000, 0x10_0000, PAGE).unwrap();
    w.place(&layout(10, 10)).unwrap();
    let a = w.place(&Layout { text_size: 64, text_align: 0x1_0000, data_size: 8, data_align: 0x4000 }).unwrap();
    assert_eq!((a.text_base % 0x1_0000, a.data_base % 0x4000), (0, 0));
    let n = w.place(&layout(0, 8)).unwrap();
    assert_eq!(n.text_len, 0);
}

#[test]
fn a_refused_module_takes_nothing() {
    let mut w = Window::new(0x400_0000, 4 * PAGE, PAGE).unwrap();
    assert_eq!(w.place(&layout(3 * PAGE, 2 * PAGE)), Err(WindowError::Full));
    assert_eq!(w.cursor(), 0x400_0000, "a refusal moved the cursor");
    assert!(w.place(&layout(2 * PAGE, PAGE)).is_ok(), "text and data exactly fill it");
    assert_eq!(w.place(&layout(0, 1)), Err(WindowError::Full), "the guard page is the last one");
}

#[test]
fn a_bad_window_is_refused() {
    assert_eq!(Window::new(0x400_0001, 0x1000, PAGE).err(), Some(WindowError::Misaligned));
    assert_eq!(Window::new(0x400_0000, 0x1001, PAGE).err(), Some(WindowError::Misaligned));
    assert_eq!(Window::new(0x400_0000, 0, PAGE).err(), Some(WindowError::Misaligned));
    assert_eq!(Window::new(u64::MAX - 0xfff, 0x2000, PAGE).err(), Some(WindowError::Misaligned));
}

#[test]
fn a_slot_keeps_its_module() {
    let mut planner = Window::new(0x400_0000, 0x10_0000, PAGE).unwrap();
    let a = planner.place(&layout(5000, 100)).unwrap();
    let b = planner.place(&layout(PAGE, PAGE)).unwrap();
    // A fresh window places each at its own slot: nothing before it matters.
    let w = Window::new(0x400_0000, 0x10_0000, PAGE).unwrap();
    assert_eq!(w.place_in(&b, &layout(PAGE, PAGE)), Ok(b));
    assert_eq!(w.place_in(&a, &layout(5000, 100)), Ok(a));
    // A smaller module takes the slot's bases and its own lengths.
    let small = w.place_in(&a, &layout(10, 10)).unwrap();
    assert_eq!((small.text_base, small.text_len, small.data_base, small.data_len), (a.text_base, PAGE, a.data_base, PAGE));
    // One that needs more than the slot, or a slot that is not where its alignment says, or is outside the window.
    assert_eq!(w.place_in(&a, &layout(3 * PAGE, 100)), Err(WindowError::Slot));
    assert_eq!(w.place_in(&a, &layout(10, 3 * PAGE)), Err(WindowError::Slot));
    assert_eq!(w.place_in(&a, &Layout { text_size: 10, text_align: 0x1000_0000, data_size: 10, data_align: 8 }), Err(WindowError::Slot));
    let outside = Placement { text_base: 0x300_0000, ..a };
    assert_eq!(w.place_in(&outside, &layout(10, 10)), Err(WindowError::Slot));
    let past = Placement { data_base: 0x400_0000 + 0x10_0000, ..a };
    assert_eq!(w.place_in(&past, &layout(10, 10)), Err(WindowError::Slot));
    let crossed = Placement { data_base: a.text_base, ..a };
    assert_eq!(w.place_in(&crossed, &layout(10, 10)), Err(WindowError::Slot), "data under the text");
}
