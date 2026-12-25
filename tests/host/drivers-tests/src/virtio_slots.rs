// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The table of virtio-mmio transports: what the firmware lists, by address.

use super::virtio::slots::{Slots, Window, MAX};

fn at(base: usize, line: u32) -> Window {
    Window { base, size: 0x200, line, coherent: false }
}

fn table(mut found: Vec<Window>) -> (Slots, usize) {
    let t = Slots::new();
    let n = t.publish(&mut found);
    (t, n)
}

/// Canary `virtio-slot-short-kept`. A machine that is no QEMU: two windows far apart, listed from the last.
#[test]
fn listed_transports_become_slots() {
    let far = Window { size: 0x1000, coherent: true, ..at(0x9_0000_0000, 61) };
    let (t, n) = table(vec![far, at(0x7000_0000, 40), at(0x7000_0000, 41), Window { size: 0x100, ..at(0x6000_0000, 9) }, at(0, 1), at(usize::MAX - 0x1ff, 2)]);
    assert_eq!(n, 2, "too short, at 0, one that wraps and a second at one address are left out");
    assert_eq!(t.iter().collect::<Vec<_>>(), [(0, at(0x7000_0000, 40)), (1, far)]);
    assert_eq!((t.at(0x9_0000_0000), t.at(0x1000_1000), t.get(2)), (Some(1), None, None));
}

#[test]
fn more_than_fit_left_out() {
    let (t, n) = table((0..MAX + 3).map(|i| at(0x1000 * (i + 1), 1)).collect());
    assert_eq!((n, t.iter().count()), (MAX, MAX));
}

/// Canary `virtio-unmapped-probed`: a probe of a page the kernel could not map is a fault.
#[test]
fn unmapped_run_is_forgotten() {
    // Eight to a page, two pages in a row, then one alone.
    let mut found: Vec<_> = (0..16).map(|i| at(0xa00_0000 + 0x200 * i, 48 + i as u32)).collect();
    found.push(at(0xb00_0800, 90));
    let (t, _) = table(found);
    let mut runs = vec![];
    t.for_each_run(4096, |start, bytes| {
        runs.push((start, bytes));
        start != 0xa00_0000
    });
    assert_eq!(runs, [(0xa00_0000, 0x2000), (0xb00_0000, 0x1000)]);
    assert_eq!(t.iter().map(|(i, w)| (i, w.line)).collect::<Vec<_>>(), [(16, 90)], "a slot keeps its number");
}
