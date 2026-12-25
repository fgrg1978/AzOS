// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::gpio;

/// Canary (`gpio-count-canary`): a take answers edges, not pulses.
#[test]
fn a_counted_pin_answers_pulses_and_keeps_an_odd_edge() {
    assert_eq!(gpio::gpio_count_take(52), None, "not counted yet");
    assert!(gpio::gpio_count_arm(52));
    let mut high = false;
    for _ in 0..7 {
        high = !high;
        assert_eq!(gpio::gpio_inject(52, high), 0);
    }
    assert_eq!(gpio::gpio_count_take(52), Some(3), "seven edges: three pulses");
    assert_eq!(gpio::gpio_inject(52, !high), 0);
    assert_eq!(gpio::gpio_count_take(52), Some(1), "the odd edge was kept");
    assert_eq!(gpio::gpio_count_take(52), Some(0));
    assert_eq!(gpio::gpio_inject(52, !high), 0, "the same level again");
    assert_eq!(gpio::gpio_count_take(52), Some(0), "no change, no edge");
}

/// Each edge of a counted line keeps its instant and level, and a reader too slow for them is told how many it lost.
/// Mutant `gpio-edge-unlogged`: the edges are only counted.
#[test]
fn counted_edges_keep_their_instant() {
    use super::edges::{Edge, DEPTH};
    use azos_rings::Next;
    const PIN: u32 = 53;
    assert!(gpio::gpio_edges(PIN).is_none(), "not counted yet");
    assert!(gpio::gpio_count_arm(PIN));
    let mut r = gpio::gpio_edges(PIN).expect("a counted pin");
    assert!(matches!(r.next(), Next::Empty));
    let from = azos_time::now();
    for high in [true, false] {
        assert_eq!(gpio::gpio_inject(PIN, high), 0);
    }
    let mut took = || match r.next() {
        Next::Item(e) => e,
        _ => panic!("an edge is missing"),
    };
    let (up, down): (Edge, Edge) = (took(), took());
    assert_eq!((up.high, down.high), (true, false));
    assert!(from <= up.at && up.at <= down.at && down.at <= azos_time::now(), "{from} {up:?} {down:?}");
    for i in 0..DEPTH + 3 {
        assert_eq!(gpio::gpio_inject(PIN, i % 2 == 0), 0);
    }
    assert!(matches!(r.next(), Next::Overrun(n) if n >= 3));
}
