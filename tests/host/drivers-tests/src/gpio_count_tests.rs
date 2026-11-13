// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The GPIO edge counter (`gpio.rs`, a fan's tachometer) on the simulated
//! backend QEMU runs: edges come from `gpio_inject`, both edges count, and a
//! take answers pulses (edge pairs) and keeps an odd edge for the next.

use super::gpio;

/// **Canary** (`gpio-count-canary`): a take answers edges, not pulses.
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
