// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The hardware watchdog while the machine goes down: who may kick it, and when it is armed again.

use std::cell::Cell;

#[path = "../../../../crates/drivers/wdt/src/power_down.rs"]
mod power_down;
use power_down::{PowerDown, KICK_LOOKS};

#[derive(Default)]
struct Dog {
    armed_ms: Cell<u32>,
    kicks: Cell<u32>,
}

impl Dog {
    fn kick(&self, d: &PowerDown) {
        d.kick(|| self.kicks.set(self.kicks.get() + 1));
    }
}

/// Mutant `wdt-kicked-while-closing`: hart 0 goes on kicking after another CPU asked for the reset, so a reset that hangs never ends.
#[test]
fn hung_reset_is_not_kicked() {
    let (d, dog) = (PowerDown::new(), Dog::default());
    dog.kick(&d);
    assert_eq!(dog.kicks.get(), 1);
    d.close(|| {});
    dog.kick(&d);
    assert_eq!(dog.kicks.get(), 1);
}

/// `close` looks for the end of a kick under way, a bounded number of times: a kick that ran on would arm a backend after the stop.
///
/// Mutant `wdt-close-does-not-wait`.
#[test]
fn close_waits_for_a_kick() {
    let d = PowerDown::new();
    let looks = Cell::new(0);
    d.kick(|| d.close(|| looks.set(looks.get() + 1)));
    assert_eq!(looks.get(), KICK_LOOKS, "the stop overtook a kick under way");
    looks.set(0);
    d.close(|| looks.set(looks.get() + 1));
    assert_eq!(looks.get(), 0, "no kick is under way");
}

/// Mutants `wdt-refused-stays-off`, `wdt-refused-arms-unarmed`.
#[test]
fn refused_power_off_is_watched() {
    let (d, dog) = (PowerDown::new(), Dog::default());
    dog.armed_ms.set(500);
    d.close(|| {});
    d.stop(dog.armed_ms.get(), || dog.armed_ms.set(0));
    assert_eq!(dog.armed_ms.get(), 0);
    d.refused(|ms| dog.armed_ms.set(ms));
    assert_eq!(dog.armed_ms.get(), 500, "the machine stayed on with no watchdog");
    dog.kick(&d);
    assert_eq!(dog.kicks.get(), 0, "its end is the reset");

    let unarmed = PowerDown::new();
    unarmed.stop(0, || panic!("nothing was armed"));
    unarmed.refused(|_| panic!("a machine without a watchdog arms none"));
}
