// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only `the_gpio_class_keeps_kconfig_gpio_controllers_controllers` touches the process-wide class table.

use super::chips::{self, Fault, GpioChip};
use super::expander::{SoftExpander, PINS};
use super::gpio::GpioDir;
use super::instances::{Arena, DeviceId, Instances, Lease, RegisterError, UnregisterError};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{mpsc, Arc};
use std::time::Duration;

static BOARD: SoftExpander = SoftExpander::new();
static A: SoftExpander = SoftExpander::new();
static B: SoftExpander = SoftExpander::new();

type Table = Instances<dyn GpioChip, 3>;

const fn dev(handle: u32) -> DeviceId {
    DeviceId { handle, generation: 1 }
}

fn same(x: Option<Lease<'_, dyn GpioChip>>, y: &'static SoftExpander) -> bool {
    x.is_some_and(|c| core::ptr::addr_eq(&*c as *const dyn GpioChip, y as *const SoftExpander))
}

/// No op is in flight, so the wait closure must not run.
fn unregister(t: &Table, d: DeviceId) -> Result<u32, UnregisterError> {
    t.unregister(d, &mut || panic!("no op is in flight"))
}

/// **Canary.** Make `register` ignore the device's own slot (always take a fresh one): the duplicate is not refused, and `A` comes back as 2.
#[test]
fn a_device_gets_its_own_number_back_after_an_unbind() {
    let t: Table = Instances::with_board(&BOARD);
    assert!(same(t.get(0), &BOARD));
    assert!(t.get(1).is_none());
    assert_eq!(t.register(dev(7), &A), Ok(1));
    assert!(same(t.get(1), &A));
    assert_eq!(t.register(dev(7), &A), Err(RegisterError::Registered));
    assert_eq!(unregister(&t, dev(7)), Ok(1));
    assert!(t.get(1).is_none(), "an unbound controller is absent");
    assert_eq!(unregister(&t, dev(7)), Err(UnregisterError::NotRegistered));
    assert_eq!(t.register(dev(7), &A), Ok(1));
    assert_eq!(t.count(), 2);
}

/// **Canary.** `instances-reuse-canary` (any slot without a controller is free): `B` gets 1, `A`'s number.
#[test]
fn a_freed_number_is_never_another_devices() {
    let t: Table = Instances::with_board(&BOARD);
    assert_eq!(t.register(dev(7), &A), Ok(1));
    assert_eq!(unregister(&t, dev(7)), Ok(1));
    assert_eq!(t.register(dev(8), &B), Ok(2));
    assert_eq!(t.register(dev(9), &B), Err(RegisterError::Full));
    let next = DeviceId { handle: 7, generation: 2 };
    assert_eq!(t.register(next, &B), Err(RegisterError::Full), "a reused bus slot is another device");
    assert!(t.get(1).is_none());
    assert_eq!(t.register(dev(7), &A), Ok(1));
}

/// **Canary.** `instances-no-drain-canary` (no wait): `unregister` returns while the op is still inside.
#[test]
fn an_unbind_waits_for_the_op_inside_the_controller() {
    static T: Table = Instances::with_board(&BOARD);
    assert_eq!(T.register(dev(7), &A), Ok(1));
    let inside = Arc::new(AtomicBool::new(true));
    let (held, ready) = mpsc::channel();
    let op = {
        let inside = inside.clone();
        std::thread::spawn(move || {
            let lease = T.get(1).expect("registered");
            held.send(()).unwrap();
            crate::clint::sleep(Duration::from_millis(100));
            inside.store(false, SeqCst);
            drop(lease);
        })
    };
    ready.recv().unwrap();
    let mut asked = 0u32;
    let r = T.unregister(dev(7), &mut || {
        asked += 1;
        if asked == 1 {
            assert!(T.get(1).is_none(), "a new op got in while the unbind waited");
        }
        std::thread::yield_now();
        true
    });
    assert!(!inside.load(SeqCst), "the unbind returned while an op was inside the controller");
    assert_eq!(r, Ok(1));
    assert!(T.get(1).is_none());
    op.join().unwrap();
}

/// **Canary.** Clear `ctrl` before the wait instead of after it: the second `get` finds nothing.
#[test]
fn an_unbind_that_runs_out_of_patience_keeps_the_controller() {
    let t: Table = Instances::with_board(&BOARD);
    assert_eq!(t.register(dev(7), &A), Ok(1));
    let lease = t.get(1).expect("registered");
    if !cfg!(feature = "instances-no-drain-canary") {
        let mut tries = 0;
        let r = t.unregister(dev(7), &mut || {
            tries += 1;
            tries < 3
        });
        assert_eq!(r, Err(UnregisterError::InFlight { instance: 1 }));
        assert_eq!(tries, 3);
        assert!(same(t.get(1), &A), "the controller left after a refused unbind");
    }
    drop(lease);
    assert_eq!(unregister(&t, dev(7)), Ok(1));
}

/// **Canary.** Size the class's table with a literal other than the Kconfig value: the count differs.
#[test]
fn the_gpio_class_keeps_kconfig_gpio_controllers_controllers() {
    let limit = azos_limits::GPIO_CONTROLLERS as u32;
    let first = chips::count() as u32;
    assert_eq!(first, 1, "only the board's controller to start with");
    for d in 1..limit {
        assert_eq!(chips::register(dev(100 + d), &A), Ok(d));
    }
    assert_eq!(chips::register(dev(100 + limit), &A), Err(RegisterError::Full));
    assert_eq!(chips::count() as u32, limit);
    assert!(chips::chip(0).is_some_and(|c| c.pins() == super::gpio::GPIO_MAX_PINS as u32));
    for d in 1..limit {
        assert_eq!(chips::unregister(dev(100 + d), &mut || false), Ok(d));
    }
    assert_eq!(chips::count(), 1);
}

/// **Canary.** Let `write` drive an input line: the first write answers `Ok`.
#[test]
fn expander_lines_change_together() {
    let x = SoftExpander::new();
    for pin in [0, 4, 5, 6, 7] {
        x.set_dir(pin, GpioDir::Output).unwrap();
    }
    x.write(0, 1).unwrap();
    assert_eq!(x.write_lines(4, 4, 0b1010), Ok(()));
    assert_eq!((x.read_lines(4, 4), x.read(5), x.read(4)), (Ok(0b1010), Ok(1), Ok(0)));
    assert_eq!(x.read(0), Ok(1), "a line outside the range moved");
    assert_eq!(x.write_lines(4, 5, 0), Err(Fault), "line 8 is an input");
    assert_eq!(x.read_lines(4, 4), Ok(0b1010), "a refused write drives nothing");
    for (first, n) in [(12, 5), (0, 0), (16, 1), (u32::MAX, 2)] {
        assert_eq!(x.read_lines(first, n), Err(Fault), "{first}+{n}");
    }
}

#[test]
fn the_soft_expander_drives_only_its_outputs() {
    let x = SoftExpander::new();
    assert_eq!(x.pins(), PINS);
    assert_eq!(x.write(3, 1), Err(Fault));
    assert_eq!(x.read(3), Ok(0));
    assert_eq!(x.set_dir(3, GpioDir::Output), Ok(()));
    assert_eq!(x.write(3, 3), Ok(()));
    assert_eq!((x.read(3), x.read(2)), (Ok(1), Ok(0)));
    assert_eq!(x.write(3, 0), Ok(()));
    assert_eq!(x.read(3), Ok(0));
    assert_eq!(x.set_dir(PINS, GpioDir::Output), Err(Fault));
    assert_eq!(x.read(PINS), Err(Fault));
}

// One table and one arena a test: both live for the boot.

fn plain(x: &'static SoftExpander) -> &'static dyn GpioChip {
    x
}

fn up(_: &'static SoftExpander) -> Result<(), RegisterError> {
    Ok(())
}

/// Two devices of one driver have two numbers and two states.
/// **Canary.** Make `Arena::claim` answer place 0 always: the second device's pin reads the first's level.
#[test]
fn two_devices_keep_two_states() {
    static T: Table = Instances::with_board(&BOARD);
    static ARENA: Arena<SoftExpander, 2> = Arena::new([const { SoftExpander::new() }; 2]);
    assert_eq!(T.register_in(dev(7), &ARENA, plain, up), Ok(1));
    assert_eq!(T.register_in(dev(8), &ARENA, plain, up), Ok(2));
    for (n, level) in [(1, 1), (2, 0)] {
        let c = T.get(n).unwrap();
        c.set_dir(3, GpioDir::Output).unwrap();
        c.write(3, level).unwrap();
    }
    assert_eq!((T.get(1).unwrap().read(3), T.get(2).unwrap().read(3)), (Ok(1), Ok(0)));
    assert_eq!(T.register_in(dev(7), &ARENA, plain, up), Err(RegisterError::Registered));
}

/// The device that comes back finds its number and a reset state.
/// **Canary.** Drop the `reset` of `Arena::claim`: the pin is still an output.
#[test]
fn a_rebound_device_starts_reset() {
    static T: Table = Instances::with_board(&BOARD);
    static ARENA: Arena<SoftExpander, 1> = Arena::new([SoftExpander::new()]);
    assert_eq!(T.register_in(dev(7), &ARENA, plain, up), Ok(1));
    T.get(1).unwrap().set_dir(3, GpioDir::Output).unwrap();
    let mut downs = 0;
    assert_eq!(T.unregister_in(dev(7), &ARENA, &mut || false, |_| downs += 1), Ok(1));
    assert_eq!(T.unregister_in(dev(7), &ARENA, &mut || false, |_| downs += 1), Err(UnregisterError::NotRegistered));
    assert_eq!(downs, 1);
    assert_eq!(T.register_in(dev(7), &ARENA, plain, up), Ok(1));
    assert_eq!(T.get(1).unwrap().write(3, 1), Err(Fault), "an input after the reset");
}

/// A probe that fails, or finds the arena full, leaves no number and no place behind, and no op ever reached the device.
#[test]
fn a_failed_probe_keeps_nothing() {
    static T: Table = Instances::with_board(&BOARD);
    static ARENA: Arena<SoftExpander, 1> = Arena::new([SoftExpander::new()]);
    let failed = T.register_in(dev(7), &ARENA, plain, |_| {
        assert!(T.get(1).is_none(), "an op reached a device that is not up");
        Err(RegisterError::Full)
    });
    assert_eq!(failed, Err(RegisterError::Full));
    assert_eq!(T.register_in(dev(8), &ARENA, plain, up), Ok(1), "the number and the place are free again");
    assert_eq!(T.register_in(dev(9), &ARENA, plain, up), Err(RegisterError::Full));
    assert_eq!(T.register(dev(9), &A), Ok(2), "a full arena took no number");
}

/// **Canary.** `arena-free-before-drain-canary`: another device gets the place while an op is still inside it.
#[test]
fn a_place_waits_for_the_drain() {
    static T: Table = Instances::with_board(&BOARD);
    static ARENA: Arena<SoftExpander, 1> = Arena::new([SoftExpander::new()]);
    assert_eq!(T.register_in(dev(7), &ARENA, plain, up), Ok(1));
    let lease = T.get(1).unwrap();
    let r = T.unregister_in(dev(7), &ARENA, &mut || false, |_| panic!("an op is inside"));
    assert_eq!(r, Err(UnregisterError::InFlight { instance: 1 }));
    assert_eq!(T.register_in(dev(8), &ARENA, plain, up), Err(RegisterError::Full));
    drop(lease);
    assert_eq!(T.unregister_in(dev(7), &ARENA, &mut || false, |_| ()), Ok(1));
    assert_eq!(T.register_in(dev(8), &ARENA, plain, up), Ok(2));
}
