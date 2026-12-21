// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Controllers behind the `Gpio` interface, keyed by badge `ctrl`. Slot 0 is the board. Its e-stop and motor pins are driven lock-free, never through this table.

use crate::gpio::{self, GpioDir};
use crate::instances::Instances;
pub use crate::instances::{DeviceId, Lease, RegisterError, UnregisterError};

/// The op did not take. The pin is not an output, the stop holds it, the read was refused, or the controller is not bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

/// Ops run on a [`Lease`] and hold no lock of ours, so two harts can be in the driver at once. [`unregister`] returns only after those ops have left. After that, the driver may power the device down.
pub trait GpioChip: Sync {
    /// Pin count. Callers number them `0..pins()`.
    fn pins(&self) -> u32;
    fn read(&self, pin: u32) -> Result<u32, Fault>;
    /// Drive output `pin` to the low bit of `level`.
    fn write(&self, pin: u32, level: u32) -> Result<(), Fault>;
    fn set_dir(&self, pin: u32, dir: GpioDir) -> Result<(), Fault>;
    /// `true` when an op may block, such as a bus transfer that waits. `false` means every op is a bounded register access, so an io_ring pass can serve the pins. A controller that sleeps is reached only by the typed call.
    fn may_sleep(&self) -> bool;
}

struct Board;

fn done(rc: i32) -> Result<(), Fault> {
    if rc == 0 { Ok(()) } else { Err(Fault) }
}

impl GpioChip for Board {
    fn pins(&self) -> u32 {
        gpio::GPIO_MAX_PINS as u32
    }
    fn read(&self, pin: u32) -> Result<u32, Fault> {
        u32::try_from(gpio::gpio_read(pin)).map_err(|_| Fault)
    }
    fn write(&self, pin: u32, level: u32) -> Result<(), Fault> {
        done(gpio::gpio_write(pin, level & 1))
    }
    fn set_dir(&self, pin: u32, dir: GpioDir) -> Result<(), Fault> {
        done(gpio::gpio_set_direction(pin, dir))
    }
    fn may_sleep(&self) -> bool {
        false
    }
}

static BOARD: Board = Board;

static CHIPS: Instances<dyn GpioChip, { azos_limits::GPIO_CONTROLLERS as usize }> = Instances::with_board(&BOARD);

/// Lease on controller `ctrl`, if one is registered. It keeps the controller alive for the op.
pub fn chip(ctrl: u32) -> Option<Lease<'static, dyn GpioChip>> {
    CHIPS.get(ctrl)
}

pub fn register(dev: DeviceId, ctrl: &'static dyn GpioChip) -> Result<u32, RegisterError> {
    CHIPS.register(dev, ctrl)
}

/// Drop `dev`'s controller once in-flight ops finish, and return the number it had. `patience` is polled until those ops leave.
pub fn unregister(dev: DeviceId, patience: &mut dyn FnMut() -> bool) -> Result<u32, UnregisterError> {
    CHIPS.unregister(dev, patience)
}

pub fn count() -> usize {
    CHIPS.count()
}
