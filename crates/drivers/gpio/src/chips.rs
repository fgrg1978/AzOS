// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Controllers behind the `Gpio` interface, keyed by badge `ctrl`. Slot 0 is the board. Its e-stop and motor pins are driven lock-free, never through this table.

use crate::gpio::{self, GpioDir};
use crate::instances::Instances;
pub use crate::instances::{Arena, DeviceId, DeviceState, Lease, RegisterError, UnregisterError};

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
    /// The levels of lines `first..first + n` at one instant, `first` in bit 0. A controller that would need two accesses refuses.
    fn read_lines(&self, _first: u32, _n: u32) -> Result<u32, Fault> {
        Err(Fault)
    }
    /// Drive lines `first..first + n`, all outputs, to the bits of `levels` in one access: nobody outside sees some of them changed.
    fn write_lines(&self, _first: u32, _n: u32, _levels: u32) -> Result<(), Fault> {
        Err(Fault)
    }
    /// `true` when an op may block, such as a bus transfer that waits. `false` means every op is a bounded register access, so an io_ring pass can serve the pins. A controller that sleeps is reached only by the typed call.
    fn may_sleep(&self) -> bool;
}

/// The bits of lines `first..first + n` of a controller with `pins` lines, at most a word of them.
pub fn line_mask(first: u32, n: u32, pins: u32) -> Result<u32, Fault> {
    if n == 0 || pins > u32::BITS || first.checked_add(n).is_none_or(|end| end > pins) {
        return Err(Fault);
    }
    Ok((u32::MAX >> (u32::BITS - n)) << first)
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

/// [`register`] with the chip's state in the driver's `arena`, reset: a chip with nothing to bring up.
pub fn register_in<T: GpioChip + DeviceState, const M: usize>(dev: DeviceId, arena: &'static Arena<T, M>) -> Result<u32, RegisterError> {
    register_in_with(dev, arena, |_| Ok(()))
}

/// [`register_in`] with the driver's bring-up `init` on the reset place; ops reach the chip only after it succeeds.
pub fn register_in_with<T: GpioChip + DeviceState, E: From<RegisterError>, const M: usize>(
    dev: DeviceId,
    arena: &'static Arena<T, M>,
    init: impl FnOnce(&'static T) -> Result<(), E>,
) -> Result<u32, E> {
    CHIPS.register_in(dev, arena, |chip| chip, init)
}

/// [`unregister`], and the chip's place in `arena` is free after it.
pub fn unregister_in<T: GpioChip + DeviceState, const M: usize>(
    dev: DeviceId,
    arena: &'static Arena<T, M>,
    patience: &mut dyn FnMut() -> bool,
) -> Result<u32, UnregisterError> {
    CHIPS.unregister_in(dev, arena, patience, |_| ())
}

/// Drop `dev`'s controller once in-flight ops finish, and return the number it had. `patience` is polled until those ops leave.
pub fn unregister(dev: DeviceId, patience: &mut dyn FnMut() -> bool) -> Result<u32, UnregisterError> {
    CHIPS.unregister(dev, patience)
}

pub fn count() -> usize {
    CHIPS.count()
}
