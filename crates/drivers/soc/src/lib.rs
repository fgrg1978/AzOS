// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No allocator, no locks, no statics. The caller owns the providers and the managers, and serialises them with `&mut`.
//! Parents are walked before their children. An [`effect::EffectSink`] is committed before the register write.

#![no_std]
#![forbid(unsafe_code)]

pub mod bind;
pub mod boot;
pub mod clk;
pub mod consumer;
pub mod effect;
pub mod fixed;
pub mod jh7110;
pub mod k1;
pub mod keys;
pub mod pd;
pub mod pinctrl;
pub mod regulator;
pub mod reset;

pub use effect::{Class, Effect, EffectSink, Op, Refused};
pub use azos_dtb::fdt::{self, Fdt, NodeId};

/// `open(base, size)` is the device-tree `reg`. `None` means the window was not mapped, so the provider is not built.
pub trait Open<M> {
    fn open(&mut self, base: u64, size: u64) -> Option<M>;
}

impl<M, F: FnMut(u64, u64) -> Option<M>> Open<M> for F {
    fn open(&mut self, base: u64, size: u64) -> Option<M> {
        self(base, size)
    }
}

/// `ctrl` is the master's physical `reg` base. Register addresses are one byte.
/// No acknowledge, or a transfer that does not finish, is [`Error::Hardware`]. No master is [`Error::Unsupported`].
pub trait I2cMasters {
    /// `false` before the master is attached defers the rail instead of failing it. Also `false` when the image has no such master.
    fn present(&self, ctrl: u64) -> bool;
    fn device(&mut self, ctrl: u64, addr: u8) -> Option<&mut dyn azos_devif::I2cCall>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    NotFound,
    /// A specifier that does not fit its provider's `#...-cells`, or a number the provider does not have.
    BadSpec,
    NoProvider,
    Full,
    Unsupported,
    Unbalanced,
    Constraint,
    /// The hardware did not settle within the poll budget.
    Timeout,
    Hardware,
    Depth,
    /// The effect sink refused. The `u64` is the receipt.
    Refused(u64),
}

pub type Result<T> = core::result::Result<T, Error>;
