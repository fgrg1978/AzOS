// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A clock, reset, rail, pin-mux, or power-domain change is recorded first.
//! The manager hands the effect to an [`EffectSink`] before it touches a register. A refusal leaves the hardware alone.
//! The kernel sink forwards through [`Effect::wire`] to `azos_actuation::effect_gate`. Tests keep the effect they were given.
//!
//! Gating a clock, asserting a reset, cutting a rail, or powering a domain off is [`Class::Safe`] and is never refused.
//! A task that may switch something on must be able to switch it off. Anything else is [`Class::Reversible`]: it needs a record, and a sink that cannot record refuses it.

use crate::{Error, Result};

/// Effect kinds on the gate's wire (`KIND_MOTOR` is 1).
pub const KIND_CLOCK: u8 = 2;
pub const KIND_RESET: u8 = 3;
pub const KIND_REGULATOR: u8 = 4;
pub const KIND_PINCTRL: u8 = 5;
pub const KIND_POWER_DOMAIN: u8 = 6;

/// Same numbers as the gate's `Class`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    Safe = 0,
    Reversible = 1,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Op {
    Enable = 1,
    Disable = 2,
    SetRate = 3,
    Assert = 4,
    Deassert = 5,
    SetVoltage = 6,
    SetMux = 7,
    SetBias = 8,
    PowerOn = 9,
    PowerOff = 10,
    SetConf = 11,
}

/// One change, in the shape the sink records.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Effect {
    /// One of the `KIND_*` numbers.
    pub kind: u8,
    pub op: Op,
    pub class: Class,
    /// Index of the provider in its manager.
    pub provider: u8,
    /// Clock, reset, domain id or pin word (0 for a regulator).
    pub id: u32,
    /// New rate in Hz, voltage in microvolts, bias, or pad configuration (`Conf::wire`).
    /// `0` when the change has no argument.
    pub value: u64,
}

impl Effect {
    /// `(kind, subject, a0, a1)` on the gate's wire. Subject packs the provider index in the high byte and the op in the low byte.
    /// `a0` is the id. `a1` is the value, saturated to 32 bits.
    pub fn wire(&self) -> (u8, u16, u32, u32) {
        (self.kind, (self.provider as u16) << 8 | self.op as u16, self.id, self.value.min(u32::MAX as u64) as u32)
    }
}

/// The sink declined this effect.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refused {
    /// The refusal's decision-record id, 0 when there is none.
    pub receipt: u64,
}

/// Takes the effect before the hardware operation.
pub trait EffectSink {
    /// Record `e`. `Ok` means the hardware op may run.
    fn commit(&mut self, e: &Effect) -> core::result::Result<(), Refused>;
}

/// Commit `e`, then run `op` (the register write). A refused [`Class::Reversible`] effect is an error and `op` does not run. [`Class::Safe`] runs anyway.
/// Managers call a provider's hardware op only through here.
/// Public for [`crate::k1::P1Buck::write_uv`]: that rail step is too slow to hold the managers' lock.
pub fn issue<R>(fx: &mut dyn EffectSink, e: Effect, op: impl FnOnce() -> Result<R>) -> Result<R> {
    // Gate canary (host suite only, feature `effect-after-write-canary`): the
    // register write first, the record after. The ordering rows must fail.
    #[cfg(feature = "effect-after-write-canary")]
    {
        let r = op();
        let _ = fx.commit(&e);
        r
    }
    #[cfg(not(feature = "effect-after-write-canary"))]
    {
        match fx.commit(&e) {
            Ok(()) => {}
            Err(_) if e.class == Class::Safe => {}
            Err(r) => return Err(Error::Refused(r.receipt)),
        }
        op()
    }
}
